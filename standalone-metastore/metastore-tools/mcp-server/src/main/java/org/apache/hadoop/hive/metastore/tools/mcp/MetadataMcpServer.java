/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.hadoop.hive.metastore.tools.mcp;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.json.jackson2.JacksonMcpJsonMapper;
import io.modelcontextprotocol.modern.McpSchema;
import io.modelcontextprotocol.modern.server.McpServer;
import io.modelcontextprotocol.modern.server.feature.ToolsFeature;
import io.modelcontextprotocol.server.McpStatelessServerFeatures;
import io.modelcontextprotocol.server.McpStatelessServerHandler;
import io.modelcontextprotocol.spec.McpStatelessServerTransport;
import jakarta.servlet.http.HttpServletRequest;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;

/**
 * The MCP server exposing the Metastore metadata tools to both protocol eras: the stateless
 * protocol versions that carry their metadata in every request, and the older versions that
 * start with an initialize handshake.
 */
public final class MetadataMcpServer {
  /** Key of the protocol version in the {@code _meta} of a request of the stateless protocol versions. */
  static final String PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion";

  private static final String NAME = "hive-metastore";
  private static final String INSTRUCTIONS = "Read-only access to the metadata of a Hive Metastore: catalogs, "
      + "databases, tables with their columns and constraints, partitions and statistics. Every tool takes the "
      + "catalog of the Metastore to read, the default one without it; list_catalogs names the catalogs. "
      + "Describe a table before writing HiveQL for it; describe_tables describes several tables at once, and "
      + "search_columns finds the tables a column belongs to.";

  private final McpJsonMapper jsonMapper = new JacksonMcpJsonMapper(new ObjectMapper());
  private final McpServer modern;
  private final McpStatelessServerHandler legacy;

  /**
   * Creates the server.
   *
   * @param version the version reported to the clients
   * @param access the Metastore access the tools run through
   * @param defaults what the tools need to know about the Metastore and cannot learn from its client
   */
  public MetadataMcpServer(String version, MetastoreAccess access, MetastoreDefaults defaults) {
    MetadataTools tools = new MetadataTools(jsonMapper, access, defaults);
    modern = McpServer.builder()
        .serverInfo(McpSchema.Implementation.builder(NAME, version).title("Hive Metastore").build())
        .instructions(INSTRUCTIONS)
        .jsonMapper(jsonMapper)
        .feature(ToolsFeature.ofSync(new StaticToolRepository(tools.mcpTools())))
        .build();
    legacy = legacyHandler(version, LegacyTools.of(tools));
  }

  McpServer modern() {
    return modern;
  }

  McpStatelessServerHandler legacy() {
    return legacy;
  }

  McpJsonMapper jsonMapper() {
    return jsonMapper;
  }

  McpTransportContext transportContext(HttpServletRequest request) {
    Object user = request.getAttribute(MetadataTools.USER_KEY);
    return user == null ? McpTransportContext.EMPTY
        : McpTransportContext.create(Map.of(MetadataTools.USER_KEY, user));
  }

  // The classic server hands its handler to the transport it is built with; capturing it leaves
  // the choice of transports to the callers.
  private McpStatelessServerHandler legacyHandler(
      String version, List<McpStatelessServerFeatures.SyncToolSpecification> tools) {
    McpStatelessServerHandler[] handler = new McpStatelessServerHandler[1];
    McpStatelessServerTransport capture = new McpStatelessServerTransport() {
      @Override
      public void setMcpHandler(McpStatelessServerHandler value) {
        handler[0] = value;
      }

      @Override
      public Mono<Void> closeGracefully() {
        return Mono.empty();
      }
    };
    io.modelcontextprotocol.server.McpServer.sync(capture)
        .serverInfo(new io.modelcontextprotocol.spec.McpSchema.Implementation(NAME, version))
        .instructions(INSTRUCTIONS)
        .jsonMapper(jsonMapper)
        .capabilities(io.modelcontextprotocol.spec.McpSchema.ServerCapabilities.builder().tools(false).build())
        .tools(tools)
        .build();
    return handler[0];
  }
}
