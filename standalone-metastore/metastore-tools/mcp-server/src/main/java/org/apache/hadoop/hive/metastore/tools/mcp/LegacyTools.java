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

import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.modern.server.feature.McpSyncTool;
import io.modelcontextprotocol.server.McpStatelessServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;

import java.util.ArrayList;
import java.util.List;

/**
 * The metadata tools in the shape of the protocol versions that start with an initialize handshake.
 */
final class LegacyTools {
  private LegacyTools() {
  }

  static List<McpStatelessServerFeatures.SyncToolSpecification> of(MetadataTools tools) {
    List<McpStatelessServerFeatures.SyncToolSpecification> specifications = new ArrayList<>();
    for (McpSyncTool tool : tools.mcpTools()) {
      io.modelcontextprotocol.modern.McpSchema.Tool definition = tool.definition();
      specifications.add(McpStatelessServerFeatures.SyncToolSpecification.builder()
          .tool(McpSchema.Tool.builder()
              .name(definition.name())
              .description(definition.description())
              .inputSchema(definition.inputSchema())
              .annotations(McpSchema.ToolAnnotations.builder()
                  .readOnlyHint(true).destructiveHint(false).idempotentHint(true).build())
              .build())
          .callHandler((context, request) -> result(
              tools.invoke(definition.name(), user(context), request.arguments())))
          .build());
    }
    return specifications;
  }

  private static String user(McpTransportContext context) {
    Object user = context.get(MetadataTools.USER_KEY);
    return user == null ? null : user.toString();
  }

  private static McpSchema.CallToolResult result(io.modelcontextprotocol.modern.McpSchema.CallToolResult result) {
    McpSchema.CallToolResult.Builder converted = McpSchema.CallToolResult.builder().isError(result.isError());
    for (io.modelcontextprotocol.modern.McpSchema.Content content : result.content()) {
      if (content instanceof io.modelcontextprotocol.modern.McpSchema.TextContent text) {
        converted.addTextContent(text.text());
      }
    }
    return converted.build();
  }
}
