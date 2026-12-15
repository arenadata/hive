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

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.ProtocolVersions;
import org.apache.hadoop.hive.metastore.IMetaStoreClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.net.http.HttpRequest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.when;

/**
 * Runs the client of the protocol versions with an initialize handshake against the server.
 */
public class ClassicClientTest {
  private final IMetaStoreClient client = Mockito.mock(IMetaStoreClient.class);
  private final List<String> users = new ArrayList<>();
  private HttpTransport transport;
  private MetadataMcpServer mcp;

  @BeforeEach
  public void startTransport() throws Exception {
    mcp = TestServer.create(client, users);
    transport = HttpTransport.start(TestServer.loopback(0, null), mcp, TestServer.USER_SECURITY);
  }

  @AfterEach
  public void stopTransport() {
    transport.close();
  }

  @Test
  public void initializesListsAndCallsTools() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default", "sales"));
    try (McpSyncClient mcpClient = connect("alice")) {
      McpSchema.InitializeResult initialized = mcpClient.initialize();

      assertThat(initialized.protocolVersion(), is(ProtocolVersions.MCP_2025_11_25));
      assertThat(mcpClient.getServerInfo().name(), is("hive-metastore"));
      assertThat(mcpClient.getServerCapabilities().tools(),
          is(McpSchema.ServerCapabilities.ToolCapabilities.builder().listChanged(false).build()));
      assertThat(mcpClient.listTools().tools().stream().map(McpSchema.Tool::name).toList(), containsInAnyOrder(
          "list_databases", "list_catalogs", "list_tables", "describe_table", "describe_tables", "search_columns",
          "list_partitions", "get_partition_statistics", "get_table_statistics",
          "describe_database", "list_functions", "list_stored_procedures", "get_stored_procedure"));

      McpSchema.CallToolResult result = mcpClient
          .callTool(new McpSchema.CallToolRequest("list_databases", Map.of()));

      assertThat(result.isError(), is(false));
      assertThat(((McpSchema.TextContent) result.content().get(0)).text(),
          is("{\"catalog\":\"hive\",\"databases\":[\"default\",\"sales\"],\"truncated\":false}"));
      assertThat(users, is(List.of("alice")));
    }
  }

  private McpSyncClient connect(String user) {
    HttpClientStreamableHttpTransport http = HttpClientStreamableHttpTransport
        .builder(transport.uri().toString())
        .jsonMapper(mcp.jsonMapper())
        .requestBuilder(HttpRequest.newBuilder().header("X-Test-User", user))
        .build();
    return McpClient.sync(http).requestTimeout(Duration.ofSeconds(10)).build();
  }
}
