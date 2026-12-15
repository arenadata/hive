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

import io.modelcontextprotocol.modern.client.McpClient;
import io.modelcontextprotocol.modern.client.McpSyncClient;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import io.modelcontextprotocol.modern.client.transport.McpClientTransport;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequestCustomizer;
import io.modelcontextprotocol.modern.client.transport.StdioMcpClientTransport;
import io.modelcontextprotocol.modern.McpSchema;
import org.apache.hadoop.hive.metastore.IMetaStoreClient;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.mockito.Mockito.when;

/**
 * Runs the client of the stateless protocol versions against the server over both transports.
 */
public class ModernClientTest {
  private static final String DATABASES =
      "{\"catalog\":\"hive\",\"databases\":[\"default\",\"sales\"],\"truncated\":false}";

  private final IMetaStoreClient client = Mockito.mock(IMetaStoreClient.class);
  private final List<String> users = new ArrayList<>();
  private final MetadataMcpServer mcp = TestServer.create(client, users);

  @Test
  public void discoversListsAndCallsToolsOverHttp() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default", "sales"));
    try (HttpTransport transport = HttpTransport.start(
        TestServer.loopback(0, null), mcp, TestServer.USER_SECURITY)) {
      HttpClientMcpTransport http = HttpClientMcpTransport.builder(transport.uri())
          .jsonMapper(mcp.jsonMapper())
          .requestCustomizer(McpHttpRequestCustomizer.fromSync(
              (request, headers, context) -> headers.add("X-Test-User", "bob")))
          .build();
      McpSyncClient mcpClient = client(http);

      McpSchema.DiscoverResult discovered = mcpClient.discover();

      assertThat(discovered.supportedVersions(), is(List.of(McpSchema.LATEST_PROTOCOL_VERSION)));
      assertThat(discovered.capabilities().tools(), is(notNullValue()));
      assertToolsWork(mcpClient);
    }
    assertThat(users, is(List.of("bob")));
  }

  @Test
  public void discoversListsAndCallsToolsOverStdio() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default", "sales"));
    PipedInputStream serverInput = new PipedInputStream();
    PipedOutputStream clientOutput = new PipedOutputStream(serverInput);
    PipedInputStream clientInput = new PipedInputStream();
    PipedOutputStream serverOutput = new PipedOutputStream(clientInput);
    ExecutorService runner = Executors.newSingleThreadExecutor();
    try {
      Future<?> served = runner.submit(new StdioTransport(mcp, serverInput, serverOutput));
      StdioMcpClientTransport stdio = StdioMcpClientTransport.builder(clientInput, clientOutput)
          .jsonMapper(mcp.jsonMapper())
          .start();
      McpSyncClient mcpClient = client(stdio);

      assertToolsWork(mcpClient);

      stdio.close();
      clientOutput.close();
      served.get(10, TimeUnit.SECONDS);
    } finally {
      runner.shutdownNow();
    }
    assertThat(users, is(Collections.singletonList(null)));
  }

  private static void assertToolsWork(McpSyncClient mcpClient) {
    assertThat(mcpClient.listTools().list().tools().stream().map(McpSchema.Tool::name).toList(),
        containsInAnyOrder("list_databases", "list_catalogs", "list_tables", "describe_table",
            "describe_tables",
            "search_columns", "list_partitions", "get_partition_statistics", "get_table_statistics",
            "describe_database", "list_functions", "list_stored_procedures", "get_stored_procedure"));

    McpSchema.CallToolResult result = mcpClient.tool("list_databases").arguments(Map.of()).call();

    assertThat(result.isError(), is(false));
    assertThat(((McpSchema.TextContent) result.content().get(0)).text(), is(DATABASES));
  }

  private McpSyncClient client(McpClientTransport transport) {
    return McpClient.sync(transport)
        .clientInfo(McpSchema.Implementation.builder("test-client", "1.0").build())
        .jsonMapper(mcp.jsonMapper())
        .build();
  }
}
