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
import io.modelcontextprotocol.json.jackson2.JacksonMcpJsonMapper;
import io.modelcontextprotocol.modern.McpSchema;
import io.modelcontextprotocol.modern.server.feature.McpSyncTool;
import org.apache.hadoop.hive.metastore.IMetaStoreClient;
import org.apache.hadoop.hive.metastore.api.MetaException;
import org.apache.hadoop.hive.metastore.api.NoSuchObjectException;
import org.apache.hadoop.hive.metastore.api.TableMeta;
import org.apache.hadoop.hive.metastore.api.UnknownDBException;
import org.apache.thrift.TException;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.anyShort;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests {@link MetadataTools}.
 */
public class MetadataToolsTest {
  private final IMetaStoreClient client = Mockito.mock(IMetaStoreClient.class);
  private final List<String> users = new ArrayList<>();
  private final MetadataTools tools = new MetadataTools(
      new JacksonMcpJsonMapper(new ObjectMapper()), (user, operation) -> {
        users.add(user);
        return operation.run(client);
      });
  private final Map<String, McpSyncTool> toolsByName = byName(tools.mcpTools());

  @Test
  public void toolsAreReadOnly() {
    assertThat(toolsByName.keySet(), containsInAnyOrder(
        "list_databases", "list_tables", "describe_table", "list_partitions", "get_table_statistics"));
    for (McpSyncTool tool : toolsByName.values()) {
      assertThat(tool.definition().annotations().readOnlyHint(), is(true));
      assertThat(tool.definition().annotations().destructiveHint(), is(false));
    }
  }

  @Test
  public void schemasDeclareTheRequiredArguments() {
    assertThat(required("list_databases"), is(empty()));
    assertThat(required("list_tables"), is(List.of("database")));
    assertThat(required("describe_table"), is(List.of("database", "table")));
    assertThat(required("list_partitions"), is(List.of("database", "table")));
    assertThat(required("get_table_statistics"), is(List.of("database", "table")));
    for (McpSyncTool tool : toolsByName.values()) {
      assertThat(tool.definition().inputSchema().get("type"), is("object"));
    }
  }

  @Test
  public void toolsRunTheQueryForTheUserOfTheRequest() throws Exception {
    when(client.getDatabases(".*")).thenReturn(List.of("default"));

    McpSchema.CallToolResult result = tools.invoke("list_databases", "alice", Map.of());

    assertThat(result.isError(), is(false));
    assertThat(text(result), is("{\"databases\":[\"default\"],\"truncated\":false}"));
    assertThat(users, is(List.of("alice")));
  }

  @Test
  public void optionalArgumentsDefaultToEverything() throws Exception {
    when(client.listPartitionNames("sales", "orders", (short) (MetadataTools.DEFAULT_PARTITIONS + 1)))
        .thenReturn(List.of("dt=2024"));

    tools.invoke("list_partitions", "alice", Map.of("database", "sales", "table", "orders"));

    verify(client).listPartitionNames("sales", "orders", (short) (MetadataTools.DEFAULT_PARTITIONS + 1));
  }

  @Test
  public void listTablesPassesThePatternAndTheTypeFilter() throws Exception {
    when(client.getTableMeta("sales", "or.*", List.of("EXTERNAL_TABLE")))
        .thenReturn(List.of(new TableMeta("sales", "orders", "EXTERNAL_TABLE")));

    McpSchema.CallToolResult result = tools.invoke("list_tables", "alice", Map.of(
        "database", "sales", "pattern", "or.*", "table_types", List.of("EXTERNAL_TABLE")));

    assertThat(text(result), is("{\"database\":\"sales\","
        + "\"tables\":[{\"name\":\"orders\",\"type\":\"EXTERNAL_TABLE\"}],\"truncated\":false}"));
  }

  @Test
  public void listPartitionsKeepsTheOrderOfTheAnswer() throws Exception {
    when(client.listPartitionNames("sales", "orders", (short) 3))
        .thenReturn(List.of("dt=2024", "dt=2025", "dt=2026"));

    McpSchema.CallToolResult result = tools.invoke("list_partitions", "alice", Map.of(
        "database", "sales", "table", "orders", "limit", 2));

    assertThat(text(result), is("{\"database\":\"sales\",\"table\":\"orders\","
        + "\"partitions\":[\"dt=2024\",\"dt=2025\"],\"truncated\":true}"));
  }

  @Test
  public void aMissingRequiredArgumentIsAnError() {
    McpSchema.CallToolResult result = tools.invoke("describe_table", "alice", Map.of("database", "sales"));

    assertThat(result.isError(), is(true));
    assertThat(text(result), containsString("table"));
  }

  @Test
  public void aMetastoreFailureReportsItsFirstLineOnly() throws Exception {
    when(client.getDatabases(".*")).thenThrow(new MetaException(
        "Could not connect to meta store.\n\tat org.example.Frame.method(Frame.java:1)"));

    McpSchema.CallToolResult result = tools.invoke("list_databases", "alice", Map.of());

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("Metastore request failed: Could not connect to meta store."));
  }

  @Test
  public void anUnexpectedFailureNamesItsException() throws Exception {
    when(client.getDatabases(".*")).thenThrow(new IllegalStateException());

    McpSchema.CallToolResult result = tools.invoke("list_databases", "alice", Map.of());

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("Tool failed: java.lang.IllegalStateException"));
  }

  @Test
  public void aBlankRequiredArgumentIsAnError() {
    McpSchema.CallToolResult result = tools.invoke("list_tables", "alice", Map.of("database", " "));

    assertThat(result.isError(), is(true));
    assertThat(text(result), containsString("database"));
  }

  @Test
  public void anUnknownToolIsAnError() {
    McpSchema.CallToolResult result = tools.invoke("drop_table", "alice", Map.of());

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("Unknown tool: drop_table"));
  }

  @Test
  public void aMissingTableIsReportedAsNotFound() throws Exception {
    when(client.getTable("sales", "missing")).thenThrow(new NoSuchObjectException("sales.missing"));

    McpSchema.CallToolResult result = tools.invoke("describe_table", "alice",
        Map.of("database", "sales", "table", "missing"));

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("Not found: sales.missing"));
  }

  @Test
  public void aMissingDatabaseIsReportedAsNotFound() throws Exception {
    when(client.getTableMeta(anyString(), anyString(), isNull()))
        .thenThrow(new UnknownDBException("Database does not exist: sales"));

    McpSchema.CallToolResult result = tools.invoke("list_tables", "alice", Map.of("database", "sales"));

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("Not found: Database does not exist: sales"));
  }

  @Test
  public void aFailedMetastoreCallIsAnError() throws Exception {
    when(client.getDatabases(".*")).thenThrow(new TException("connection reset"));

    McpSchema.CallToolResult result = tools.invoke("list_databases", "alice", Map.of());

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("Metastore request failed: connection reset"));
  }

  @Test
  public void aPartitionLimitOutOfRangeIsAnError() {
    assertThat(tools.invoke("list_partitions", "alice",
        Map.of("database", "sales", "table", "orders", "limit", 0)).isError(), is(true));
    assertThat(tools.invoke("list_partitions", "alice",
        Map.of("database", "sales", "table", "orders", "limit", MetadataTools.MAX_PARTITIONS + 1)).isError(),
        is(true));
    assertThat(tools.invoke("list_partitions", "alice",
        Map.of("database", "sales", "table", "orders", "limit", "100")).isError(), is(true));
  }

  @Test
  public void aPartitionLimitAtTheBoundariesIsAccepted() throws Exception {
    when(client.listPartitionNames(eq("sales"), eq("orders"), anyShort()))
        .thenReturn(List.of("dt=2024"));

    assertThat(tools.invoke("list_partitions", "alice",
        Map.of("database", "sales", "table", "orders", "limit", 1)).isError(), is(false));
    assertThat(tools.invoke("list_partitions", "alice",
        Map.of("database", "sales", "table", "orders", "limit", MetadataTools.MAX_PARTITIONS)).isError(),
        is(false));
  }

  private List<String> required(String tool) {
    return (List<String>) toolsByName.get(tool).definition().inputSchema().get("required");
  }

  private static Map<String, McpSyncTool> byName(List<McpSyncTool> tools) {
    Map<String, McpSyncTool> byName = new LinkedHashMap<>();
    for (McpSyncTool tool : tools) {
      byName.put(tool.definition().name(), tool);
    }
    return byName;
  }

  private static String text(McpSchema.CallToolResult result) {
    return ((McpSchema.TextContent) result.content().get(0)).text();
  }
}
