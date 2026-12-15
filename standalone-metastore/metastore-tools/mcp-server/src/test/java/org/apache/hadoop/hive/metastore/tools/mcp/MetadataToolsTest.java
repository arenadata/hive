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
import org.apache.hadoop.hive.metastore.api.AllTableConstraintsRequest;
import org.apache.hadoop.hive.metastore.api.Catalog;
import org.apache.hadoop.hive.metastore.api.Database;
import org.apache.hadoop.hive.metastore.api.FieldSchema;
import org.apache.hadoop.hive.metastore.api.Function;
import org.apache.hadoop.hive.metastore.api.FunctionType;
import org.apache.hadoop.hive.metastore.api.GetAllFunctionsResponse;
import org.apache.hadoop.hive.metastore.api.GetPartitionsByNamesRequest;
import org.apache.hadoop.hive.metastore.api.GetPartitionsByNamesResult;
import org.apache.hadoop.hive.metastore.api.ListStoredProcedureRequest;
import org.apache.hadoop.hive.metastore.api.MetaException;
import org.apache.hadoop.hive.metastore.api.NoSuchObjectException;
import org.apache.hadoop.hive.metastore.api.Partition;
import org.apache.hadoop.hive.metastore.api.PrincipalType;
import org.apache.hadoop.hive.metastore.api.SQLAllTableConstraints;
import org.apache.hadoop.hive.metastore.api.SQLForeignKey;
import org.apache.hadoop.hive.metastore.api.StoredProcedure;
import org.apache.hadoop.hive.metastore.api.StoredProcedureRequest;
import org.apache.hadoop.hive.metastore.api.StorageDescriptor;
import org.apache.hadoop.hive.metastore.api.Table;
import org.apache.hadoop.hive.metastore.api.TableMeta;
import org.apache.thrift.TException;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests {@link MetadataTools}.
 */
public class MetadataToolsTest {
  private static final MetastoreDefaults DEFAULTS =
      new MetastoreDefaults("hive", "__HIVE_DEFAULT_PARTITION__");

  private final IMetaStoreClient client = Mockito.mock(IMetaStoreClient.class);
  private final List<String> users = new ArrayList<>();
  private final MetadataTools tools = new MetadataTools(
      new JacksonMcpJsonMapper(new ObjectMapper()), (user, operation) -> {
        users.add(user);
        return operation.run(client);
      }, DEFAULTS);
  private final Map<String, McpSyncTool> toolsByName = byName(tools.mcpTools());

  @Test
  public void toolsAreReadOnly() {
    assertThat(toolsByName.keySet(), containsInAnyOrder(
        "list_databases", "list_catalogs", "list_tables", "describe_table", "describe_tables", "search_columns",
        "list_partitions", "get_partition_statistics", "get_table_statistics", "describe_database",
        "list_functions", "list_stored_procedures", "get_stored_procedure"));
    for (McpSyncTool tool : toolsByName.values()) {
      assertThat(tool.definition().annotations().readOnlyHint(), is(true));
      assertThat(tool.definition().annotations().destructiveHint(), is(false));
    }
  }

  @Test
  public void schemasDeclareTheRequiredArguments() {
    assertThat(required("list_databases"), is(empty()));
    assertThat(required("list_catalogs"), is(empty()));
    assertThat(required("list_tables"), is(List.of("database")));
    assertThat(required("describe_table"), is(List.of("database", "table")));
    assertThat(required("describe_tables"), is(List.of("database", "tables")));
    assertThat(required("search_columns"), is(List.of("database", "column")));
    assertThat(required("list_partitions"), is(List.of("database", "table")));
    assertThat(required("get_partition_statistics"), is(List.of("database", "table")));
    assertThat(required("get_table_statistics"), is(List.of("database", "table")));
    assertThat(required("describe_database"), is(List.of("database")));
    assertThat(required("list_functions"), is(empty()));
    assertThat(required("list_stored_procedures"), is(empty()));
    assertThat(required("get_stored_procedure"), is(List.of("database", "name")));
    for (McpSyncTool tool : toolsByName.values()) {
      assertThat(tool.definition().inputSchema().get("type"), is("object"));
    }
  }

  @Test
  public void toolsRunTheQueryForTheUserOfTheRequest() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default"));

    McpSchema.CallToolResult result = tools.invoke("list_databases", "alice", Map.of());

    assertThat(result.isError(), is(false));
    assertThat(text(result),
        is("{\"catalog\":\"hive\",\"databases\":[\"default\"],\"truncated\":false}"));
    assertThat(users, is(List.of("alice")));
  }

  @Test
  public void describeTableCarriesTheConstraintsOfTheTable() throws Exception {
    Table orders = new Table();
    orders.setDbName("sales");
    orders.setTableName("orders");
    orders.setTableType("MANAGED_TABLE");
    when(client.getTable("hive", "sales", "orders")).thenReturn(orders);
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setForeignKeys(List.of(new SQLForeignKey("sales", "customers", "id", "sales", "orders",
        "customer_id", 1, 0, 0, "orders_customer", "customers_pk", false, false, true)));
    when(client.getAllTableConstraints(new AllTableConstraintsRequest("sales", "orders", "hive")))
        .thenReturn(constraints);

    McpSchema.CallToolResult result = tools.invoke("describe_table", "alice",
        Map.of("database", "sales", "table", "orders"));

    assertThat(result.isError(), is(false));
    assertThat(text(result), containsString("\"constraints\":{\"foreign_keys\":[{\"name\":\"orders_customer\","
        + "\"columns\":[\"customer_id\"],\"references\":{\"database\":\"sales\","
        + "\"table\":\"customers\",\"columns\":[\"id\"]}}]}"));
  }

  @Test
  public void listPartitionsPassesTheFilterToTheQuery() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(tableOf("sales", "orders", "dt"));

    tools.invoke("list_partitions", "alice",
        Map.of("database", "sales", "table", "orders", "filter", "dt='2024'"));

    verify(client).listPartitionsByFilter("hive", "sales", "orders", "dt='2024'",
        (short) (MetadataTools.DEFAULT_PARTITIONS + 1));
  }

  @Test
  public void partitionStatisticsAreReadForThePartitionsNamed() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(tableOf("sales", "orders", "dt"));
    Partition partition = new Partition();
    partition.setValues(List.of("2024"));
    partition.setParameters(Map.of("numRows", "1200", "numFiles", "2"));
    GetPartitionsByNamesRequest byNames = new GetPartitionsByNamesRequest("@hive#sales", "orders");
    byNames.setNames(List.of("dt=2024"));
    byNames.setSkipColumnSchemaForPartition(true);
    when(client.getPartitionsByNames(byNames)).thenReturn(new GetPartitionsByNamesResult(List.of(partition)));

    McpSchema.CallToolResult result = tools.invoke("get_partition_statistics", "alice",
        Map.of("database", "sales", "table", "orders", "partitions", List.of("dt=2024")));

    assertThat(result.isError(), is(false));
    assertThat(text(result), is("{\"catalog\":\"hive\",\"database\":\"sales\",\"table\":\"orders\","
        + "\"partitions\":[{\"partition\":\"dt=2024\",\"row_count\":\"1200\",\"num_files\":\"2\"}],"
        + "\"truncated\":false}"));
  }

  @Test
  public void partitionStatisticsRefuseASelectionByBothNamesAndFilter() {
    McpSchema.CallToolResult result = tools.invoke("get_partition_statistics", "alice", Map.of(
        "database", "sales", "table", "orders", "partitions", List.of("dt=2024"), "filter", "dt='2024'"));

    assertThat(result.isError(), is(true));
    assertThat(text(result), containsString("partitions"));
    assertThat(text(result), containsString("filter"));
  }

  @Test
  public void partitionStatisticsRefuseMorePartitionsThanOneCallTakes() {
    List<String> names = new ArrayList<>();
    for (int i = 0; i <= MetadataTools.MAX_STATISTICS_PARTITIONS; i++) {
      names.add("dt=" + i);
    }

    McpSchema.CallToolResult result = tools.invoke("get_partition_statistics", "alice",
        Map.of("database", "sales", "table", "orders", "partitions", names));

    assertThat(result.isError(), is(true));
    assertThat(text(result), containsString("partitions"));
  }

  @Test
  public void describeTablesReturnsEveryTableAndTheMissingOnes() throws Exception {
    Table orders = tableOf("sales", "orders", "dt");
    StorageDescriptor sd = new StorageDescriptor();
    sd.setCols(List.of(new FieldSchema("id", "int", null)));
    orders.setSd(sd);
    when(client.getTableObjectsByName("hive", "sales", List.of("orders", "nope"))).thenReturn(List.of(orders));

    McpSchema.CallToolResult result = tools.invoke("describe_tables", "alice",
        Map.of("database", "sales", "tables", List.of("orders", "nope")));

    assertThat(result.isError(), is(false));
    assertThat(text(result), is("{\"catalog\":\"hive\",\"database\":\"sales\",\"tables\":[{\"table\":\"orders\","
        + "\"type\":\"MANAGED_TABLE\",\"comment\":null,\"columns\":[{\"name\":\"id\",\"type\":\"int\"}],"
        + "\"partition_columns\":[{\"name\":\"dt\",\"type\":\"string\"}]}],\"missing\":[\"nope\"]}"));
  }

  @Test
  public void describeTablesRefuseMoreTablesThanOneCallTakes() {
    List<String> names = new ArrayList<>();
    for (int i = 0; i <= MetadataTools.MAX_DESCRIBED_TABLES; i++) {
      names.add("t" + i);
    }

    McpSchema.CallToolResult result = tools.invoke("describe_tables", "alice",
        Map.of("database", "sales", "tables", names));

    assertThat(result.isError(), is(true));
    assertThat(text(result), containsString("tables"));
  }

  @Test
  public void describeTablesRefuseACallWithoutTables() {
    McpSchema.CallToolResult result = tools.invoke("describe_tables", "alice", Map.of("database", "sales"));

    assertThat(result.isError(), is(true));
    assertThat(text(result), containsString("tables"));
  }

  @Test
  public void searchColumnsReturnWhatTheQueryFound() throws Exception {
    Table orders = tableOf("sales", "orders", "dt");
    StorageDescriptor sd = new StorageDescriptor();
    sd.setCols(List.of(new FieldSchema("customer_id", "int", "the customer")));
    orders.setSd(sd);
    holds("hive", "sales", List.of(new TableMeta("sales", "orders", "MANAGED_TABLE")));
    when(client.getTableObjectsByName("hive", "sales", List.of("orders"))).thenReturn(List.of(orders));

    McpSchema.CallToolResult result = tools.invoke("search_columns", "alice",
        Map.of("database", "sales", "column", "ID"));

    assertThat(result.isError(), is(false));
    assertThat(text(result), is("{\"catalog\":\"hive\",\"database\":\"sales\",\"columns\":[{\"table\":\"orders\","
        + "\"column\":\"customer_id\",\"type\":\"int\",\"comment\":\"the customer\"}],"
        + "\"scanned_tables\":1,\"truncated\":false}"));
  }

  @Test
  public void searchColumnsRefuseAnExpressionThatIsNotRegular() {
    McpSchema.CallToolResult result = tools.invoke("search_columns", "alice",
        Map.of("database", "sales", "column", "[id"));

    assertThat(result.isError(), is(true));
    assertThat(text(result), containsString("regular expression"));
  }

  @Test
  public void everyToolReadsTheCatalogItIsGiven() throws Exception {
    when(client.getDatabases("second", ".*")).thenReturn(List.of("elsewhere"));

    McpSchema.CallToolResult result = tools.invoke("list_databases", "alice", Map.of("catalog", "second"));

    assertThat(result.isError(), is(false));
    assertThat(text(result), is("{\"catalog\":\"second\",\"databases\":[\"elsewhere\"],\"truncated\":false}"));
  }

  @Test
  public void aBlankCatalogMeansTheDefaultOne() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default"));

    McpSchema.CallToolResult result = tools.invoke("list_databases", "alice", Map.of("catalog", " "));

    assertThat(result.isError(), is(false));
    assertThat(text(result), is("{\"catalog\":\"hive\",\"databases\":[\"default\"],\"truncated\":false}"));
  }

  @Test
  public void listCatalogsNamesTheCatalogs() throws Exception {
    when(client.getCatalogs()).thenReturn(List.of("hive"));
    when(client.getCatalog("hive")).thenReturn(new Catalog("hive", "hdfs://nn/warehouse"));

    McpSchema.CallToolResult result = tools.invoke("list_catalogs", "alice", Map.of());

    assertThat(result.isError(), is(false));
    assertThat(text(result), is("{\"catalogs\":[{\"name\":\"hive\",\"default\":true,"
        + "\"description\":null,\"location\":\"hdfs://nn/warehouse\"}],\"truncated\":false}"));
  }

  @Test
  public void describeTableReadsTheCatalogItIsGiven() throws Exception {
    Table orders = tableOf("sales", "orders");
    when(client.getTable("second", "sales", "orders")).thenReturn(orders);
    when(client.getAllTableConstraints(new AllTableConstraintsRequest("sales", "orders", "second")))
        .thenReturn(new SQLAllTableConstraints());

    McpSchema.CallToolResult result = tools.invoke("describe_table", "alice",
        Map.of("catalog", "second", "database", "sales", "table", "orders"));

    assertThat(result.isError(), is(false));
    assertThat(text(result), containsString("\"catalog\":\"second\",\"database\":\"sales\""));
  }

  @Test
  public void partitionStatisticsTakeTheLimitOnlyWithoutNames() throws Exception {
    GetPartitionsByNamesRequest byNames = new GetPartitionsByNamesRequest("@hive#sales", "orders");
    byNames.setNames(List.of("dt=2024"));
    byNames.setSkipColumnSchemaForPartition(true);
    when(client.getTable("hive", "sales", "orders")).thenReturn(tableOf("sales", "orders", "dt"));
    when(client.getPartitionsByNames(byNames)).thenReturn(new GetPartitionsByNamesResult(List.of(new Partition())));
    when(client.listPartitions("hive", "sales", "orders", 2)).thenReturn(List.of(new Partition()));

    assertThat(tools.invoke("get_partition_statistics", "alice", Map.of(
        "database", "sales", "table", "orders", "partitions", List.of("dt=2024"), "limit", 1)).isError(), is(false));
    assertThat(tools.invoke("get_partition_statistics", "alice", Map.of(
        "database", "sales", "table", "orders", "limit", 1)).isError(), is(false));
    assertThat(tools.invoke("get_partition_statistics", "alice", Map.of(
        "database", "sales", "table", "orders", "partitions", List.of("dt=2024"), "limit", 0)).isError(), is(true));
    assertThat(tools.invoke("get_partition_statistics", "alice",
        Map.of("database", "sales", "table", "orders", "limit", 0)).isError(), is(true));
  }

  @Test
  public void anExpressionThatRepeatsAMatchOfNothingIsRefused() throws Exception {
    // The engine of the regular expressions runs such a repetition without reading the name, so no
    // count of readings cuts it off: a group that matches nothing, a backreference to it, an anchor
    for (String expression : List.of(
        "(?:(?:(?:){999}){999}){999}x", "(a?){99999999999}", "()\\1{999999999}x", "(?<e>)\\k<e>{999}x",
        "x\\A{999}x", "x\\z{999}", "a${999}", "^\\G{5}a", "(?:(?:(?:){999,999}){999,999}){999,999}x",
        "(?:(?:){999,}){999,}x", "(a|){2}", "(\\w?){3}", "(?<=\\A){2}", "(?=\\A){3}",
        "(?>(?:)){3}", "(?>\\A\\z){3}")) {
      assertThat(expression,
          text(tools.invoke("search_columns", "alice", Map.of("database", "sales", "column", expression))),
          is("Argument 'column' repeats a part that can match no characters 2 or more times: write it out instead"));
    }

    // A repetition of a part that has to match a character is nothing special, a backreference to a
    // group that matched one is a character too
    holds("hive", "sales", List.of());
    when(client.getDatabase("hive", "sales")).thenReturn(new Database("sales", null, "hdfs://nn/sales", null));
    for (String expression : List.of("id(?:_x)", "user_?id(2)?", "\\d{4}", "[0-9]{3}", "\\p{L}{2}",
        "x{0}", "(a|b)+", "(a){1}", "\\1{1}", "\\b{1}", "a{2}", "a{2,}", "\\d{2,4}", "x{1,5}", "[a-z]{2,}",
        "(ab){2}id", "id(?:_x){02}", "(\\d)\\1{2}", "(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\\10{999}x",
        "\\b(user|order)_id\\b", "(\\d{4})-(\\d{2})", "(?:(?!tmp).)*id", "(?:ab)?(?:cd)?gh",
        "^(?!.*tmp).*$", "(a|b|c)", "(a|)", "(\\d+)?", "(?:\\d\\.)*\\d", "^(?:[a-z]+_)?id$",
        "(?i:ab)?cd", "(?<kind>a|b)_id_\\k<kind>", "\\Qa.b\\E", "\\A{0,2}\\A*\\A+\\z", "(?i)amount",
        "(a\\A)?", "(\\d\\b){0,3}", "(a\\b)?", "a\\b{2}x",
        // The word bounds and the lookarounds with something to look at read the name: the counter cuts them off
        "(?:\\b|$)", "(?:^|\\b)id", "(\\b|^)x(\\b|$)", "(?:(?<=\\W)|^)id(?=\\W|$)", "(?=a)?", "(?<=a)*",
        "(?>a)?", "(?>ab)*c", "\\00?",
        // A backreference to a group that matched a character reads one too; \\B alone is one way like an anchor
        "(a\\b)\\1", "(\\d)\\1{3}", "(?<kind>a|b)(?:\\k<kind>)?", "\\Bfoo", "(?:\\b|\\B)")) {
      assertThat(expression,
          tools.invoke("search_columns", "alice", Map.of("database", "sales", "column", expression)).isError(),
          is(false));
    }
  }

  @Test
  public void anExpressionThatMatchesNothingInMoreThanOneWayIsRefused() throws Exception {
    // Every optional of a part that matches nothing doubles the ways along a row of them, with no
    // reading of the name: thirty of them hang a thread for good
    String tail = "\\z\\A";
    for (String expression : List.of(
        "\\A?", "(a|)?", "(?:\\A|\\A)", "(?<=\\A)?", "(?i:\\A)?", "(\\d*)?x", "(a*)?b",
        "\\A?".repeat(30) + tail, "()\\1?".repeat(30) + tail, "(?:)?".repeat(28) + tail,
        "(?:){0,1}".repeat(26) + tail, "(?:\\A\\A)?".repeat(26) + tail, "(?:\\A|\\A)".repeat(28) + tail,
        "(?:(?:\\A?)?)?".repeat(10) + tail, "(?=)?".repeat(30) + tail,
        "\\A??".repeat(30) + tail, "(?:\\A{0,1}|)".repeat(20) + tail, "\\A?+".repeat(30) + tail,
        // A lookaround, a group of flags only, an empty quote and a backreference to nothing known match nothing too
        "(?!)?", "((?i))?", "(\\Q\\E)?", "(a)(\\12)?", "(\\1)?",
        // A negative lookaround stands its ground where its body fails without reading; an atomic group is read
        "(?<!a)?", "(?!\\A)?", "(?>\\A?\\A?\\A?\\z)", "(?>\\A)?", "(?>())?",
        // A capturing group around an assertion captures nothing, and a backreference to it matches that
        // without reading: its optionals double the ways like any other
        "(\\b)\\1?".repeat(2) + tail, "(?<g>\\b)\\k<g>?".repeat(2) + tail, "((?=a))\\1?".repeat(2) + tail,
        "(?=(\\b))\\1?".repeat(2) + tail, "(a|\\b)\\1?", "(\\ba*)\\1?", "(\\B)\\1?",
        // \\B holds on an empty name without reading a character
        "(\\B)?".repeat(2) + tail, "(?:\\b|\\B)?".repeat(2) + tail,
        // A star over a group that can match nothing: the engine runs the group once for nothing and
        // then the rest without it
        "(a*)*", "(?:a*)*", "(\\w*)*", "(a?)*", "(a|)*", "(?:a|)*", "(.*)*", "(?:.*?)*", "(a*)*?",
        "(?:x|\\z)*", "(?:\\b*)*", "(?:\\A*)*", "(?:()*)*", "(?:\\A)*", "(?!a)*", "(?<!x)*")) {
      assertThat(expression,
          text(tools.invoke("search_columns", "alice", Map.of("database", "sales", "column", expression))),
          is("Argument 'column' can match no characters in more than one way: write it out instead"));
    }
  }

  @Test
  public void anExpressionThatTurnsTheCommentsFlagOnIsRefused() {
    // With the flag on, spaces and comments between a group and its repetition hide it from the reading
    for (String expression : List.of("(?x)(?:(?:) {999}){999}x", "(?ix)(?:) {2}x", "(?xi)(a) {3}")) {
      assertThat(text(tools.invoke("search_columns", "alice", Map.of("database", "sales", "column", expression))),
          is("Argument 'column' turns the COMMENTS flag on: write it without spaces and comments between its "
              + "parts"));
    }
    // The same flag turned off is nothing
    assertThat(text(tools.invoke("search_columns", "alice", Map.of("database", "sales", "column", "(?i-x)(a?){2}"))),
        is("Argument 'column' repeats a part that can match no characters 2 or more times: write it out "
            + "instead"));
  }

  @Test
  public void anExpressionWithAControlCharacterIsRefused() throws Exception {
    // The reading of an expression ends at the character of code zero, wherever it stands in the expression
    String bomb = "(?:(?:(?:(?:){999}){999}){999}){999}x";
    for (String expression : List.of("[^" + (char) 0 + ")]" + bomb, "a" + (char) 0 + bomb, "a\nb", "a\tb")) {
      assertThat(expression, text(tools.invoke("search_columns", "alice",
          Map.of("database", "sales", "column", expression))),
          is("Argument 'column' contains a control character: write it without line breaks and tabs"));
      assertThat(tools.invoke("list_databases", "alice", Map.of("pattern", expression)).isError(), is(true));
    }
    // A closing bracket at the top level stops the reading too; the engine says what is wrong with it
    assertThat(text(tools.invoke("search_columns", "alice", Map.of("database", "sales", "column", "a)"))),
        containsString("Argument 'column' is not a valid regular expression"));
  }

  @Test
  public void anExpressionTheReaderCannotFinishIsRefusedAsInvalid() {
    // A family or a name of a group that does not close ends the reading; the engine says what is wrong
    for (String expression : List.of("\\p{L", "\\P{Nd", "a{\\p{", "\\k<foo", "\\k<")) {
      assertThat(text(assertTimeoutPreemptively(Duration.ofSeconds(5), () -> tools.invoke("search_columns", "alice",
          Map.of("database", "sales", "column", expression)))),
          containsString("Argument 'column' is not a valid regular expression"));
    }
  }

  @Test
  public void aPatternIsMatchedHereAndTakesTheChecksOfTheExpression() throws Exception {
    // The Metastore reads a pattern in its own way: as LIKE on some databases and as a regular
    // expression without any limit under CachedStore, so the names are matched here
    for (String pattern : List.of("(?:(?:(?:){999}){999}){999}x", "(a|){2}", "[fact", "(?x)(a) {2}",
        "a".repeat(1001))) {
      assertThat(pattern,
          tools.invoke("list_tables", "alice", Map.of("database", "sales", "pattern", pattern)).isError(),
          is(true));
      assertThat(pattern, tools.invoke("list_databases", "alice", Map.of("pattern", pattern)).isError(), is(true));
      assertThat(pattern, tools.invoke("search_columns", "alice",
          Map.of("database", "sales", "column", "id", "pattern", pattern)).isError(), is(true));
    }
    verify(client, never()).getDatabases(anyString(), anyString());
    verify(client, never()).getTableMeta(anyString(), anyString(), anyString(), any());
    assertThat(text(tools.invoke("list_tables", "alice", Map.of("database", "sales", "pattern", "[fact"))),
        containsString("Argument 'pattern' is not a valid regular expression"));
    assertThat(text(tools.invoke("list_tables", "alice", Map.of("database", "sales", "pattern", "(a|){2}"))),
        is("Argument 'pattern' repeats a part that can match no characters 2 or more times: write it out instead"));
    assertThat(text(tools.invoke("list_databases", "alice", Map.of("pattern", "(?:\\A|\\A)"))),
        is("Argument 'pattern' can match no characters in more than one way: write it out instead"));
    assertThat(text(tools.invoke("search_columns", "alice", Map.of("database", "sales", "column", "id", "pattern",
        "(?x)(a) {2}"))),
        is("Argument 'pattern' turns the COMMENTS flag on: write it without spaces and comments between its parts"));

    // A regular expression against the whole name, without regard to case; a lone * names everything
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default", "sales", "sales_archive", "staging"));
    assertThat(text(tools.invoke("list_databases", "alice", Map.of("pattern", "SALES"))),
        is("{\"catalog\":\"hive\",\"databases\":[\"sales\"],\"truncated\":false}"));
    assertThat(text(tools.invoke("list_databases", "alice", Map.of("pattern", "^sa.*"))),
        is("{\"catalog\":\"hive\",\"databases\":[\"sales\",\"sales_archive\"],\"truncated\":false}"));
    assertThat(text(tools.invoke("list_databases", "alice", Map.of("pattern", "[ls][at].*"))),
        is("{\"catalog\":\"hive\",\"databases\":[\"sales\",\"sales_archive\",\"staging\"],"
            + "\"truncated\":false}"));
    assertThat(text(tools.invoke("list_databases", "alice", Map.of("pattern", "*"))),
        is("{\"catalog\":\"hive\",\"databases\":[\"default\",\"sales\",\"sales_archive\",\"staging\"],"
            + "\"truncated\":false}"));
  }

  @Test
  public void aTooLongColumnExpressionIsRefused() {
    McpSchema.CallToolResult result = tools.invoke("search_columns", "alice",
        Map.of("database", "sales", "column", "a".repeat(257)));

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("Argument 'column' is longer than 256 characters"));
  }

  @Test
  public void aCostlyColumnExpressionIsRefused() throws Exception {
    holds("hive", "sales", List.of(new TableMeta("sales", "orders", "MANAGED_TABLE")));
    Table wide = tableOf("sales", "orders");
    StorageDescriptor sd = new StorageDescriptor();
    sd.setCols(List.of(new FieldSchema("a".repeat(24), "int", null)));
    wide.setSd(sd);
    when(client.getTableObjectsByName("hive", "sales", List.of("orders"))).thenReturn(List.of(wide));

    // Seven stars over a character split a name of 24 letters in more ways than the counter of readings allows
    McpSchema.CallToolResult result = tools.invoke("search_columns", "alice",
        Map.of("database", "sales", "column", ".*.*.*.*.*.*.*b"));

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("The regular expression of 'column' is too costly to match against orders."
        + "a".repeat(24) + ": simplify it"));
  }

  @Test
  public void searchColumnsContinueAfterATable() throws Exception {
    holds("hive", "sales",
        List.of(
        new TableMeta("sales", "a", "MANAGED_TABLE"), new TableMeta("sales", "b", "MANAGED_TABLE")));
    Table b = tableOf("sales", "b");
    StorageDescriptor sd = new StorageDescriptor();
    sd.setCols(List.of(new FieldSchema("id", "int", null)));
    b.setSd(sd);
    when(client.getTableObjectsByName("hive", "sales", List.of("b"))).thenReturn(List.of(b));

    McpSchema.CallToolResult result = tools.invoke("search_columns", "alice",
        Map.of("database", "sales", "column", "id", "after", "a"));

    assertThat(result.isError(), is(false));
    assertThat(text(result), is("{\"catalog\":\"hive\",\"database\":\"sales\",\"columns\":["
        + "{\"table\":\"b\",\"column\":\"id\",\"type\":\"int\"}],"
        + "\"scanned_tables\":1,\"truncated\":false}"));
  }

  @Test
  public void listPartitionsWithAFilterTakeAtMostAThousand() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(tableOf("sales", "orders", "dt"));
    when(client.listPartitionsByFilter(eq("hive"), eq("sales"), eq("orders"), eq("dt='2024'"), anyInt()))
        .thenReturn(List.of(new Partition()));

    assertThat(tools.invoke("list_partitions", "alice", Map.of(
        "database", "sales", "table", "orders", "filter", "dt='2024'", "limit", 1001)).isError(), is(true));
    assertThat(tools.invoke("list_partitions", "alice", Map.of(
        "database", "sales", "table", "orders", "filter", "dt='2024'", "limit", 1000)).isError(), is(false));
  }

  @Test
  public void aCatalogIsPassedToTheMetastoreInLowerCase() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default"));

    McpSchema.CallToolResult result = tools.invoke("list_databases", "alice", Map.of("catalog", " HIVE "));

    assertThat(text(result), is("{\"catalog\":\"hive\",\"databases\":[\"default\"],\"truncated\":false}"));
  }

  @Test
  public void theNamesOfPartitionsKeepTheirSpaces() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(tableOf("sales", "orders", "dt"));
    when(client.getPartitionsByNames(byNames("dt=2024-01 /country=RU", "dt=2024-01/country=RU ")))
        .thenReturn(new GetPartitionsByNamesResult(List.of(new Partition())));

    // The Metastore escapes no space of a value: a name may end with one, so the names are not trimmed
    McpSchema.CallToolResult result = tools.invoke("get_partition_statistics", "alice", Map.of(
        "database", "sales", "table", "orders",
        "partitions", List.of("dt=2024-01 /country=RU", "dt=2024-01/country=RU ")));

    assertThat(result.isError(), is(false));
    verify(client).getPartitionsByNames(byNames("dt=2024-01 /country=RU", "dt=2024-01/country=RU "));
  }

  @Test
  public void anEmptyListOfPartitionsIsAnError() throws Exception {
    // Not the first partitions: an empty array says nothing else than the argument does
    assertThat(text(tools.invoke("get_partition_statistics", "alice", Map.of(
        "database", "sales", "table", "orders", "partitions", List.of()))),
        is("Argument 'partitions' must name partitions"));
  }

  @Test
  public void aNullListOfPartitionsIsAnArgumentLeftOut() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(tableOf("sales", "orders", "dt"));
    when(client.listPartitionsByFilter("hive", "sales", "orders", "dt='2024'", 101))
        .thenReturn(List.of(new Partition()));
    Map<String, Object> arguments = new HashMap<>();
    arguments.put("database", "sales");
    arguments.put("table", "orders");
    arguments.put("partitions", null);
    arguments.put("filter", "dt='2024'");

    assertThat(tools.invoke("get_partition_statistics", "alice", arguments).isError(), is(false));
  }

  @Test
  public void aTooLongPatternOrFilterIsRefused() throws Exception {
    assertThat(text(tools.invoke("list_tables", "alice", Map.of("database", "sales", "pattern", "a".repeat(1001)))),
        is("Argument 'pattern' is longer than 1000 characters"));
    assertThat(text(tools.invoke("list_partitions", "alice",
        Map.of("database", "sales", "table", "orders", "filter", "dt = '" + "a".repeat(2_000) + "'"))),
        is("Argument 'filter' is longer than 2000 characters"));
    assertThat(text(tools.invoke("get_partition_statistics", "alice",
        Map.of("database", "sales", "table", "orders", "filter", "dt = '" + "a".repeat(2_000) + "'"))),
        is("Argument 'filter' is longer than 2000 characters"));
    assertThat(text(tools.invoke("search_columns", "alice", Map.of("database", "sales", "column", "a".repeat(257)))),
        is("Argument 'column' is longer than 256 characters"));
  }

  @Test
  public void aFilterNestedTooDeepIsRefused() throws Exception {
    // The parser of the Metastore recurses on every parenthesis and overflows its stack from some five hundred
    String filter = "(".repeat(51) + "dt='2024'" + ")".repeat(51);
    assertThat(text(tools.invoke("list_partitions", "alice",
        Map.of("database", "sales", "table", "orders", "filter", filter))),
        is("Argument 'filter' nests more than 50 parentheses"));
    assertThat(text(tools.invoke("get_partition_statistics", "alice",
        Map.of("database", "sales", "table", "orders", "filter", filter))),
        is("Argument 'filter' nests more than 50 parentheses"));
    // Fifty are taken, and so are more parentheses side by side
    when(client.getTable("hive", "sales", "orders")).thenReturn(tableOf("sales", "orders", "dt"));
    when(client.listPartitionsByFilter(eq("hive"), eq("sales"), eq("orders"), anyString(), anyInt()))
        .thenReturn(List.of(new Partition()));
    assertThat(tools.invoke("list_partitions", "alice", Map.of(
        "database", "sales", "table", "orders", "filter", "(".repeat(50) + "dt='2024'" + ")".repeat(50))).isError(),
        is(false));
    assertThat(tools.invoke("list_partitions", "alice", Map.of("database", "sales", "table", "orders", "filter",
        String.join(" OR ", java.util.Collections.nCopies(60, "(dt='2024')")))).isError(), is(false));
  }

  @Test
  public void namesAreLettersDigitsAndUnderscores() throws Exception {
    // A name goes to the Metastore as a pattern of matches() in some of its calls, where % selects a
    // whole catalog and a regular expression runs without any limit under CachedStore
    for (String database : List.of("sal.s", "%", "a|b", "sal-s", "a".repeat(129))) {
      assertThat(text(tools.invoke("list_tables", "alice", Map.of("database", database))),
          is("Argument 'database' must be a name of at most 128 letters, digits and underscores"));
    }
    assertThat(text(tools.invoke("list_tables", "alice", Map.of("database", "sales", "catalog", "hi-ve"))),
        is("Argument 'catalog' must be a name of at most 128 letters, digits and underscores"));
    assertThat(text(tools.invoke("describe_table", "alice", Map.of("database", "sales", "table", "orders.*"))),
        is("Argument 'table' must be a name of at most 128 letters, digits and underscores"));
    assertThat(text(tools.invoke("describe_tables", "alice",
        Map.of("database", "sales", "tables", List.of("orders", "a b")))),
        is("Argument 'tables' must name tables of at most 128 letters, digits and underscores"));
    assertThat(text(tools.invoke("list_partitions", "alice", Map.of("database", "sal.s", "table", "orders"))),
        is("Argument 'database' must be a name of at most 128 letters, digits and underscores"));
    verify(client, never()).getDatabase(anyString(), anyString());
    verify(client, never()).getTableMeta(anyString(), anyString(), anyString(), any());
    // A name as the Metastore keeps them by default goes on, and a catalog in upper case
    when(client.getDatabases("hive_2", ".*")).thenReturn(List.of("default"));
    assertThat(tools.invoke("list_databases", "alice", Map.of("catalog", "HIVE_2")).isError(), is(false));
  }

  @Test
  public void aBadPartitionFilterGetsAHintAboutIn() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(tableOf("sales", "orders", "dt"));
    when(client.listPartitionsByFilter(eq("hive"), eq("sales"), eq("orders"), eq("dt IN ('a')"), anyInt()))
        .thenThrow(new MetaException("Error parsing partition filter: lexer error: no viable alternative"));

    McpSchema.CallToolResult result = tools.invoke("list_partitions", "alice", Map.of(
        "database", "sales", "table", "orders", "filter", "dt IN ('a')"));

    assertThat(result.isError(), is(true));
    assertThat(text(result), containsString("Error parsing partition filter"));
    assertThat(text(result), containsString("(column) IN"));
  }

  @Test
  public void optionalArgumentsDefaultToEverything() throws Exception {
    when(client.listPartitionNames("hive", "sales", "orders", (MetadataTools.DEFAULT_PARTITIONS + 1)))
        .thenReturn(List.of("dt=2024"));

    tools.invoke("list_partitions", "alice", Map.of("database", "sales", "table", "orders"));

    verify(client).listPartitionNames("hive", "sales", "orders", (MetadataTools.DEFAULT_PARTITIONS + 1));
  }

  @Test
  public void listTablesMatchesThePatternHereAndPassesTheTypes() throws Exception {
    // The types are compared by the Metastore; the pattern is a regular expression of this server only
    when(client.getTableMeta("hive", "sales", ".*", List.of("EXTERNAL_TABLE"))).thenReturn(List.of(
        new TableMeta("sales", "orders", "EXTERNAL_TABLE"), new TableMeta("sales", "returns", "EXTERNAL_TABLE")));

    McpSchema.CallToolResult result = tools.invoke("list_tables", "alice", Map.of(
        "database", "sales", "pattern", "OR.*", "table_types", List.of("EXTERNAL_TABLE")));

    assertThat(text(result), is("{\"catalog\":\"hive\",\"database\":\"sales\","
        + "\"tables\":[{\"name\":\"orders\",\"type\":\"EXTERNAL_TABLE\"}],\"truncated\":false}"));
  }

  @Test
  public void listPartitionsKeepsTheOrderOfTheAnswer() throws Exception {
    when(client.listPartitionNames("hive", "sales", "orders", 3))
        .thenReturn(List.of("dt=2024", "dt=2025", "dt=2026"));

    McpSchema.CallToolResult result = tools.invoke("list_partitions", "alice", Map.of(
        "database", "sales", "table", "orders", "limit", 2));

    assertThat(text(result), is("{\"catalog\":\"hive\",\"database\":\"sales\",\"table\":\"orders\","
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
    when(client.getDatabases("hive", ".*")).thenThrow(new MetaException(
        "Could not connect to meta store.\n\tat org.example.Frame.method(Frame.java:1)"));

    McpSchema.CallToolResult result = tools.invoke("list_databases", "alice", Map.of());

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("Metastore request failed: Could not connect to meta store."));
  }

  @Test
  public void anUnexpectedFailureNamesItsException() throws Exception {
    when(client.getDatabases("hive", ".*")).thenThrow(new IllegalStateException());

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
    when(client.getTable("hive", "sales", "missing")).thenThrow(new NoSuchObjectException("sales.missing"));

    McpSchema.CallToolResult result = tools.invoke("describe_table", "alice",
        Map.of("database", "sales", "table", "missing"));

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("Not found: sales.missing"));
  }

  @Test
  public void aDatabaseWithoutTablesIsListedAsEmpty() throws Exception {
    holds("hive", "sales", List.of());
    when(client.getDatabase("hive", "sales")).thenReturn(new Database("sales", null, "hdfs://nn/sales", null));

    McpSchema.CallToolResult result = tools.invoke("list_tables", "alice", Map.of("database", "sales"));

    assertThat(result.isError(), is(false));
    assertThat(text(result), is("{\"catalog\":\"hive\",\"database\":\"sales\",\"tables\":[],"
        + "\"truncated\":false}"));
  }

  @Test
  public void aDatabaseTheMetastoreAnswersWithNothingIsNotFound() throws Exception {
    // The Metastore lists no tables of a database that does not exist, and the client says it with
    // this exception, whatever way inside the Metastore it takes
    holds("hive", "nowhere", List.of());
    when(client.getDatabase("hive", "nowhere")).thenThrow(new NoSuchObjectException("database hive.nowhere"));

    McpSchema.CallToolResult result = tools.invoke("list_tables", "alice", Map.of("database", "nowhere"));

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("Not found: There is no database named hive.nowhere"));
  }

  @Test
  public void aDatabaseIsDescribedThroughTheTool() throws Exception {
    when(client.getDatabase("second", "sales"))
        .thenReturn(new Database("sales", "Orders", "hdfs://nn/sales", Map.of("created_by", "hive")));

    McpSchema.CallToolResult result = tools.invoke("describe_database", "alice",
        Map.of("catalog", "Second", "database", "sales"));

    assertThat(result.isError(), is(false));
    assertThat(text(result), is("{\"catalog\":\"second\",\"database\":\"sales\",\"description\":\"Orders\","
        + "\"location\":\"hdfs://nn/sales\",\"owner\":null,\"owner_type\":null,\"properties\":"
        + "{\"created_by\":\"hive\"},\"other_property_keys\":[]}"));
  }

  @Test
  public void functionsAreListedWithoutPassingThePatternOn() throws Exception {
    GetAllFunctionsResponse all = new GetAllFunctionsResponse();
    all.setFunctions(List.of(function("default", "TOP"), function("sales", "tax")));
    when(client.getAllFunctions()).thenReturn(all);

    McpSchema.CallToolResult result = tools.invoke("list_functions", "alice",
        Map.of("catalog", "HIVE", "pattern", "ta.*"));

    assertThat(text(result), is("{\"catalog\":\"hive\",\"functions\":[{\"database\":\"sales\","
        + "\"name\":\"tax\",\"class_name\":\"org.example.tax\",\"owner\":\"alice\","
        + "\"owner_type\":\"user\",\"type\":\"java\",\"resources\":[],"
        + "\"created_time\":\"2023-11-14T22:13:20Z\"}],\"truncated\":false}"));
    verify(client, never()).getFunctionsRequest(any());
  }

  @Test
  public void storedProceduresAreListedWithoutPassingThePatternOn() throws Exception {
    ListStoredProcedureRequest in = new ListStoredProcedureRequest("hive");
    in.setDbName("sales");
    when(client.getAllStoredProcedures(in)).thenReturn(List.of("CLOSE_DAY", "load_orders"));
    when(client.getStoredProcedure(new StoredProcedureRequest("hive", "sales", "load_orders")))
        .thenReturn(procedure("sales", "load_orders", "TSQL CREATE PROCEDURE load_orders() ..."));

    McpSchema.CallToolResult result = tools.invoke("list_stored_procedures", "alice",
        Map.of("database", "sales", "pattern", "load.*"));

    assertThat(text(result), is("{\"catalog\":\"hive\",\"database\":\"sales\",\"stored_procedures\":[{"
        + "\"database\":\"sales\",\"name\":\"load_orders\",\"owner\":\"bob\",\"dialect\":\"tsql\","
        + "\"kind\":\"procedure\"}],\"truncated\":false}"));
    verify(client, never()).getStoredProcedure(new StoredProcedureRequest("hive", "sales", "CLOSE_DAY"));
  }

  @Test
  public void aStoredProcedureIsReadThroughTheTool() throws Exception {
    when(client.getStoredProcedure(new StoredProcedureRequest("hive", "sales", "close_day")))
        .thenReturn(procedure("sales", "close_day", "TSQL CREATE PROCEDURE close_day() ..."));

    McpSchema.CallToolResult result = tools.invoke("get_stored_procedure", "alice",
        Map.of("database", "sales", "name", "CLOSE_DAY"));

    assertThat(result.isError(), is(false));
    assertThat(text(result), is("{\"catalog\":\"hive\",\"database\":\"sales\",\"name\":\"close_day\","
        + "\"owner\":\"bob\",\"dialect\":\"tsql\",\"kind\":\"procedure\","
        + "\"source\":\"TSQL CREATE PROCEDURE close_day() ...\",\"source_truncated\":false}"));
  }

  @Test
  public void aMissingStoredProcedureIsNotFound() throws Exception {
    for (String spelling : List.of("Missing", "missing", "MISSING")) {
      when(client.getStoredProcedure(new StoredProcedureRequest("hive", "sales", spelling)))
          .thenThrow(new NoSuchObjectException(spelling));
    }

    McpSchema.CallToolResult result = tools.invoke("get_stored_procedure", "alice",
        Map.of("database", "sales", "name", "Missing"));

    assertThat(result.isError(), is(true));
    assertThat(text(result), is("Not found: hive.sales.Missing stored procedure not found"));
  }

  @Test
  public void theToolsOfFunctionsAndProceduresCheckWhatTheyAreGiven() throws Exception {
    assertThat(text(tools.invoke("describe_database", "alice", Map.of("database", "sal.s"))),
        is("Argument 'database' must be a name of at most 128 letters, digits and underscores"));
    assertThat(text(tools.invoke("get_stored_procedure", "alice", Map.of("database", "sales", "name", "orders.*"))),
        is("Argument 'name' must be a name of at most 128 letters, digits and underscores"));
    assertThat(text(tools.invoke("get_stored_procedure", "alice", Map.of("database", "sales"))),
        is("Argument 'name' is required and must not be blank"));
    assertThat(text(tools.invoke("list_functions", "alice", Map.of("database", "sal.s"))),
        is("Argument 'database' must be a name of at most 128 letters, digits and underscores"));
    assertThat(text(tools.invoke("list_functions", "alice", Map.of("catalog", "hi-ve"))),
        is("Argument 'catalog' must be a name of at most 128 letters, digits and underscores"));
    assertThat(text(tools.invoke("list_stored_procedures", "alice", Map.of("pattern", "\\A?"))),
        is("Argument 'pattern' can match no characters in more than one way: write it out instead"));
    verify(client, never()).getStoredProcedure(any());
    verify(client, never()).getAllStoredProcedures(any());
    verify(client, never()).getFunctionsRequest(any());
    verify(client, never()).getAllFunctions();
  }

  @Test
  public void aFailedMetastoreCallIsAnError() throws Exception {
    when(client.getDatabases("hive", ".*")).thenThrow(new TException("connection reset"));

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
    when(client.listPartitionNames(eq("hive"), eq("sales"), eq("orders"), anyInt()))
        .thenReturn(List.of("dt=2024"));

    assertThat(tools.invoke("list_partitions", "alice",
        Map.of("database", "sales", "table", "orders", "limit", 1)).isError(), is(false));
    assertThat(tools.invoke("list_partitions", "alice",
        Map.of("database", "sales", "table", "orders", "limit", MetadataTools.MAX_PARTITIONS)).isError(),
        is(false));
  }

  private static Function function(String database, String name) {
    Function function = new Function(name, database, "org.example." + name.toLowerCase(java.util.Locale.ROOT),
        "alice", PrincipalType.USER, 1_700_000_000, FunctionType.JAVA, List.of());
    function.setCatName("hive");
    return function;
  }

  private static StoredProcedure procedure(String database, String name, String source) {
    return new StoredProcedure(name, database, "hive", "bob", source);
  }

  /** The request the server sends for partitions by names: the catalog is part of the database name. */
  private static GetPartitionsByNamesRequest byNames(String... names) {
    GetPartitionsByNamesRequest request = new GetPartitionsByNamesRequest("@hive#sales", "orders");
    request.setNames(List.of(names));
    request.setSkipColumnSchemaForPartition(true);
    return request;
  }

  private static Table tableOf(String database, String table, String... partitionColumns) {
    Table described = new Table();
    described.setDbName(database);
    described.setTableName(table);
    described.setTableType("MANAGED_TABLE");
    described.setPartitionKeys(Arrays.stream(partitionColumns)
        .map(column -> new FieldSchema(column, "string", null)).collect(Collectors.toList()));
    return described;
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

  /** The tables a database holds, as the list tools and the search for columns both ask for them. */
  private List<TableMeta> holds(String catalog, String database, List<TableMeta> tables) throws Exception {
    when(client.getTableMeta(catalog, database, ".*", null)).thenReturn(tables);
    when(client.getTables(catalog, database, ".*"))
        .thenReturn(tables.stream().map(TableMeta::getTableName).toList());
    return tables;
  }
}
