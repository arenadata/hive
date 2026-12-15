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

import org.apache.hadoop.hive.metastore.IMetaStoreClient;
import org.apache.hadoop.hive.metastore.api.AllTableConstraintsRequest;
import org.apache.hadoop.hive.metastore.api.BinaryColumnStatsData;
import org.apache.hadoop.hive.metastore.api.Catalog;
import org.apache.hadoop.hive.metastore.api.BooleanColumnStatsData;
import org.apache.hadoop.hive.metastore.api.ColumnStatisticsData;
import org.apache.hadoop.hive.metastore.api.ColumnStatisticsObj;
import org.apache.hadoop.hive.metastore.api.Date;
import org.apache.hadoop.hive.metastore.api.DateColumnStatsData;
import org.apache.hadoop.hive.metastore.api.Database;
import org.apache.hadoop.hive.metastore.api.DatabaseType;
import org.apache.hadoop.hive.metastore.api.Decimal;
import org.apache.hadoop.hive.metastore.api.DecimalColumnStatsData;
import org.apache.hadoop.hive.metastore.api.DoubleColumnStatsData;
import org.apache.hadoop.hive.metastore.api.FieldSchema;
import org.apache.hadoop.hive.metastore.api.Function;
import org.apache.hadoop.hive.metastore.api.FunctionType;
import org.apache.hadoop.hive.metastore.api.GetAllFunctionsResponse;
import org.apache.hadoop.hive.metastore.api.GetFunctionsRequest;
import org.apache.hadoop.hive.metastore.api.GetFunctionsResponse;
import org.apache.hadoop.hive.metastore.api.GetPartitionsByNamesRequest;
import org.apache.hadoop.hive.metastore.api.GetPartitionsByNamesResult;
import org.apache.hadoop.hive.metastore.api.ListStoredProcedureRequest;
import org.apache.hadoop.hive.metastore.api.LongColumnStatsData;
import org.apache.hadoop.hive.metastore.api.NoSuchObjectException;
import org.apache.hadoop.hive.metastore.api.Partition;
import org.apache.hadoop.hive.metastore.api.PrincipalType;
import org.apache.hadoop.hive.metastore.api.ResourceType;
import org.apache.hadoop.hive.metastore.api.ResourceUri;
import org.apache.hadoop.hive.metastore.api.SQLAllTableConstraints;
import org.apache.hadoop.hive.metastore.api.SQLCheckConstraint;
import org.apache.hadoop.hive.metastore.api.SQLDefaultConstraint;
import org.apache.hadoop.hive.metastore.api.SQLForeignKey;
import org.apache.hadoop.hive.metastore.api.SQLNotNullConstraint;
import org.apache.hadoop.hive.metastore.api.SQLPrimaryKey;
import org.apache.hadoop.hive.metastore.api.SQLUniqueConstraint;
import org.apache.hadoop.hive.metastore.api.StoredProcedure;
import org.apache.hadoop.hive.metastore.api.StoredProcedureRequest;
import org.apache.hadoop.hive.metastore.api.SerDeInfo;
import org.apache.hadoop.hive.metastore.api.StorageDescriptor;
import org.apache.hadoop.hive.metastore.api.StringColumnStatsData;
import org.apache.hadoop.hive.metastore.api.Table;
import org.apache.hadoop.hive.metastore.api.TableMeta;
import org.apache.hadoop.hive.metastore.api.Timestamp;
import org.apache.hadoop.hive.metastore.api.TimestampColumnStatsData;
import org.apache.hadoop.hive.metastore.api.UnknownDBException;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.time.Instant;
import java.time.Duration;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests {@link MetadataQueries} on a mocked Metastore client.
 */
public class MetadataQueriesTest {
  private static final MetastoreDefaults DEFAULTS =
      new MetastoreDefaults("hive", "__HIVE_DEFAULT_PARTITION__");
  private static final int DEFAULT_STATISTICS = 100;
  private static final String ORC_INPUT = "org.apache.hadoop.hive.ql.io.orc.OrcInputFormat";
  private static final String ORC_OUTPUT = "org.apache.hadoop.hive.ql.io.orc.OrcOutputFormat";
  private static final String ORC_SERDE = "org.apache.hadoop.hive.ql.io.orc.OrcSerde";
  private static final List<String> ORDER_COLUMNS = List.of("id", "name", "amount", "created", "payload");
  private static final List<Map<String, Object>> ORDER_COLUMNS_ROWS = List.of(
      column("id", "int", "identifier"), column("name", "string", null), column("amount", "decimal(10,2)", null),
      column("created", "date", null), column("payload", "binary", null));

  private final IMetaStoreClient client = Mockito.mock(IMetaStoreClient.class);

  @Test
  public void listDatabasesMatchesThePatternHere() throws Exception {
    // The pattern is never passed on: the Metastore reads it in its own way there
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("sales", "sandbox", "default"));

    Map<String, Object> result = MetadataQueries.listDatabases(client, "hive", Pattern.compile("sa.*"));

    assertThat(result.get("databases"), is(List.of("sales", "sandbox")));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void aPatternThatIsNotDoneWithinTheBudgetIsAnError() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("sales", "sandbox", "default"));
    // The clock stands still for the first name and is past the budget for the second one
    AtomicLong readings = new AtomicLong();

    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> MetadataQueries.listDatabases(client, "hive", Pattern.compile(".*a.*"),
            () -> readings.incrementAndGet() <= 2 ? 0L : MetadataQueries.SEARCH_TIME_BUDGET_NANOS + 1));

    assertThat(failure.getMessage(), is("The pattern was not done matching 3 names within the time the call had "
        + "left: write it simpler"));
  }

  @Test
  public void aPatternThatReadsANameTooOftenIsAnError() throws Exception {
    // ((a+)*)*z backtracks without end on a name of a's
    String name = "a".repeat(24);
    when(client.getDatabases("hive", ".*")).thenReturn(List.of(name));

    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> MetadataQueries.listDatabases(client, "hive", Pattern.compile("((a+)*)*z")));

    assertThat(failure.getMessage(), is("The regular expression of 'pattern' is too costly to match against " + name
        + ": simplify it"));
  }

  @Test
  public void listDatabasesCutsTheAnswerAtTheLimit() throws Exception {
    List<String> names = new ArrayList<>();
    for (int i = 0; i <= MetadataQueries.MAX_DATABASES; i++) {
      names.add("db" + i);
    }
    when(client.getDatabases("hive", ".*")).thenReturn(names);

    Map<String, Object> result = MetadataQueries.listDatabases(client, "hive", null);

    assertThat(((List<?>) result.get("databases")).size(), is(MetadataQueries.MAX_DATABASES));
    assertThat(result.get("truncated"), is(true));
  }

  @Test
  public void listTablesReturnsNamesAndTypes() throws Exception {
    holds("hive", "sales",
        List.of(
        new TableMeta("sales", "orders", "MANAGED_TABLE"),
        new TableMeta("sales", "events", "EXTERNAL_TABLE")));

    Map<String, Object> result = MetadataQueries.listTables(client, "hive", "sales", null, null);

    assertThat(result.get("catalog"), is("hive"));
    assertThat(result.get("database"), is("sales"));
    assertThat(result.get("tables"), is(List.of(
        Map.of("name", "orders", "type", "MANAGED_TABLE"),
        Map.of("name", "events", "type", "EXTERNAL_TABLE"))));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void listTablesMatchesThePatternHere() throws Exception {
    holds("hive", "sales",
        List.of(
        new TableMeta("sales", "orders", "MANAGED_TABLE"),
        new TableMeta("sales", "events", "EXTERNAL_TABLE"),
        new TableMeta("sales", "returns", "MANAGED_TABLE")));

    Map<String, Object> result =
        MetadataQueries.listTables(client, "hive", "sales", Pattern.compile("^e.*s$"), null);

    assertThat(result.get("tables"), is(List.of(Map.of("name", "events", "type", "EXTERNAL_TABLE"))));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void listTablesPassesTheTypeFilterToTheMetastore() throws Exception {
    when(client.getTableMeta("hive", "sales", ".*", List.of("EXTERNAL_TABLE")))
        .thenReturn(List.of(new TableMeta("sales", "events", "EXTERNAL_TABLE")));

    Map<String, Object> result =
        MetadataQueries.listTables(client, "hive", "sales", null, List.of("EXTERNAL_TABLE"));

    assertThat(result.get("tables"), is(List.of(Map.of("name", "events", "type", "EXTERNAL_TABLE"))));
  }

  @Test
  public void listTablesCutsTheAnswerAtTheLimit() throws Exception {
    List<TableMeta> tables = new ArrayList<>();
    for (int i = 0; i <= MetadataQueries.MAX_TABLES; i++) {
      tables.add(new TableMeta("sales", "t" + i, "MANAGED_TABLE"));
    }
    holds("hive", "sales", tables);

    Map<String, Object> result = MetadataQueries.listTables(client, "hive", "sales", null, null);

    assertThat(((List<?>) result.get("tables")).size(), is(MetadataQueries.MAX_TABLES));
    assertThat(result.get("truncated"), is(true));
  }

  @Test
  public void listDatabasesNameACatalogThatDoesNotExist() throws Exception {
    // The Metastore answers a catalog that does not exist like one without databases
    when(client.getDatabases("hive", ".*")).thenReturn(List.of());
    when(client.getCatalog("hive")).thenThrow(new NoSuchObjectException("No catalog hive"));

    assertThrows(NoSuchObjectException.class, () -> MetadataQueries.listDatabases(client, "hive", null));
  }

  @Test
  public void listDatabasesOfACatalogWithoutDatabasesAreAnEmptyAnswer() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of());
    when(client.getCatalog("hive")).thenReturn(new Catalog("hive", "hdfs://nn/warehouse"));

    Map<String, Object> result = MetadataQueries.listDatabases(client, "hive", null);

    assertThat(result, is(Map.of("catalog", "hive", "databases", List.of(), "truncated", false)));
  }

  @Test
  public void anEmptyListNamesADatabaseThatDoesNotExist() throws Exception {
    holds("hive", "nowhere", List.of());
    when(client.getDatabase("hive", "nowhere"))
        .thenThrow(new NoSuchObjectException("There is no database named nowhere"));

    assertThrows(NoSuchObjectException.class,
        () -> MetadataQueries.listTables(client, "hive", "nowhere", null, null));
  }

  @Test
  public void aDatabaseWithoutTablesIsAnEmptyAnswer() throws Exception {
    holds("hive", "sales", List.of());
    when(client.getDatabase("hive", "sales")).thenReturn(new Database("sales", null, "hdfs://nn/sales", null));

    Map<String, Object> result = MetadataQueries.listTables(client, "hive", "sales", null, null);

    assertThat(result, is(Map.of("catalog", "hive", "database", "sales", "tables", List.of(), "truncated", false)));
  }

  @Test
  public void anEmptySearchNamesADatabaseThatDoesNotExist() throws Exception {
    holds("hive", "nowhere", List.of());
    when(client.getDatabase("hive", "nowhere"))
        .thenThrow(new NoSuchObjectException("There is no database named nowhere"));

    assertThrows(NoSuchObjectException.class,
        () -> MetadataQueries.searchColumns(client, "hive", "nowhere", Pattern.compile("id"), null, null, null));
  }

  @Test
  public void describeTableReturnsSchemaAndStorage() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());

    Map<String, Object> result = MetadataQueries.describeTable(client, DEFAULTS, "hive", "sales", "orders");

    assertThat(result.get("catalog"), is("hive"));
    assertThat(result.get("database"), is("sales"));
    assertThat(result.get("table"), is("orders"));
    assertThat(result.get("type"), is("MANAGED_TABLE"));
    assertThat(result.get("comment"), is("Customer orders"));
    assertThat(result.get("owner"), is("etl"));
    assertThat(result.get("created_time"), is("2023-11-14T22:13:20Z"));
    assertThat(result.get("location"), is("hdfs://nn/warehouse/sales.db/orders"));
    assertThat(result.get("input_format"), is(ORC_INPUT));
    assertThat(result.get("output_format"), is(ORC_OUTPUT));
    assertThat(result.get("serde_library"), is(ORC_SERDE));
    assertThat(result.get("columns"), is(List.of(
        column("id", "int", "identifier"),
        column("name", "string", null),
        column("amount", "decimal(10,2)", null),
        column("created", "date", null),
        column("payload", "binary", null))));
    assertThat(result.get("partition_columns"), is(List.of(
        column("dt", "string", "day"),
        column("country", "string", null))));
    assertThat(result.get("bucket_columns"), is(nullValue()));
  }

  @Test
  public void describeTableReturnsBucketing() throws Exception {
    Table table = ordersTable();
    table.getSd().setNumBuckets(4);
    table.getSd().setBucketCols(List.of("id"));
    when(client.getTable("hive", "sales", "orders")).thenReturn(table);

    Map<String, Object> result = MetadataQueries.describeTable(client, DEFAULTS, "hive", "sales", "orders");

    assertThat(result.get("bucket_count"), is(4));
    assertThat(result.get("bucket_columns"), is(List.of("id")));
  }

  @Test
  public void describeTableExposesOnlyKnownPropertyValues() throws Exception {
    Map<String, String> parameters = new LinkedHashMap<>();
    parameters.put("numRows", "42");
    parameters.put("transient_lastDdlTime", "1700000000");
    parameters.put("comment", "Customer orders");
    parameters.put("aws.secret.key", "s3cr3t");
    parameters.put("spark.sql.create.version", "3.5.0");
    Table table = ordersTable();
    table.setParameters(parameters);
    when(client.getTable("hive", "sales", "orders")).thenReturn(table);

    Map<String, Object> result = MetadataQueries.describeTable(client, DEFAULTS, "hive", "sales", "orders");

    assertThat(result.get("properties"),
        is(Map.of("numRows", "42", "transient_lastDdlTime", "1700000000")));
    assertThat((List<String>) result.get("other_property_keys"),
        containsInAnyOrder("aws.secret.key", "spark.sql.create.version"));
  }

  @Test
  public void describeTableOmitsTheConstraintsOfATableWithoutAny() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.getAllTableConstraints(new AllTableConstraintsRequest("sales", "orders", "hive")))
        .thenReturn(new SQLAllTableConstraints());

    Map<String, Object> result = MetadataQueries.describeTable(client, DEFAULTS, "hive", "sales", "orders");

    assertThat(result.containsKey("constraints"), is(false));
    verify(client).getAllTableConstraints(new AllTableConstraintsRequest("sales", "orders", "hive"));
  }

  @Test
  public void describeTableReturnsTheConstraintsGroupedByKind() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setPrimaryKeys(List.of(primaryKey("name", 2, "orders_pk"), primaryKey("id", 1, "orders_pk")));
    constraints.setUniqueConstraints(List.of(unique("amount", 1, "orders_amount")));
    constraints.setNotNullConstraints(List.of(notNull("id", "orders_id"), notNull("created", "orders_created")));
    constraints.setForeignKeys(List.of(
        foreignKey("id", 2, "orders_customer", "customers", "region"),
        foreignKey("name", 1, "orders_customer", "customers", "id")));
    constraints.setCheckConstraints(List.of(check("amount", "amount > 0", "orders_amount_positive")));
    constraints.setDefaultConstraints(List.of(defaultOf("created", "current_timestamp()", "orders_created")));
    when(client.getAllTableConstraints(any(AllTableConstraintsRequest.class))).thenReturn(constraints);

    Map<String, Object> result = MetadataQueries.describeTable(client, DEFAULTS, "hive", "sales", "orders");

    assertThat(result.get("constraints"), is(Map.of(
        "primary_keys", List.of(Map.of("name", "orders_pk", "columns", List.of("id", "name"))),
        "unique_keys", List.of(Map.of("name", "orders_amount", "columns", List.of("amount"))),
        "not_null", List.of("created", "id"),
        "foreign_keys", List.of(Map.of("name", "orders_customer", "columns", List.of("name", "id"),
            "references", Map.of("database", "sales", "table", "customers", "columns", List.of("id", "region")))),
        "checks", List.of(Map.of("name", "orders_amount_positive", "expression", "amount > 0")),
        "defaults", List.of(Map.of("column", "created", "value", "current_timestamp()")))));
  }

  @Test
  public void describeTableKeepsTheEmptyKindsOfConstraintsOut() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setNotNullConstraints(List.of(notNull("id", "orders_id")));
    when(client.getAllTableConstraints(any(AllTableConstraintsRequest.class))).thenReturn(constraints);

    Map<String, Object> result = MetadataQueries.describeTable(client, DEFAULTS, "hive", "sales", "orders");

    assertThat(result.get("constraints"), is(Map.of("not_null", List.of("id"))));
  }

  @Test
  public void describeTableNamesAKeyWithoutANameByItsColumnsOnly() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setUniqueConstraints(List.of(unique("amount", 1, null)));
    constraints.setForeignKeys(List.of(foreignKey("name", 1, null, "customers", "id")));
    when(client.getAllTableConstraints(any(AllTableConstraintsRequest.class))).thenReturn(constraints);

    Map<String, Object> result = MetadataQueries.describeTable(client, DEFAULTS, "hive", "sales", "orders");

    assertThat(result.get("constraints"), is(Map.of(
        "unique_keys", List.of(Map.of("columns", List.of("amount"))),
        "foreign_keys", List.of(Map.of("columns", List.of("name"),
            "references", Map.of("database", "sales", "table", "customers", "columns", List.of("id")))))));
  }

  @Test
  public void listPartitionsReturnsNamesAndReportsTruncation() throws Exception {
    when(client.listPartitionNames("hive", "sales", "orders", 3))
        .thenReturn(List.of("dt=2024/country=RU", "dt=2024/country=US", "dt=2025/country=RU"));

    Map<String, Object> result = MetadataQueries.listPartitions(client, DEFAULTS, "hive", "sales", "orders", null, 2);

    assertThat(result.get("partitions"), is(List.of("dt=2024/country=RU", "dt=2024/country=US")));
    assertThat(result.get("truncated"), is(true));
  }

  @Test
  public void listPartitionsNameADatabaseThatDoesNotExist() throws Exception {
    // The Metastore lists no partitions of a database or a table that does not exist
    when(client.listPartitionNames("hive", "nowhere", "orders", 3)).thenReturn(List.of());
    when(client.getTable("hive", "nowhere", "orders")).thenThrow(new NoSuchObjectException("nowhere.orders"));

    assertThrows(NoSuchObjectException.class,
        () -> MetadataQueries.listPartitions(client, DEFAULTS, "hive", "nowhere", "orders", null, 2));
  }

  @Test
  public void listPartitionsOfATableWithoutPartitionsAreAnEmptyAnswer() throws Exception {
    when(client.listPartitionNames("hive", "sales", "orders", 3)).thenReturn(List.of());
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());

    Map<String, Object> result = MetadataQueries.listPartitions(client, DEFAULTS, "hive", "sales", "orders", null, 2);

    assertThat(result, is(Map.of(
        "catalog", "hive", "database", "sales", "table", "orders", "partitions", List.of(), "truncated", false)));
  }

  @Test
  public void listPartitionsPassesTheFilterToTheMetastore() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.listPartitionsByFilter("hive", "sales", "orders", "dt='2024' AND country LIKE 'R%'",  3))
        .thenReturn(List.of(partition("2024", "RU"), partition("2024", "RS")));

    Map<String, Object> result = MetadataQueries.listPartitions(
        client, DEFAULTS, "hive", "sales", "orders", "dt='2024' AND country LIKE 'R%'", 2);

    assertThat(result.get("partitions"), is(List.of("dt=2024/country=RU", "dt=2024/country=RS")));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void listPartitionsReportsTruncationWithAFilter() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.listPartitionsByFilter("hive", "sales", "orders", "dt='2024'",  3))
        .thenReturn(List.of(partition("2024", "RU"), partition("2024", "US"), partition("2024", "GB")));

    Map<String, Object> result =
        MetadataQueries.listPartitions(client, DEFAULTS, "hive", "sales", "orders", "dt='2024'", 2);

    assertThat(result.get("partitions"), is(List.of("dt=2024/country=RU", "dt=2024/country=US")));
    assertThat(result.get("truncated"), is(true));
  }

  @Test
  public void listPartitionsNamesANullValueOfAFilteredPartition() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.listPartitionsByFilter("hive", "sales", "orders", "dt='2024'",  6))
        .thenReturn(List.of(partition("2024", null)));

    Map<String, Object> result =
        MetadataQueries.listPartitions(client, DEFAULTS, "hive", "sales", "orders", "dt='2024'", 5);

    assertThat(result.get("partitions"), is(List.of("dt=2024/country=__HIVE_DEFAULT_PARTITION__")));
  }

  @Test
  public void listPartitionsReportsAnUntruncatedAnswer() throws Exception {
    when(client.listPartitionNames("hive", "sales", "orders", 6))
        .thenReturn(List.of("dt=2024/country=RU"));

    Map<String, Object> result = MetadataQueries.listPartitions(client, DEFAULTS, "hive", "sales", "orders", null, 5);

    assertThat(result.get("partitions"), is(List.of("dt=2024/country=RU")));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void listPartitionsNamesFilteredValuesTheWayTheMetastoreDoes() throws Exception {
    Table table = ordersTable();
    table.setPartitionKeys(List.of(new FieldSchema("dt", "string", null), new FieldSchema("Country", "string", null)));
    when(client.getTable("hive", "sales", "orders")).thenReturn(table);
    when(client.listPartitionsByFilter("hive", "sales", "orders", "dt='2024%2F05'",  6))
        .thenReturn(List.of(partition("2024/05", "U S=A")));

    Map<String, Object> result = MetadataQueries.listPartitions(
        client, DEFAULTS, "hive", "sales", "orders", "dt='2024%2F05'", 5);

    // A space stays as it is: the Metastore escapes the characters of a path, and a space is none
    assertThat(result.get("partitions"), is(List.of("dt=2024%2F05/country=U S%3DA")));
  }

  @Test
  public void searchColumnsFindsTheColumnsWhoseNamesMatchInclusionAndCase() throws Exception {
    Table customers = ordersTable();
    customers.setTableName("customers");
    customers.getSd().setCols(List.of(
        new FieldSchema("customer_id", "int", "the customer"), new FieldSchema("NAME", "string", null)));
    customers.setPartitionKeys(List.of(new FieldSchema("country", "string", null)));
    holds("hive", "sales",
        List.of(
        new TableMeta("sales", "orders", "MANAGED_TABLE"), new TableMeta("sales", "customers", "EXTERNAL_TABLE")));
    when(client.getTableObjectsByName("hive", "sales", List.of("customers", "orders")))
        .thenReturn(List.of(ordersTable(), customers));

    Map<String, Object> result = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("id|name|country", Pattern.CASE_INSENSITIVE), null, null, null);

    assertThat(result, is(Map.of(
        "catalog", "hive", "database", "sales",
        "columns", List.of(
            row("table", "customers", "column", "customer_id", "type", "int", "comment", "the customer"),
            row("table", "customers", "column", "NAME", "type", "string"),
            row("table", "customers", "column", "country", "type", "string", "partition_column", true),
            row("table", "orders", "column", "id", "type", "int", "comment", "identifier"),
            row("table", "orders", "column", "name", "type", "string"),
            row("table", "orders", "column", "country", "type", "string", "partition_column", true)),
        "scanned_tables", 2, "truncated", false)));
  }

  @Test
  public void searchColumnsMatchThePatternHereAndPassTheTypesToTheMetastore() throws Exception {
    // The pattern is never passed on: the Metastore reads it in its own way there
    when(client.getTableMeta("hive", "sales", ".*", List.of("EXTERNAL_TABLE"))).thenReturn(List.of(
        new TableMeta("sales", "orders", "EXTERNAL_TABLE"), new TableMeta("sales", "returns", "EXTERNAL_TABLE")));
    when(client.getTableObjectsByName("hive", "sales", List.of("orders")))
        .thenReturn(List.of(tableOf("orders", new FieldSchema("id", "int", null))));

    Map<String, Object> result = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("id"), Pattern.compile("or.*"), List.of("EXTERNAL_TABLE"), null);

    assertThat(result, is(Map.of("catalog", "hive", "database", "sales",
        "columns", List.of(row("table", "orders", "column", "id", "type", "int")),
        "scanned_tables", 1, "truncated", false)));
  }

  @Test
  public void searchColumnsReadTheTablesInBatchesAndScanAtMostAThousand() throws Exception {
    List<TableMeta> metas = new ArrayList<>();
    for (int i = 0; i <= MetadataQueries.MAX_SEARCHED_TABLES; i++) {
      metas.add(new TableMeta("sales", "t" + i, "MANAGED_TABLE"));
    }
    holds("hive", "sales", metas);
    when(client.getTableObjectsByName(eq("hive"), eq("sales"), anyList())).thenAnswer(call -> {
      List<Table> tables = new ArrayList<>();
      for (String name : (List<String>) call.getArgument(2)) {
        tables.add(tableOf(name, new FieldSchema("value", "int", null)));
      }
      return tables;
    });

    Map<String, Object> result =
        MetadataQueries.searchColumns(client, "hive", "sales", Pattern.compile("id"), null, null, null);

    ArgumentCaptor<List<String>> batches = ArgumentCaptor.forClass(List.class);
    verify(client, times(11)).getTableObjectsByName(eq("hive"), eq("sales"), batches.capture());
    List<List<String>> asked = batches.getAllValues();
    // The first batch is small: its duration tells how large the next ones may be
    assertThat(asked.get(0).size(), is(5));
    assertThat(asked.get(0).get(0), is("t0"));
    for (List<String> batch : asked.subList(1, 10)) {
      assertThat(batch.size(), is(MetadataQueries.SEARCH_BATCH));
    }
    assertThat(asked.get(10).size(), is(95));
    assertThat(result.get("truncated"), is(true));
    assertThat(result.get("scanned_tables"), is(MetadataQueries.MAX_SEARCHED_TABLES));
  }

  @Test
  public void searchColumnsCutTheAnswerAtTwoThousandColumns() throws Exception {
    List<FieldSchema> wide = new ArrayList<>();
    for (int i = 0; i <= MetadataQueries.MAX_FOUND_COLUMNS; i++) {
      wide.add(new FieldSchema("id" + i, "int", null));
    }
    Table table = ordersTable();
    table.getSd().setCols(wide);
    table.setPartitionKeys(List.of());
    holds("hive", "sales", List.of(new TableMeta("sales", "orders", "MANAGED_TABLE")));
    when(client.getTableObjectsByName("hive", "sales", List.of("orders"))).thenReturn(List.of(table));

    Map<String, Object> result =
        MetadataQueries.searchColumns(client, "hive", "sales", Pattern.compile("^id"), null, null, null);

    assertThat(((List<?>) result.get("columns")).size(), is(MetadataQueries.MAX_FOUND_COLUMNS));
    assertThat(result.get("truncated"), is(true));
    assertThat(result.get("scanned_tables"), is(1));
  }

  @Test
  public void describeTablesReturnsTheColumnsOfEveryTableInTheOrderAsked() throws Exception {
    Table events = ordersTable();
    events.setTableName("events");
    events.setTableType("EXTERNAL_TABLE");
    events.setParameters(Map.of());
    events.setPartitionKeys(List.of());
    when(client.getTableObjectsByName("hive", "sales", List.of("orders", "events", "nope")))
        .thenReturn(List.of(events, ordersTable()));

    Map<String, Object> result =
        MetadataQueries.describeTables(client, "hive", "sales", List.of("orders", "events", "nope"));

    assertThat(result, is(Map.of(
        "catalog", "hive", "database", "sales",
        "tables", List.of(
            row("table", "orders", "type", "MANAGED_TABLE", "comment", "Customer orders",
                "columns", ORDER_COLUMNS_ROWS,
                "partition_columns", List.of(column("dt", "string", "day"), column("country", "string", null))),
            row("table", "events", "type", "EXTERNAL_TABLE", "comment", null,
                "columns", ORDER_COLUMNS_ROWS, "partition_columns", List.of())),
        "missing", List.of("nope"))));
  }

  @Test
  public void describeTablesReturnTheTextOfAView() throws Exception {
    Table view = ordersTable();
    view.setTableName("big_orders");
    view.setTableType("VIRTUAL_VIEW");
    view.setViewOriginalText("select * from orders where amount > 100");
    when(client.getTableObjectsByName("hive", "sales", List.of("big_orders"))).thenReturn(List.of(view));

    Map<String, Object> result = MetadataQueries.describeTables(client, "hive", "sales", List.of("big_orders"));

    List<?> tables = (List<?>) result.get("tables");
    assertThat(((Map<?, ?>) tables.get(0)).get("view_text"), is("select * from orders where amount > 100"));
    assertThat(result.containsKey("missing"), is(false));
  }

  @Test
  public void describeTablesOfNamesThatAllMissReturnNoTable() throws Exception {
    when(client.getTableObjectsByName("hive", "sales", List.of("nope"))).thenReturn(List.of());

    Map<String, Object> result = MetadataQueries.describeTables(client, "hive", "sales", List.of("nope"));

    assertThat(result, is(Map.of(
        "catalog", "hive", "database", "sales", "tables", List.of(), "missing", List.of("nope"))));
  }

  @Test
  public void partitionStatisticsComeFromTheParametersOfTheNamedPartitions() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.getPartitionsByNames(byNames("dt=2024/country=RU", "dt=2024/country=US")))
        .thenReturn(found(statisticsPartition("2024", "RU", "numRows", "1200", "rawDataSize", "4800", "numFiles", "2"),
            statisticsPartition("2024", "US", "numRows", "300")));

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(client, DEFAULTS, "hive", "sales", "orders",
        List.of("dt=2024/country=RU", "dt=2024/country=US"), null, null, DEFAULT_STATISTICS);

    assertThat(result, is(Map.of(
        "catalog", "hive", "database", "sales", "table", "orders", "truncated", false,
        "partitions", List.of(
            row("partition", "dt=2024/country=RU", "row_count", "1200", "raw_data_size", "4800", "num_files", "2"),
            row("partition", "dt=2024/country=US", "row_count", "300")))));
  }

  @Test
  public void partitionStatisticsNameThePartitionsThatAreMissing() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.getPartitionsByNames(byNames("dt=2024/country=RU", "dt=2025/country=RU")))
        .thenReturn(found(statisticsPartition("2024", "RU", "numRows", "1200")));

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(client, DEFAULTS, "hive", "sales", "orders",
        List.of("dt=2024/country=RU", "dt=2025/country=RU"), null, null, DEFAULT_STATISTICS);

    assertThat(((List<?>) result.get("partitions")).size(), is(1));
    assertThat(result.get("missing"), is(List.of("dt=2025/country=RU")));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void partitionStatisticsAreSelectedByTheFilter() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    List<Partition> selected = new ArrayList<>();
    for (int i = 0; i <= 5; i++) {
      selected.add(statisticsPartition("2024", "R" + i, "numRows", Integer.toString(i)));
    }
    when(client.listPartitionsByFilter("hive", "sales", "orders", "country LIKE 'R%'",  6)).thenReturn(selected);

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(client, DEFAULTS, "hive", "sales", "orders",
        null, "country LIKE 'R%'", null, 5);

    assertThat(result.get("partitions"), is(List.of(
        row("partition", "dt=2024/country=R0", "row_count", "0"),
        row("partition", "dt=2024/country=R1", "row_count", "1"),
        row("partition", "dt=2024/country=R2", "row_count", "2"),
        row("partition", "dt=2024/country=R3", "row_count", "3"),
        row("partition", "dt=2024/country=R4", "row_count", "4"))));
    assertThat(result.get("truncated"), is(true));
    assertThat(result.containsKey("missing"), is(false));
  }

  @Test
  public void partitionStatisticsAreTakenFromTheFirstPartitionsWithoutASelection() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.listPartitions("hive", "sales", "orders", 4))
        .thenReturn(List.of(statisticsPartition("2024", "RU", "numRows", "1200")));

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(client, DEFAULTS, "hive", "sales", "orders",
        null, null, null, 3);

    assertThat(result.get("partitions"),
        is(List.of(row("partition", "dt=2024/country=RU", "row_count", "1200"))));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void partitionStatisticsCoverTheColumnsAskedFor() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.listPartitions("hive", "sales", "orders", 101))
        .thenReturn(List.of(statisticsPartition("2024", "RU", "numRows", "1200")));
    when(client.getPartitionColumnStatistics("hive", "sales", "orders", List.of("dt=2024/country=RU"),
        List.of("amount"), null))
        .thenReturn(Map.of("dt=2024/country=RU", List.of(decimalStats("amount", "0.50", "99.99", 1L, 50L))));

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(client, DEFAULTS, "hive", "sales", "orders",
        null, null, List.of("amount"), 100);

    assertThat(result.get("partitions"), is(List.of(row("partition", "dt=2024/country=RU", "row_count", "1200",
        "column_statistics", List.of(
            statsRow("amount", "decimal(10,2)", "null_count", 1L, "distinct_count", 50L,
                "low_value", "0.50", "high_value", "99.99"))))));
  }

  @Test
  public void partitionStatisticsRejectAColumnTheTableLacks() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());

    assertThrows(IllegalArgumentException.class, () -> MetadataQueries.getPartitionStatistics(
        client, DEFAULTS, "hive", "sales", "orders", null, null, List.of("amount", "no_such_column"), 100));
  }

  @Test
  public void partitionStatisticsOfAnUnpartitionedTableAreAnError() throws Exception {
    Table table = ordersTable();
    table.setPartitionKeys(List.of());
    when(client.getTable("hive", "sales", "orders")).thenReturn(table);

    assertThrows(IllegalArgumentException.class, () -> MetadataQueries.getPartitionStatistics(
        client, DEFAULTS, "hive", "sales", "orders", null, null, null, 100));
  }

  @Test
  public void tableStatisticsCoverTheSupportedColumnTypes() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.getTableColumnStatistics(eq("hive"), eq("sales"), eq("orders"), eq(ORDER_COLUMNS), isNull()))
        .thenReturn(List.of(
            longStats("id", 1L, 999L, 3L, 100L),
            stringStats("name", 40L, 12.5, 0L, 80L),
            decimalStats("amount", "0.50", "99.99", 1L, 50L),
            dateStats("created", "2024-01-01", "2024-12-31", 0L, 10L),
            binaryStats("payload", 4096L, 1024.0, 0L)));

    Map<String, Object> result = MetadataQueries.getTableStatistics(client, "hive", "sales", "orders");

    assertThat(result.get("catalog"), is("hive"));
    assertThat(result.get("database"), is("sales"));
    assertThat(result.get("table"), is("orders"));
    assertThat(result.get("row_count"), is("42"));
    assertThat(result.get("column_statistics"), is(List.of(
        statsRow("id", "int", "null_count", 3L, "distinct_count", 100L, "low_value", "1", "high_value", "999"),
        statsRow("name", "string", "null_count", 0L, "distinct_count", 80L, "avg_length", 12.5, "max_length", 40L),
        statsRow("amount", "decimal(10,2)", "null_count", 1L, "distinct_count", 50L,
            "low_value", "0.50", "high_value", "99.99"),
        statsRow("created", "date", "null_count", 0L, "distinct_count", 10L,
            "low_value", "2024-01-01", "high_value", "2024-12-31"),
        statsRow("payload", "binary", "null_count", 0L, "avg_length", 1024.0, "max_length", 4096L))));
  }

  @Test
  public void tableStatisticsCoverDoubleBooleanAndTimestamp() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.getTableColumnStatistics(eq("hive"), eq("sales"), eq("orders"), eq(ORDER_COLUMNS), isNull()))
        .thenReturn(List.of(
            doubleStats("id", 0.5, 9.5, 2L, 7L),
            timestampStats("name", "2024-01-01T00:00:00Z", "2024-12-31T23:59:59Z", 1L, 5L),
            booleanStats("amount", 30L, 10L, 2L)));

    Map<String, Object> result = MetadataQueries.getTableStatistics(client, "hive", "sales", "orders");

    assertThat(result.get("column_statistics"), is(List.of(
        statsRow("id", "int", "null_count", 2L, "distinct_count", 7L, "low_value", "0.5", "high_value", "9.5"),
        statsRow("name", "string", "null_count", 1L, "distinct_count", 5L,
            "low_value", "2024-01-01T00:00:00Z", "high_value", "2024-12-31T23:59:59Z"),
        statsRow("amount", "decimal(10,2)", "null_count", 2L, "true_count", 30L, "false_count", 10L))));
  }

  @Test
  public void tableStatisticsKeepUnsetValuesOut() throws Exception {
    Table table = ordersTable();
    table.setParameters(Map.of());
    when(client.getTable("hive", "sales", "orders")).thenReturn(table);
    when(client.getTableColumnStatistics(eq("hive"), eq("sales"), eq("orders"), eq(ORDER_COLUMNS), isNull()))
        .thenReturn(List.of(longStats("id", null, null, 0L, 0L)));

    Map<String, Object> result = MetadataQueries.getTableStatistics(client, "hive", "sales", "orders");

    assertThat(result.get("column_statistics"),
        is(List.of(statsRow("id", "int", "null_count", 0L, "distinct_count", 0L))));
    assertThat(result.get("row_count"), is(nullValue()));
  }

  private static Partition statisticsPartition(String day, String country, String... parameters) {
    Partition partition = partition(day, country);
    Map<String, String> values = new LinkedHashMap<>();
    for (int i = 0; i < parameters.length; i += 2) {
      values.put(parameters[i], parameters[i + 1]);
    }
    partition.setParameters(values);
    return partition;
  }

  private static Map<String, Object> row(Object... pairs) {
    Map<String, Object> row = new LinkedHashMap<>();
    for (int i = 0; i < pairs.length; i += 2) {
      row.put((String) pairs[i], pairs[i + 1]);
    }
    return row;
  }

  /** The request the client sends for partitions by names: the catalog is part of the database name. */
  private static GetPartitionsByNamesResult found(Partition... partitions) {
    return new GetPartitionsByNamesResult(List.of(partitions));
  }

  private static GetPartitionsByNamesRequest byNames(String... names) {
    GetPartitionsByNamesRequest request = new GetPartitionsByNamesRequest("@hive#sales", "orders");
    request.setNames(List.of(names));
    request.setSkipColumnSchemaForPartition(true);
    return request;
  }

  private static Table tableOf(String name, FieldSchema... schema) {
    Table table = ordersTable();
    table.setTableName(name);
    table.setPartitionKeys(List.of());
    StorageDescriptor sd = new StorageDescriptor();
    sd.setCols(List.of(schema));
    table.setSd(sd);
    return table;
  }

  private static final int SEARCH_TABLE_WIDTH = 700;

  private static Table wideTable(String name, int columns) {
    List<FieldSchema> schema = new ArrayList<>();
    for (int i = 0; i < columns; i++) {
      schema.add(new FieldSchema("c" + i, "int", null));
    }
    return tableOf(name, schema.toArray(new FieldSchema[0]));
  }

  private static Partition partition(String day, String country) {
    Partition partition = new Partition();
    partition.setValues(Arrays.asList(day, country));
    return partition;
  }

  @Test
  public void listDatabasesReadTheCatalogAskedFor() throws Exception {
    when(client.getDatabases("second", ".*")).thenReturn(List.of("elsewhere"));

    Map<String, Object> result = MetadataQueries.listDatabases(client, "second", null);

    assertThat(result, is(Map.of("catalog", "second", "databases", List.of("elsewhere"), "truncated", false)));
  }

  @Test
  public void listCatalogsNamesTheCatalogsAndTellsTheDefaultOne() throws Exception {
    // The client gives no catalog back when its own filter leaves it out
    when(client.getCatalogs()).thenReturn(List.of("hive", "second", "gone", "filtered"));
    when(client.getCatalog("hive")).thenReturn(new Catalog("hive", "hdfs://nn/warehouse"));
    when(client.getCatalog("gone")).thenThrow(new NoSuchObjectException("No catalog gone"));
    Catalog second = new Catalog("second", "hdfs://nn/second");
    second.setDescription("The second one");
    when(client.getCatalog("second")).thenReturn(second);

    Map<String, Object> result = MetadataQueries.listCatalogs(client, DEFAULTS);

    assertThat(result, is(Map.of("catalogs", List.of(
        row("name", "hive", "default", true, "description", null, "location", "hdfs://nn/warehouse"),
        row("name", "second", "default", false, "description", "The second one",
            "location", "hdfs://nn/second")),
        "truncated", false)));
  }

  @Test
  public void listCatalogsTellTheDefaultOneWhateverItsCase() throws Exception {
    when(client.getCatalogs()).thenReturn(List.of("HIVE"));
    when(client.getCatalog("HIVE")).thenReturn(new Catalog("HIVE", "hdfs://nn/warehouse"));

    Map<String, Object> result = MetadataQueries.listCatalogs(client, DEFAULTS);

    assertThat(((List<?>) result.get("catalogs")).get(0), is(
        row("name", "HIVE", "default", true, "description", null, "location", "hdfs://nn/warehouse")));
  }

  @Test
  public void describeTableReadsTheTableAndTheConstraintsOfTheCatalogAskedFor() throws Exception {
    when(client.getTable("second", "sales", "orders")).thenReturn(ordersTable());
    when(client.getAllTableConstraints(new AllTableConstraintsRequest("sales", "orders", "second")))
        .thenReturn(new SQLAllTableConstraints());

    Map<String, Object> result = MetadataQueries.describeTable(client, DEFAULTS, "second", "sales", "orders");

    assertThat(result.get("catalog"), is("second"));
    verify(client).getAllTableConstraints(new AllTableConstraintsRequest("sales", "orders", "second"));
  }

  @Test
  public void listTablesReadsTheCatalogAskedFor() throws Exception {
    holds("second", "sales", List.of(new TableMeta("sales", "orders", "EXTERNAL_TABLE")));

    Map<String, Object> result = MetadataQueries.listTables(client, "second", "sales", null, null);

    assertThat(result, is(Map.of("catalog", "second", "database", "sales",
        "tables", List.of(Map.of("name", "orders", "type", "EXTERNAL_TABLE")), "truncated", false)));
  }

  @Test
  public void describeTablesReadsTheCatalogAskedFor() throws Exception {
    when(client.getTableObjectsByName("second", "sales", List.of("orders"))).thenReturn(List.of(ordersTable()));

    Map<String, Object> result = MetadataQueries.describeTables(client, "second", "sales", List.of("orders"));

    assertThat(result.get("catalog"), is("second"));
    assertThat(result.containsKey("missing"), is(false));
  }

  @Test
  public void searchColumnsReadsTheCatalogAskedFor() throws Exception {
    holds("second", "sales", List.of(new TableMeta("sales", "orders", "MANAGED_TABLE")));
    when(client.getTableObjectsByName("second", "sales", List.of("orders"))).thenReturn(List.of(ordersTable()));

    Map<String, Object> result =
        MetadataQueries.searchColumns(client, "second", "sales", Pattern.compile("id"), null, null, null);

    assertThat(result, is(Map.of("catalog", "second", "database", "sales",
        "columns", List.of(row("table", "orders", "column", "id", "type", "int", "comment", "identifier")),
        "scanned_tables", 1, "truncated", false)));
  }

  @Test
  public void listPartitionsReadsTheCatalogAskedForByNamesAndByAFilter() throws Exception {
    when(client.listPartitionNames("second", "sales", "orders", 6)).thenReturn(List.of("dt=2024"));
    when(client.getTable("second", "sales", "orders")).thenReturn(ordersTable());
    when(client.listPartitionsByFilter("second", "sales", "orders", "dt='2024'", 6))
        .thenReturn(List.of(partition("2024", "RU")));

    Map<String, Object> byNames =
        MetadataQueries.listPartitions(client, DEFAULTS, "second", "sales", "orders", null, 5);
    Map<String, Object> byFilter =
        MetadataQueries.listPartitions(client, DEFAULTS, "second", "sales", "orders", "dt='2024'", 5);

    assertThat(byNames, is(Map.of("catalog", "second", "database", "sales", "table", "orders",
        "partitions", List.of("dt=2024"), "truncated", false)));
    assertThat(byFilter.get("partitions"), is(List.of("dt=2024/country=RU")));
  }

  @Test
  public void partitionStatisticsReadTheCatalogAskedForByNamesByAFilterAndFromTheFirst() throws Exception {
    when(client.getTable("second", "sales", "orders")).thenReturn(ordersTable());
    GetPartitionsByNamesRequest byNames = new GetPartitionsByNamesRequest("@second#sales", "orders");
    byNames.setNames(List.of("dt=2024/country=RU"));
    byNames.setSkipColumnSchemaForPartition(true);
    when(client.getPartitionsByNames(byNames))
        .thenReturn(found(statisticsPartition("2024", "RU", "numRows", "1200")));
    when(client.listPartitionsByFilter("second", "sales", "orders", "dt='2024'", 4))
        .thenReturn(List.of(statisticsPartition("2024", "RU", "numRows", "1200")));
    when(client.listPartitions("second", "sales", "orders", 4))
        .thenReturn(List.of(statisticsPartition("2024", "RU", "numRows", "1200")));
    when(client.getPartitionColumnStatistics("second", "sales", "orders", List.of("dt=2024/country=RU"),
        List.of("amount"), null))
        .thenReturn(Map.of("dt=2024/country=RU", List.of(decimalStats("amount", "0.50", "99.99", 1L, 50L))));

    Map<String, Object> named = MetadataQueries.getPartitionStatistics(
        client, DEFAULTS, "second", "sales", "orders", List.of("dt=2024/country=RU"), null, List.of("amount"), 3);
    Map<String, Object> filtered = MetadataQueries.getPartitionStatistics(
        client, DEFAULTS, "second", "sales", "orders", null, "dt='2024'", null, 3);
    Map<String, Object> first = MetadataQueries.getPartitionStatistics(
        client, DEFAULTS, "second", "sales", "orders", null, null, null, 3);

    assertThat(named.get("catalog"), is("second"));
    assertThat(named.get("partitions"), is(List.of(row("partition", "dt=2024/country=RU", "row_count", "1200",
        "column_statistics", List.of(
            statsRow("amount", "decimal(10,2)", "null_count", 1L, "distinct_count", 50L,
                "low_value", "0.50", "high_value", "99.99"))))));
    assertThat(((List<?>) filtered.get("partitions")).size(), is(1));
    assertThat(((List<?>) first.get("partitions")).size(), is(1));
  }

  @Test
  public void tableStatisticsReadTheCatalogAskedFor() throws Exception {
    when(client.getTable("second", "sales", "orders")).thenReturn(ordersTable());
    when(client.getTableColumnStatistics(eq("second"), eq("sales"), eq("orders"), eq(ORDER_COLUMNS), isNull()))
        .thenReturn(List.of());

    Map<String, Object> result = MetadataQueries.getTableStatistics(client, "second", "sales", "orders");

    assertThat(result, is(Map.of("catalog", "second", "database", "sales", "table", "orders",
        "row_count", "42", "column_statistics", List.of())));
  }

  @Test
  public void describeTablesFindsATableWhoseNameIsNotSpelledInLowerCase() throws Exception {
    when(client.getTableObjectsByName("hive", "sales", List.of("Orders"))).thenReturn(List.of(ordersTable()));

    Map<String, Object> result = MetadataQueries.describeTables(client, "hive", "sales", List.of("Orders"));

    assertThat(result.containsKey("missing"), is(false));
    assertThat(((List<?>) result.get("tables")).size(), is(1));
  }

  @Test
  public void listPartitionsReportExactlyTheLimitAsNotTruncated() throws Exception {
    when(client.listPartitionNames("hive", "sales", "orders", 3)).thenReturn(List.of("dt=2024", "dt=2025"));
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.listPartitionsByFilter("hive", "sales", "orders", "dt='2024'", 3))
        .thenReturn(List.of(partition("2024", "RU"), partition("2024", "US")));

    Map<String, Object> byNames = MetadataQueries.listPartitions(client, DEFAULTS, "hive", "sales", "orders", null, 2);
    Map<String, Object> byFilter =
        MetadataQueries.listPartitions(client, DEFAULTS, "hive", "sales", "orders", "dt='2024'", 2);

    assertThat(byNames.get("truncated"), is(false));
    assertThat(byFilter.get("truncated"), is(false));
  }

  @Test
  public void partitionStatisticsReportExactlyTheLimitAsNotTruncated() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.listPartitions("hive", "sales", "orders", 3))
        .thenReturn(List.of(statisticsPartition("2024", "RU", "numRows", "1200"), statisticsPartition("2025", "RU")));

    Map<String, Object> result =
        MetadataQueries.getPartitionStatistics(client, DEFAULTS, "hive", "sales", "orders", null, null, null, 2);

    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void searchColumnsReportEveryMatchingColumnAsNotTruncated() throws Exception {
    List<FieldSchema> wide = new ArrayList<>();
    for (int i = 0; i < MetadataQueries.MAX_FOUND_COLUMNS; i++) {
      wide.add(new FieldSchema("id" + i, "int", null));
    }
    Table table = tableOf("orders");
    table.getSd().setCols(wide);
    holds("hive", "sales", List.of(new TableMeta("sales", "orders", "MANAGED_TABLE")));
    when(client.getTableObjectsByName("hive", "sales", List.of("orders"))).thenReturn(List.of(table));

    Map<String, Object> result =
        MetadataQueries.searchColumns(client, "hive", "sales", Pattern.compile("^id"), null, null, null);

    assertThat(((List<?>) result.get("columns")).size(), is(MetadataQueries.MAX_FOUND_COLUMNS));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void searchColumnsLookThroughTheTablesInTheOrderOfTheirNames() throws Exception {
    List<TableMeta> metas = new ArrayList<>();
    metas.add(new TableMeta("sales", "z_last", "MANAGED_TABLE"));
    for (int i = 0; i < MetadataQueries.SEARCH_BATCH; i++) {
      metas.add(new TableMeta("sales", String.format("t%03d", i), "MANAGED_TABLE"));
    }
    holds("hive", "sales", metas);
    when(client.getTableObjectsByName(eq("hive"), eq("sales"), anyList())).thenReturn(List.of());

    MetadataQueries.searchColumns(client, "hive", "sales", Pattern.compile("id"), null, null, null);

    ArgumentCaptor<List<String>> batches = ArgumentCaptor.forClass(List.class);
    verify(client, times(2)).getTableObjectsByName(eq("hive"), eq("sales"), batches.capture());
    List<List<String>> asked = batches.getAllValues();
    // Five tables first, then as many as the time left takes at the pace of the first batch
    assertThat(asked.get(0).size(), is(5));
    assertThat(asked.get(0).get(0), is("t000"));
    assertThat(asked.get(1).size(), is(96));
    assertThat(asked.get(1).get(95), is("z_last"));
  }

  @Test
  public void searchColumnsContinueAfterTheTableATruncatedOneStoppedAt() throws Exception {
    holds("hive", "sales",
        List.of(
        new TableMeta("sales", "a", "MANAGED_TABLE"), new TableMeta("sales", "b", "MANAGED_TABLE"),
        new TableMeta("sales", "c", "MANAGED_TABLE"), new TableMeta("sales", "d", "MANAGED_TABLE")));
    when(client.getTableObjectsByName("hive", "sales", List.of("c", "d"))).thenReturn(List.of(
        tableOf("c", new FieldSchema("id", "int", null)), tableOf("d", new FieldSchema("id", "int", null))));

    Map<String, Object> result = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("id"), null, null, "b");

    assertThat(result, is(Map.of("catalog", "hive", "database", "sales", "columns", List.of(
        row("table", "c", "column", "id", "type", "int"), row("table", "d", "column", "id", "type", "int")),
        "scanned_tables", 2, "truncated", false)));
  }

  @Test
  public void searchColumnsSayWhereTheyStopped() throws Exception {
    List<TableMeta> metas = new ArrayList<>();
    for (int i = 0; i <= MetadataQueries.MAX_SEARCHED_TABLES; i++) {
      metas.add(new TableMeta("sales", String.format("t%04d", i), "MANAGED_TABLE"));
    }
    holds("hive", "sales", metas);
    when(client.getTableObjectsByName(eq("hive"), eq("sales"), anyList())).thenAnswer(call -> {
      List<Table> tables = new ArrayList<>();
      for (String name : (List<String>) call.getArgument(2)) {
        tables.add(tableOf(name, new FieldSchema("value", "int", null)));
      }
      return tables;
    });

    Map<String, Object> first = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("value"), null, null, null);
    Map<String, Object> rest = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("value"), null, null, "t0999");

    assertThat(first.get("truncated"), is(true));
    assertThat(first.get("scanned_tables"), is(MetadataQueries.MAX_SEARCHED_TABLES));
    assertThat(first.get("last_table"), is("t0999"));
    assertThat(rest, is(Map.of("catalog", "hive", "database", "sales",
        "columns", List.of(row("table", "t1000", "column", "value", "type", "int")),
        "scanned_tables", 1, "truncated", false)));
  }

  @Test
  public void searchColumnsStopWhenTheirTimeIsUp() throws Exception {
    holds("hive", "sales",
        List.of(
        new TableMeta("sales", "a", "MANAGED_TABLE"), new TableMeta("sales", "b", "MANAGED_TABLE"),
        new TableMeta("sales", "c", "MANAGED_TABLE")));
    when(client.getTableObjectsByName(eq("hive"), eq("sales"), anyList())).thenAnswer(call -> {
      List<Table> tables = new ArrayList<>();
      for (String name : (List<String>) call.getArgument(2)) {
        tables.add(tableOf(name, new FieldSchema("id", "int", null)));
      }
      return tables;
    });
    // The clock stands still until the first table is looked through, and is past the budget then
    AtomicLong readings = new AtomicLong();

    Map<String, Object> result = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("id"), null, null, null,
        () -> readings.incrementAndGet() <= 4 ? 0L : MetadataQueries.SEARCH_TIME_BUDGET_NANOS + 1);

    assertThat(result, is(Map.of("catalog", "hive", "database", "sales", "columns", List.of(
        row("table", "a", "column", "id", "type", "int")),
        "scanned_tables", 1, "truncated", true, "last_table", "a")));
  }

  private void searchTables(String... names) throws Exception {
    Map<String, Integer> widths = new LinkedHashMap<>();
    for (String name : names) {
      widths.put(name, SEARCH_TABLE_WIDTH);
    }
    searchTables(widths);
  }

  /** The tables of the database by the number of the matching columns each one has. */
  private void searchTables(Map<String, Integer> widths) throws Exception {
    when(client.getTables("hive", "sales", ".*")).thenAnswer(call -> new ArrayList<>(widths.keySet()));
    when(client.getTableObjectsByName(eq("hive"), eq("sales"), anyList())).thenAnswer(call -> {
      List<Table> tables = new ArrayList<>();
      for (String name : (List<String>) call.getArgument(2)) {
        tables.add(wideTable(name, widths.get(name)));
      }
      return tables;
    });
  }

  @Test
  public void searchColumnsEndAPageAtATableAndTheNextPageTakesTheTableWhole() throws Exception {
    searchTables("a", "b", "c");

    Map<String, Object> first = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("^c"), null, null, null);
    Map<String, Object> second = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("^c"), null, null, "b");

    // Three tables of 700 matching columns: the first two fill the page, the third waits for the next one
    assertThat(((List<?>) first.get("columns")).size(), is(2 * SEARCH_TABLE_WIDTH));
    assertThat(first.get("scanned_tables"), is(2));
    assertThat(first.get("truncated"), is(true));
    assertThat(first.get("last_table"), is("b"));
    assertThat(((List<?>) second.get("columns")).size(), is(SEARCH_TABLE_WIDTH));
    assertThat(second.get("scanned_tables"), is(1));
    assertThat(second.get("truncated"), is(false));
  }

  @Test
  public void searchColumnsReportInPartATableWiderThanOneAnswer() throws Exception {
    Map<String, Integer> widths = new LinkedHashMap<>();
    widths.put("a", MetadataQueries.MAX_FOUND_COLUMNS + 1);
    widths.put("b", 1);
    searchTables(widths);

    Map<String, Object> first = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("^c"), null, null, null);
    Map<String, Object> rest = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("^c"), null, null, "a");

    assertThat(((List<?>) first.get("columns")).size(), is(MetadataQueries.MAX_FOUND_COLUMNS));
    assertThat(first.get("scanned_tables"), is(1));
    assertThat(first.get("truncated"), is(true));
    assertThat(first.get("last_table"), is("a"));
    assertThat(((List<?>) rest.get("columns")).size(), is(1));
    assertThat(rest.get("truncated"), is(false));
  }

  @Test
  public void searchColumnsKeepTheTableThatFillsTheAnswerExactly() throws Exception {
    Map<String, Integer> widths = new LinkedHashMap<>();
    widths.put("a", 700);
    widths.put("b", 700);
    widths.put("c", 600);
    widths.put("d", 1);
    searchTables(widths);

    Map<String, Object> first = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("^c"), null, null, null);
    Map<String, Object> rest = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("^c"), null, null, "c");

    // The third table brings the two thousandth column: it fits, and the page ends after it
    assertThat(((List<?>) first.get("columns")).size(), is(MetadataQueries.MAX_FOUND_COLUMNS));
    assertThat(first.get("scanned_tables"), is(3));
    assertThat(first.get("truncated"), is(true));
    assertThat(first.get("last_table"), is("c"));
    assertThat(((List<?>) rest.get("columns")).size(), is(1));
    assertThat(rest.get("truncated"), is(false));
  }

  @Test
  public void searchColumnsTakeTheLastTableOfAFullWindowThatFillsTheAnswerExactly() throws Exception {
    List<TableMeta> metas = new ArrayList<>();
    for (int i = 0; i <= MetadataQueries.MAX_SEARCHED_TABLES; i++) {
      metas.add(new TableMeta("sales", String.format("t%04d", i), "MANAGED_TABLE"));
    }
    holds("hive", "sales", metas);
    when(client.getTableObjectsByName(eq("hive"), eq("sales"), anyList())).thenAnswer(call -> {
      List<Table> tables = new ArrayList<>();
      for (String name : (List<String>) call.getArgument(2)) {
        tables.add(wideTable(name, 2));
      }
      return tables;
    });

    Map<String, Object> first = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("^c"), null, null, null);
    Map<String, Object> rest = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("^c"), null, null, "t0999");

    assertThat(((List<?>) first.get("columns")).size(), is(MetadataQueries.MAX_FOUND_COLUMNS));
    assertThat(first.get("scanned_tables"), is(MetadataQueries.MAX_SEARCHED_TABLES));
    assertThat(first.get("truncated"), is(true));
    assertThat(first.get("last_table"), is("t0999"));
    assertThat(((List<?>) rest.get("columns")).size(), is(2));
    assertThat(rest.get("truncated"), is(false));
  }

  @Test
  public void searchColumnsStopInsideAWideTableWhenTheirTimeIsUp() throws Exception {
    holds("hive", "sales",
        List.of(
        new TableMeta("sales", "a", "MANAGED_TABLE"), new TableMeta("sales", "wide", "MANAGED_TABLE")));
    when(client.getTableObjectsByName(eq("hive"), eq("sales"), anyList())).thenAnswer(call -> {
      List<Table> tables = new ArrayList<>();
      for (String name : (List<String>) call.getArgument(2)) {
        tables.add(name.equals("wide") ? wideTable(name, 1_000)
            : tableOf(name, new FieldSchema("id", "int", null)));
      }
      return tables;
    });
    // The clock stands still until the search is inside the wide table, and is past the budget then
    AtomicLong readings = new AtomicLong();

    Map<String, Object> result = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("id|^c"), null, null, null,
        () -> readings.incrementAndGet() <= 5 ? 0L : MetadataQueries.SEARCH_TIME_BUDGET_NANOS + 1);

    assertThat(result, is(Map.of("catalog", "hive", "database", "sales", "columns", List.of(
        row("table", "a", "column", "id", "type", "int")),
        "scanned_tables", 1, "truncated", true, "last_table", "a")));
  }

  /** Two hundred tables of one matching column each, looked through by a search. */
  private void narrowTables() throws Exception {
    Map<String, Integer> widths = new LinkedHashMap<>();
    for (int i = 0; i < 200; i++) {
      widths.put(String.format("t%03d", i), 1);
    }
    searchTables(widths);
  }

  private List<Integer> batchSizes() throws Exception {
    ArgumentCaptor<List<String>> batches = ArgumentCaptor.forClass(List.class);
    verify(client, atLeastOnce()).getTableObjectsByName(eq("hive"), eq("sales"), batches.capture());
    List<Integer> sizes = new ArrayList<>();
    for (List<String> batch : batches.getAllValues()) {
      sizes.add(batch.size());
    }
    return sizes;
  }

  @Test
  public void searchColumnsSizeTheNextBatchByThePaceOfTheFirstOne() throws Exception {
    narrowTables();
    // Every look at the clock costs a tenth of a second: two per table and two per batch
    AtomicLong readings = new AtomicLong();

    Map<String, Object> result = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("^c"), null, null, null,
        () -> readings.incrementAndGet() * 100_000_000L);

    // The first batch is 5 tables whatever the clock says; the next ones take four fifths of the time
    // left at the pace of the previous one
    assertThat(batchSizes(), is(List.of(5, 67, 19, 2)));
    assertThat(result.get("scanned_tables"), is(93));
    assertThat(result.get("truncated"), is(true));
    assertThat(result.get("last_table"), is("t092"));
  }

  @Test
  public void searchColumnsNameAListingOfTheTablesThatTakesTheirWholeBudget() throws Exception {
    List<String> names = new ArrayList<>();
    for (int i = 0; i < 200; i++) {
      names.add(String.format("t%03d", i));
    }
    when(client.getTables("hive", "sales", ".*")).thenAnswer(call -> {
      // The Metastore takes thirty seconds of the budget of the search to name the tables
      Thread.sleep(30);
      return names;
    });
    // One millisecond counts as a second of the budget
    long started = System.nanoTime();

    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> MetadataQueries.searchColumns(client, "hive", "sales", Pattern.compile("^c"), null, null, null,
            () -> (System.nanoTime() - started) * 1_000));

    assertThat(failure.getMessage(), is("Naming the tables took the 20 seconds a search has: narrow it with "
        + "pattern or table_types"));
    verify(client, never()).getTableObjectsByName(anyString(), anyString(), anyList());
  }


  @Test
  public void searchColumnsNameTheFirstTableTheyDoNotGetThroughInTime() throws Exception {
    holds("hive", "sales",
        List.of(
        new TableMeta("sales", "a_wide", "MANAGED_TABLE"), new TableMeta("sales", "b", "MANAGED_TABLE")));
    when(client.getTableObjectsByName(eq("hive"), eq("sales"), anyList())).thenAnswer(call -> {
      List<Table> tables = new ArrayList<>();
      for (String name : (List<String>) call.getArgument(2)) {
        tables.add(name.equals("a_wide") ? wideTable(name, 1_000)
            : tableOf(name, new FieldSchema("id", "int", null)));
      }
      return tables;
    });
    // The clock stands still until the search is inside the first table, and is past the budget then
    AtomicLong readings = new AtomicLong();

    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> MetadataQueries.searchColumns(client, "hive", "sales", Pattern.compile("id|^c"), null, null, null,
            () -> readings.incrementAndGet() <= 4 ? 0L : MetadataQueries.SEARCH_TIME_BUDGET_NANOS + 1));

    // No cursor could get past it: the answer says where to start instead
    assertThat(failure.getMessage(), is("Table a_wide was not looked through within the 20 seconds a search has: "
        + "start past it with after = 'a_wide', or narrow the search with pattern or a simpler column"));
  }

  @Test
  public void searchColumnsTellOfAFetchThatTookTheirWholeBudget() throws Exception {
    holds("hive", "sales",
        List.of(
        new TableMeta("sales", "a", "MANAGED_TABLE"), new TableMeta("sales", "b", "MANAGED_TABLE")));
    when(client.getTableObjectsByName(eq("hive"), eq("sales"), anyList())).thenAnswer(call -> {
      List<Table> tables = new ArrayList<>();
      for (String name : (List<String>) call.getArgument(2)) {
        tables.add(tableOf(name, new FieldSchema("id", "int", null)));
      }
      return tables;
    });
    // The clock stands still until the tables are fetched, and is past the budget then
    AtomicLong readings = new AtomicLong();

    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> MetadataQueries.searchColumns(client, "hive", "sales", Pattern.compile("id"), null, null, null,
            () -> readings.incrementAndGet() <= 3 ? 0L : MetadataQueries.SEARCH_TIME_BUDGET_NANOS + 1));

    // No table was to blame: starting past one of them would pass a healthy table over
    assertThat(failure.getMessage(), is("Fetching the tables took the 20 seconds a search has: narrow it with "
        + "pattern or table_types"));
  }

  @Test
  public void searchColumnsLookThroughLongNamesWithACommonExpression() throws Exception {
    // A name that does not match costs about the square of its length in readings
    String matching = "customer_" + "y".repeat(110) + "_id";
    Table orders = tableOf("orders", new FieldSchema("x".repeat(124) + "_ab", "int", null),
        new FieldSchema(matching, "int", null));
    holds("hive", "sales", List.of(new TableMeta("sales", "orders", "MANAGED_TABLE")));
    when(client.getTableObjectsByName("hive", "sales", List.of("orders"))).thenReturn(List.of(orders));

    Map<String, Object> result = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile(".*_id$"), null, null, null);

    assertThat(result.get("columns"), is(List.of(row("table", "orders", "column", matching, "type", "int"))));
    assertThat(result.get("scanned_tables"), is(1));
  }

  @Test
  public void partitionStatisticsAskOnceForAColumnNamedTwice() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.getPartitionsByNames(byNames("dt=2024/country=RU")))
        .thenReturn(found(statisticsPartition("2024", "RU", "numRows", "1200")));
    when(client.getPartitionColumnStatistics("hive", "sales", "orders", List.of("dt=2024/country=RU"),
        List.of("amount"), null))
        .thenReturn(Map.of("dt=2024/country=RU", List.of(decimalStats("amount", "0.50", "99.99", 1L, 50L))));

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(client, DEFAULTS, "hive", "sales", "orders",
        List.of("dt=2024/country=RU"), null, List.of("Amount", "AMOUNT"), 100);

    assertThat(((List<?>) ((Map<?, ?>) ((List<?>) result.get("partitions")).get(0)).get("column_statistics")).size(),
        is(1));
    verify(client).getPartitionColumnStatistics("hive", "sales", "orders", List.of("dt=2024/country=RU"),
        List.of("amount"), null);
  }

  @Test
  public void searchColumnsStopFetchingWhenTheirTimeIsUp() throws Exception {
    narrowTables();
    // The Metastore answers with nothing, so no table ever looks at the clock
    when(client.getTableObjectsByName(eq("hive"), eq("sales"), anyList())).thenReturn(List.of());
    AtomicLong readings = new AtomicLong();

    Map<String, Object> result = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("^c"), null, null, null,
        () -> readings.incrementAndGet() <= 4 ? 0L : MetadataQueries.SEARCH_TIME_BUDGET_NANOS + 1);

    assertThat(batchSizes(), is(List.of(5)));
    assertThat(result.get("scanned_tables"), is(0));
    assertThat(result.get("truncated"), is(true));
  }

  @Test
  public void searchColumnsAnswerNothingPastTheLastTable() throws Exception {
    searchTables("a", "b");

    Map<String, Object> result = MetadataQueries.searchColumns(
        client, "hive", "sales", Pattern.compile("^c"), null, null, "B");

    assertThat(result, is(Map.of("catalog", "hive", "database", "sales", "columns", List.of(),
        "scanned_tables", 0, "truncated", false)));
    verify(client, never()).getTableObjectsByName(anyString(), anyString(), anyList());
  }

  @Test
  public void searchColumnsRefuseAnExpressionThatBacktracksWithoutEnd() throws Exception {
    holds("hive", "sales", List.of(new TableMeta("sales", "orders", "MANAGED_TABLE")));
    when(client.getTableObjectsByName("hive", "sales", List.of("orders")))
        .thenReturn(List.of(tableOf("orders", new FieldSchema("a".repeat(24), "int", null))));

    // Three nested quantifiers make the work grow eight times with every three characters of the name
    IllegalArgumentException failure = assertTimeoutPreemptively(Duration.ofSeconds(20), () -> assertThrows(
        IllegalArgumentException.class, () -> MetadataQueries.searchColumns(
            client, "hive", "sales", Pattern.compile("((a+)*)*!"), null, null, null)));

    assertThat(failure.getMessage(), is("The regular expression of 'column' is too costly to match against orders."
        + "a".repeat(24) + ": simplify it"));
  }

  @Test
  public void describeTablesLeaveOutTheTablesTooWideForOneAnswer() throws Exception {
    Table wide = wideTable("wide", 1_500);
    Table narrow = wideTable("narrow", 600);
    when(client.getTableObjectsByName("hive", "sales", List.of("wide", "narrow", "small")))
        .thenReturn(List.of(wide, narrow, tableOf("small", new FieldSchema("id", "int", null))));

    Map<String, Object> result =
        MetadataQueries.describeTables(client, "hive", "sales", List.of("wide", "narrow", "small"));

    assertThat(((List<?>) result.get("tables")).size(), is(2));
    assertThat(result.get("not_described"), is(List.of("narrow")));
    assertThat(result.containsKey("missing"), is(false));
  }

  @Test
  public void describeTablesLeaveOutATableThatIsWiderThanAnAnswerEvenWhenItIsAskedForAlone() throws Exception {
    Table wide = wideTable("wide", MetadataQueries.MAX_DESCRIBED_COLUMNS + 1);
    Table edge = wideTable("edge", MetadataQueries.MAX_DESCRIBED_COLUMNS);
    // The partition columns count as well: the table at the edge is two columns wider than an answer
    edge.setPartitionKeys(List.of(new FieldSchema("dt", "string", null), new FieldSchema("country", "string", null)));
    Table other = wideTable("other", MetadataQueries.MAX_DESCRIBED_COLUMNS);
    when(client.getTableObjectsByName("hive", "sales", List.of("wide", "edge", "other")))
        .thenReturn(List.of(wide, edge, other));

    Map<String, Object> result =
        MetadataQueries.describeTables(client, "hive", "sales", List.of("wide", "edge", "other"));

    assertThat(result.get("not_described"), is(List.of("wide", "edge")));
    assertThat(((List<?>) result.get("tables")).size(), is(1));
  }

  @Test
  public void describeTablesCountTheTextOfAViewAsColumns() throws Exception {
    Table shortView = view("short", "x".repeat(40));
    Table longView = view("long", "x".repeat(40 * MetadataQueries.MAX_DESCRIBED_COLUMNS));
    when(client.getTableObjectsByName("hive", "sales", List.of("long", "short")))
        .thenReturn(List.of(longView, shortView));

    Map<String, Object> result =
        MetadataQueries.describeTables(client, "hive", "sales", List.of("long", "short"));

    // Forty characters of the text count as one column: the long view is wider than an answer even alone
    assertThat(result.get("not_described"), is(List.of("long")));
    assertThat(((List<?>) result.get("tables")).size(), is(1));
  }

  @Test
  public void describeTablesCountNoTextOfAMaterializedView() throws Exception {
    // The text of a materialized view is not carried by the answer, so it is not counted either
    Table materialized = view("materialized", "x".repeat(40 * MetadataQueries.MAX_DESCRIBED_COLUMNS));
    materialized.setTableType("MATERIALIZED_VIEW");
    when(client.getTableObjectsByName("hive", "sales", List.of("materialized")))
        .thenReturn(List.of(materialized));

    Map<String, Object> result =
        MetadataQueries.describeTables(client, "hive", "sales", List.of("materialized"));

    assertThat(((List<?>) result.get("tables")).size(), is(1));
    assertThat(result.containsKey("not_described"), is(false));
  }

  private static Table view(String name, String text) {
    Table view = tableOf(name, new FieldSchema("id", "int", null));
    view.setTableType("VIRTUAL_VIEW");
    view.setViewOriginalText(text);
    return view;
  }

  @Test
  public void partitionStatisticsRefuseMoreValuesThanAnAnswerCarries() throws Exception {
    FieldSchema[] schema = new FieldSchema[150];
    List<String> columns = new ArrayList<>();
    for (int i = 0; i < schema.length; i++) {
      String name = "c" + i;
      schema[i] = new FieldSchema(name, "int", null);
      columns.add(name);
    }
    String[] names = new String[134];
    Partition[] partitions = new Partition[134];
    for (int i = 0; i < names.length; i++) {
      names[i] = "dt=" + i;
      partitions[i] = new Partition();
      partitions[i].setValues(List.of(String.valueOf(i)));
    }
    Table table = tableOf("orders", schema);
    table.setPartitionKeys(List.of(new FieldSchema("dt", "string", null)));
    when(client.getTable("hive", "sales", "orders")).thenReturn(table);
    when(client.getPartitionsByNames(byNames(names))).thenReturn(found(partitions));

    // Refused before the partitions are read: their number is known
    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> MetadataQueries.getPartitionStatistics(
            client, DEFAULTS, "hive", "sales", "orders", List.of(names), null, columns, 100));
    verify(client, never()).getPartitionsByNames(any(GetPartitionsByNamesRequest.class));

    assertThat(failure.getMessage(), is("Column statistics of 134 partitions for 150 columns make 20100 values, "
        + "more than the 1000 an answer carries: ask for fewer columns or fewer partitions"));
    verify(client, never()).getPartitionColumnStatistics(
        anyString(), anyString(), anyString(), anyList(), anyList(), isNull());
  }

  @Test
  public void partitionStatisticsRefuseATableWiderThanAnAnswer() throws Exception {
    FieldSchema[] schema = new FieldSchema[MetadataQueries.MAX_STATISTICS_VALUES + 1];
    List<String> columns = new ArrayList<>();
    for (int i = 0; i < schema.length; i++) {
      String name = "c" + i;
      schema[i] = new FieldSchema(name, "int", null);
      columns.add(name);
    }
    Table table = tableOf("orders", schema);
    table.setPartitionKeys(List.of(new FieldSchema("dt", "string", null)));
    when(client.getTable("hive", "sales", "orders")).thenReturn(table);

    // One partition alone carries more values than an answer
    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> MetadataQueries.getPartitionStatistics(
            client, DEFAULTS, "hive", "sales", "orders", null, null, columns, 100));

    assertThat(failure.getMessage(), is("Column statistics of 1 partitions for 1001 columns make 1001 values, "
        + "more than the 1000 an answer carries: ask for fewer columns or fewer partitions"));
    verify(client, never()).listPartitions(anyString(), anyString(), anyString(), anyInt());
  }

  @Test
  public void partitionStatisticsOfAFilterAreCutToWhatTheirValuesTake() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    List<Partition> partitions = new ArrayList<>();
    for (int i = 0; i < 201; i++) {
      Partition partition = new Partition();
      partition.setValues(List.of("2024-" + i % 12, "day" + i));
      partitions.add(partition);
    }
    // Five columns and a thousand values: 200 partitions are read, whatever limit of 1000 was given
    when(client.listPartitionsByFilter("hive", "sales", "orders", "dt LIKE '2024%'", 201))
        .thenReturn(partitions);

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(
        client, DEFAULTS, "hive", "sales", "orders", null, "dt LIKE '2024%'", ORDER_COLUMNS, 1000);

    assertThat(((List<?>) result.get("partitions")).size(), is(200));
    assertThat(result.get("truncated"), is(true));
    verify(client).getPartitionColumnStatistics(eq("hive"), eq("sales"), eq("orders"), anyList(), eq(ORDER_COLUMNS),
        isNull());
  }

  @Test
  public void tableStatisticsSpellTheColumnAsTheTableDoes() throws Exception {
    when(client.getTable("hive", "sales", "orders"))
        .thenReturn(tableOf("orders", new FieldSchema("CustomerID", "int", null)));
    // The Metastore keeps the statistics under the names of the columns in lower case
    when(client.getTableColumnStatistics("hive", "sales", "orders", List.of("CustomerID"), null))
        .thenReturn(List.of(longStats("customerid", 1L, 999L, 3L, 100L)));

    Map<String, Object> result = MetadataQueries.getTableStatistics(client, "hive", "sales", "orders");

    assertThat(result.get("column_statistics"), is(List.of(statsRow("CustomerID", "int",
        "null_count", 3L, "distinct_count", 100L, "low_value", "1", "high_value", "999"))));
  }

  @Test
  public void partitionStatisticsSpellTheColumnAsTheTableDoes() throws Exception {
    Table table = ordersTable();
    table.getSd().setCols(List.of(
        new FieldSchema("id", "int", null), new FieldSchema("Amount", "decimal(10,2)", null)));
    when(client.getTable("hive", "sales", "orders")).thenReturn(table);
    when(client.listPartitions("hive", "sales", "orders", 101))
        .thenReturn(List.of(statisticsPartition("2024", "RU", "numRows", "1200")));
    when(client.getPartitionColumnStatistics("hive", "sales", "orders", List.of("dt=2024/country=RU"),
        List.of("Amount"), null))
        .thenReturn(Map.of("dt=2024/country=RU", List.of(decimalStats("amount", "0.50", "99.99", 1L, 50L))));

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(
        client, DEFAULTS, "hive", "sales", "orders", null, null, List.of("AMOUNT"), 100);

    assertThat(result.get("partitions"), is(List.of(row("partition", "dt=2024/country=RU", "row_count", "1200",
        "column_statistics", List.of(
            statsRow("Amount", "decimal(10,2)", "null_count", 1L, "distinct_count", 50L,
                "low_value", "0.50", "high_value", "99.99"))))));
  }

  @Test
  public void partitionStatisticsAcceptAColumnNamedInAnotherCase() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.listPartitions("hive", "sales", "orders", 101))
        .thenReturn(List.of(statisticsPartition("2024", "RU", "numRows", "1200")));
    when(client.getPartitionColumnStatistics("hive", "sales", "orders", List.of("dt=2024/country=RU"),
        List.of("amount"), null))
        .thenReturn(Map.of("dt=2024/country=RU", List.of(decimalStats("amount", "0.50", "99.99", 1L, 50L))));

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(
        client, DEFAULTS, "hive", "sales", "orders", null, null, List.of("AMOUNT"), 100);

    assertThat(result.get("partitions"), is(List.of(row("partition", "dt=2024/country=RU", "row_count", "1200",
        "column_statistics", List.of(
            statsRow("amount", "decimal(10,2)", "null_count", 1L, "distinct_count", 50L,
                "low_value", "0.50", "high_value", "99.99"))))));
  }

  @Test
  public void partitionStatisticsRefuseAnUnknownColumnBeforeReadingThePartitions() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());

    assertThrows(IllegalArgumentException.class, () -> MetadataQueries.getPartitionStatistics(
        client, DEFAULTS, "hive", "sales", "orders", null, null, List.of("nope"), 100));
    verify(client, never()).listPartitions(anyString(), anyString(), anyString(), anyInt());
  }

  @Test
  public void partitionStatisticsKeepTheOrderOfTheNamesAndNameEachPartitionOnce() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.getPartitionsByNames(byNames("dt=2025/country=RU", "dt=2024/country=RU", "dt=2025/country=RU")))
        .thenReturn(found(statisticsPartition("2024", "RU", "numRows", "1200"),
            statisticsPartition("2025", "RU", "numRows", "7")));

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(client, DEFAULTS, "hive", "sales", "orders",
        List.of("dt=2025/country=RU", "dt=2024/country=RU", "dt=2025/country=RU"), null, null, 100);

    assertThat(result.get("partitions"), is(List.of(
        row("partition", "dt=2025/country=RU", "row_count", "7"),
        row("partition", "dt=2024/country=RU", "row_count", "1200"))));
  }

  @Test
  public void partitionStatisticsFindANamedPartitionWhateverTheCaseOfItsName() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.getPartitionsByNames(byNames("DT=2024/COUNTRY=ru")))
        .thenReturn(found(statisticsPartition("2024", "RU", "numRows", "1200")));

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(
        client, DEFAULTS, "hive", "sales", "orders", List.of("DT=2024/COUNTRY=ru"), null, null, 100);

    assertThat(result.containsKey("missing"), is(false));
    assertThat(((List<?>) result.get("partitions")).size(), is(1));
  }

  @Test
  public void partitionStatisticsReadNoStatisticsWhenNoNamedPartitionExists() throws Exception {
    when(client.getTable("hive", "sales", "orders")).thenReturn(ordersTable());
    when(client.getPartitionsByNames(byNames("dt=2025/country=NO"))).thenReturn(found());

    Map<String, Object> result = MetadataQueries.getPartitionStatistics(
        client, DEFAULTS, "hive", "sales", "orders", List.of("dt=2025/country=NO"), null, List.of("amount"), 100);

    assertThat(result.get("missing"), is(List.of("dt=2025/country=NO")));
    verify(client, never()).getPartitionColumnStatistics(
        anyString(), anyString(), anyString(), anyList(), anyList(), isNull());
  }

  @Test
  public void describeTablesNameATableOnlyOnce() throws Exception {
    when(client.getTableObjectsByName("hive", "sales", List.of("orders", "orders"))).thenReturn(List.of(ordersTable()));

    Map<String, Object> result = MetadataQueries.describeTables(client, "hive", "sales", List.of("orders", "orders"));

    assertThat(((List<?>) result.get("tables")).size(), is(1));
  }

  @Test
  public void aDatabaseIsDescribedWithWhatTheMetastoreKeepsOfIt() throws Exception {
    when(client.getDatabase("hive", "sales")).thenReturn(databaseOf("sales"));

    Map<String, Object> result = MetadataQueries.describeDatabase(client, "hive", "sales");

    assertThat(result, is(row(
        "catalog", "hive", "database", "sales", "description", "Orders", "location",
        "hdfs://nn/warehouse/sales.db", "owner", "alice", "owner_type", "user", "created_time",
        "2023-11-14T22:13:20Z", "properties", Map.of("created_by", "hive"),
        "other_property_keys", List.of("password"))));
  }

  @Test
  public void aDatabaseWithoutACreationTimeSaysNothingOfIt() throws Exception {
    Database unstamped = databaseOf("sales");
    unstamped.setCreateTime(0);
    when(client.getDatabase("hive", "sales")).thenReturn(unstamped);

    assertThat(MetadataQueries.describeDatabase(client, "hive", "sales").containsKey("created_time"), is(false));
  }

  @Test
  public void aDatabaseTheMetastoreAnswersWithNothingIsNotFound() throws Exception {
    // The client gives none back for what its filter leaves out
    when(client.getDatabase("hive", "sales")).thenReturn(null);

    NoSuchObjectException failure = assertThrows(NoSuchObjectException.class,
        () -> MetadataQueries.describeDatabase(client, "hive", "sales"));

    assertThat(failure.getMessage(), is("There is no database named hive.sales"));
  }

  @Test
  public void aRemoteDatabaseTellsItsConnector() throws Exception {
    Database remote = databaseOf("sales");
    remote.setType(DatabaseType.REMOTE);
    remote.setConnector_name("jdbc");
    remote.setRemote_dbname("sales_remote");
    remote.setManagedLocationUri("hdfs://nn/warehouse/managed/sales.db");
    when(client.getDatabase("hive", "sales")).thenReturn(remote);

    Map<String, Object> result = MetadataQueries.describeDatabase(client, "hive", "sales");

    assertThat(result.get("type"), is("remote"));
    assertThat(result.get("connector"), is("jdbc"));
    assertThat(result.get("remote_database"), is("sales_remote"));
    assertThat(result.get("managed_location"), is("hdfs://nn/warehouse/managed/sales.db"));
  }

  @Test
  public void theFunctionsOfTheDefaultCatalogComeInOneCall() throws Exception {
    when(client.getAllFunctions()).thenReturn(allFunctions(functionOf("default", "TOP"), functionOf("sales", "tax")));

    Map<String, Object> result = MetadataQueries.listFunctions(client, "hive", null, null);

    assertThat(result, is(row("catalog", "hive", "functions",
        List.of(functionRow("default", "TOP"), functionRow("sales", "tax")), "truncated", false)));
    verify(client, never()).getFunctionsRequest(any());
    verify(client, never()).getFunction(anyString(), anyString(), anyString());
  }

  @Test
  public void theFunctionsOfOneDatabaseAreAskedForAlone() throws Exception {
    when(client.getFunctionsRequest(functionsOf("hive", "sales"))).thenReturn(functions(functionOf("sales", "tax")));

    Map<String, Object> result = MetadataQueries.listFunctions(client, "hive", "sales", null);

    assertThat(result.get("database"), is("sales"));
    assertThat(result.get("functions"), is(List.of(functionRow("sales", "tax"))));
    // The catalog is not read whole for one database of it
    verify(client, never()).getAllFunctions();
    verify(client, never()).getDatabases(anyString(), anyString());
  }

  @Test
  public void theFunctionsMatchThePatternHere() throws Exception {
    when(client.getAllFunctions()).thenReturn(allFunctions(functionOf("default", "TOP"), functionOf("sales", "tax")));

    Map<String, Object> result = MetadataQueries.listFunctions(client, "hive", null, Pattern.compile("ta.*"));

    assertThat(result.get("functions"), is(List.of(functionRow("sales", "tax"))));
  }

  @Test
  public void theFunctionsOfAnotherCatalogComeWholeInOneCallADatabase() throws Exception {
    when(client.getDatabases("second", ".*")).thenReturn(List.of("default", "sales"));
    when(client.getFunctionsRequest(functionsOf("second", "default")))
        .thenReturn(functions(functionOf("default", "TOP")));
    when(client.getFunctionsRequest(functionsOf("second", "sales")))
        .thenReturn(functions(functionOf("sales", "tax"), functionOf("sales", "total")));

    Map<String, Object> result = MetadataQueries.listFunctions(client, "second", null, null);

    assertThat(result, is(row("catalog", "second", "functions",
        List.of(functionRow("default", "TOP"), functionRow("sales", "tax"), functionRow("sales", "total")),
        "truncated", false)));
    verify(client, never()).getAllFunctions();
    verify(client, never()).getFunction(anyString(), anyString(), anyString());
  }

  @Test
  public void theFunctionsOfAnotherCatalogAreMatchedByThePattern() throws Exception {
    when(client.getDatabases("second", ".*")).thenReturn(List.of("sales"));
    when(client.getFunctionsRequest(functionsOf("second", "sales")))
        .thenReturn(functions(functionOf("sales", "tax"), functionOf("sales", "total")));

    Map<String, Object> result = MetadataQueries.listFunctions(client, "second", "sales", Pattern.compile("ta.*"));

    assertThat(result.get("functions"), is(List.of(functionRow("sales", "tax"))));
  }

  @Test
  public void theFunctionsOfADatabaseThatIsNotThereAreNotFound() throws Exception {
    when(client.getFunctionsRequest(functionsOf("hive", "nowhere"))).thenReturn(functions());
    // The client says it with this exception, whatever way inside the Metastore it takes
    when(client.getDatabase("hive", "nowhere")).thenThrow(new NoSuchObjectException("database hive.nowhere"));

    NoSuchObjectException failure = assertThrows(NoSuchObjectException.class,
        () -> MetadataQueries.listFunctions(client, "hive", "nowhere", null));

    assertThat(failure.getMessage(), is("There is no database named hive.nowhere"));
  }

  @Test
  public void aWalkForFunctionsThatRunsOutOfTimeWithAPatternIsCutAndNotBlamedOnThePattern() throws Exception {
    // The time goes into the listing calls, not into the pattern: the answer says what it left out
    when(client.getDatabases("second", ".*")).thenReturn(List.of("a", "b", "c"));
    when(client.getFunctionsRequest(functionsOf("second", "a"))).thenReturn(functionsOf("a", 2));
    when(client.getFunctionsRequest(functionsOf("second", "b"))).thenReturn(functionsOf("b", 2));
    AtomicLong clock = new AtomicLong();

    Map<String, Object> result = MetadataQueries.listFunctions(client, "second", null, Pattern.compile("zzz"),
        () -> clock.getAndAdd(Duration.ofSeconds(3).toNanos()));

    assertThat(result, is(row("catalog", "second", "functions", List.of(), "truncated", true)));
    verify(client, never()).getFunctionsRequest(functionsOf("second", "c"));
  }

  @Test
  public void aHeavyPatternIsAnErrorOnTheFunctionsOfACatalog() throws Exception {
    // Only the pattern is to blame when the first database of the walk cannot be matched in time
    when(client.getDatabases("second", ".*")).thenReturn(List.of("a", "b"));
    when(client.getFunctionsRequest(functionsOf("second", "a"))).thenReturn(functionsOf("a", 4));
    when(client.getAllFunctions()).thenReturn(allFunctions(
        functionOf("default", "f_000"), functionOf("default", "f_001"), functionOf("default", "f_002"),
        functionOf("default", "f_003")));
    AtomicLong clock = new AtomicLong();

    for (String catalog : List.of("second", "hive")) {
      IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
          () -> MetadataQueries.listFunctions(client, catalog, null, Pattern.compile("f"),
              () -> clock.getAndAdd(Duration.ofSeconds(6).toNanos())));

      assertThat(failure.getMessage(), is("The pattern was not done matching 4 names within the time the call had "
          + "left: write it simpler"));
    }
    verify(client, never()).getFunctionsRequest(functionsOf("second", "b"));
  }

  @Test
  public void aCatalogWithoutFunctionsThatIsNotThereIsNotFound() throws Exception {
    when(client.getDatabases("nowhere", ".*")).thenReturn(List.of());

    NoSuchObjectException failure = assertThrows(NoSuchObjectException.class,
        () -> MetadataQueries.listFunctions(client, "nowhere", null, null));

    assertThat(failure.getMessage(), is("No catalog nowhere"));
  }

  @Test
  public void theListedFunctionsAreCutAtFiveHundred() throws Exception {
    List<Function> many = new ArrayList<>();
    for (int i = 0; i < MetadataQueries.MAX_FUNCTIONS + 1; i++) {
      many.add(functionOf("default", "f_" + i));
    }
    when(client.getAllFunctions()).thenReturn(allFunctions(many.toArray(new Function[0])));

    Map<String, Object> result = MetadataQueries.listFunctions(client, "hive", null, null);

    assertThat(((List<?>) result.get("functions")).size(), is(MetadataQueries.MAX_FUNCTIONS));
    assertThat(result.get("truncated"), is(true));
  }

  @Test
  public void theFunctionsOfAnotherCatalogAreCutAtFiveHundred() throws Exception {
    List<Function> many = new ArrayList<>();
    for (int i = 0; i < MetadataQueries.MAX_FUNCTIONS + 1; i++) {
      many.add(functionOf("sales", "f_" + i));
    }
    when(client.getDatabases("second", ".*")).thenReturn(List.of("sales"));
    when(client.getFunctionsRequest(functionsOf("second", "sales")))
        .thenReturn(functions(many.toArray(new Function[0])));

    Map<String, Object> result = MetadataQueries.listFunctions(client, "second", null, null);

    assertThat(((List<?>) result.get("functions")).size(), is(MetadataQueries.MAX_FUNCTIONS));
    assertThat(result.get("truncated"), is(true));
  }

  @Test
  public void theFunctionsLeftOutAreTheLastOnesInTheOrderOfTheirNames() throws Exception {
    // The Metastore answers the functions in no particular order
    List<Function> ofDatabase = new ArrayList<>(List.of(functionOf("sales", "zulu"), functionOf("sales", "alpha")));
    for (int i = 0; i < MetadataQueries.MAX_FUNCTIONS - 1; i++) {
      ofDatabase.add(functionOf("sales", String.format("b_%03d", i)));
    }
    when(client.getDatabases("second", ".*")).thenReturn(List.of("sales"));
    when(client.getFunctionsRequest(functionsOf("second", "sales")))
        .thenReturn(functions(ofDatabase.toArray(new Function[0])));

    Map<String, Object> result = MetadataQueries.listFunctions(client, "second", null, null);

    List<?> rows = (List<?>) result.get("functions");
    assertThat(rows.size(), is(MetadataQueries.MAX_FUNCTIONS));
    assertThat(((Map<?, ?>) rows.get(0)).get("name"), is("alpha"));
    assertThat(((Map<?, ?>) rows.get(MetadataQueries.MAX_FUNCTIONS - 1)).get("name"),
        is(String.format("b_%03d", MetadataQueries.MAX_FUNCTIONS - 2)));
    assertThat(result.get("truncated"), is(true));
  }

  @Test
  public void aCatalogOfFunctionsIsReadInTheOrderOfItsDatabases() throws Exception {
    // The Metastore lists the databases in no particular order
    when(client.getDatabases("second", ".*")).thenReturn(List.of("zeta", "omega", "alpha"));
    when(client.getFunctionsRequest(functionsOf("second", "alpha"))).thenReturn(functionsOf("alpha", 300));
    when(client.getFunctionsRequest(functionsOf("second", "omega"))).thenReturn(functions(functionOf("omega", "o_1")));
    when(client.getFunctionsRequest(functionsOf("second", "zeta"))).thenReturn(functionsOf("zeta", 400));

    Map<String, Object> result = MetadataQueries.listFunctions(client, "second", null, null);

    // The ones left out are the last ones in the order of the databases and of the names
    List<?> rows = (List<?>) result.get("functions");
    assertThat(rows.size(), is(MetadataQueries.MAX_FUNCTIONS));
    assertThat(result.get("truncated"), is(true));
    assertThat(((Map<?, ?>) rows.get(0)).get("database"), is("alpha"));
    assertThat(((Map<?, ?>) rows.get(300)).get("database"), is("omega"));
    assertThat(((Map<?, ?>) rows.get(MetadataQueries.MAX_FUNCTIONS - 1)),
        is(functionRow("zeta", "f_" + String.format("%03d", MetadataQueries.MAX_FUNCTIONS - 1 - 301))));
  }

  @Test
  public void aCatalogIsNotAskedForMoreFunctionsOnceTheAnswerIsFull() throws Exception {
    when(client.getDatabases("second", ".*")).thenReturn(List.of("alpha", "zeta"));
    when(client.getFunctionsRequest(functionsOf("second", "alpha")))
        .thenReturn(functionsOf("alpha", MetadataQueries.MAX_FUNCTIONS + 1));

    Map<String, Object> result = MetadataQueries.listFunctions(client, "second", null, null);

    assertThat(((List<?>) result.get("functions")).size(), is(MetadataQueries.MAX_FUNCTIONS));
    assertThat(result.get("truncated"), is(true));
    verify(client, never()).getFunctionsRequest(functionsOf("second", "zeta"));
  }

  @Test
  public void aCatalogIsNotWalkedForFunctionsOnceTheTimeOfTheCallIsGone() throws Exception {
    when(client.getDatabases("second", ".*")).thenReturn(List.of("a", "b", "c", "d", "e"));
    for (String database : List.of("b", "c", "d")) {
      when(client.getFunctionsRequest(functionsOf("second", database))).thenReturn(functions());
    }
    when(client.getFunctionsRequest(functionsOf("second", "a"))).thenReturn(functions(functionOf("a", "f_a")));
    AtomicLong clock = new AtomicLong();

    Map<String, Object> result = MetadataQueries.listFunctions(client, "second", null, null,
        () -> clock.getAndAdd(Duration.ofSeconds(6).toNanos()));

    assertThat(result.get("functions"), is(List.of(functionRow("a", "f_a"))));
    assertThat(result.get("truncated"), is(true));
    verify(client, never()).getFunctionsRequest(functionsOf("second", "e"));
  }

  @Test
  public void aCatalogIsNotSaidToBeCutWhenItsLastDatabaseEndsWithTheTimeOfTheCall() throws Exception {
    when(client.getDatabases("second", ".*")).thenReturn(List.of("a", "b", "c"));
    for (String database : List.of("a", "b")) {
      when(client.getFunctionsRequest(functionsOf("second", database))).thenReturn(functions());
    }
    when(client.getFunctionsRequest(functionsOf("second", "c"))).thenReturn(functions(functionOf("c", "f_c")));
    AtomicLong clock = new AtomicLong();

    Map<String, Object> result = MetadataQueries.listFunctions(client, "second", null, null,
        () -> clock.getAndAdd(Duration.ofSeconds(6).toNanos()));

    assertThat(result, is(row("catalog", "second", "functions", List.of(functionRow("c", "f_c")), "truncated", false)));
  }

  @Test
  public void theStoredProceduresOfACatalogAreReadDatabaseByDatabase() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("sales", "default"));
    when(client.getAllStoredProcedures(new ListStoredProcedureRequest("hive")))
        .thenReturn(List.of("PIVOT", "load_orders", "calc_tax"));
    when(client.getAllStoredProcedures(proceduresOf("sales"))).thenReturn(List.of("PIVOT", "load_orders"));
    when(client.getAllStoredProcedures(proceduresOf("default"))).thenReturn(List.of("calc_tax"));
    when(client.getStoredProcedure(storedProcedureOf("sales", "PIVOT")))
        .thenReturn(procedureOf("sales", "PIVOT", "bob", "CREATE FUNCTION PIVOT(x DOUBLE) RETURNS DOUBLE ..."));
    when(client.getStoredProcedure(storedProcedureOf("sales", "load_orders"))).thenReturn(procedureOf("sales",
        "load_orders", "bob", "/* nightly */\nLPSQL CREATE PROCEDURE load_orders() ..."));
    when(client.getStoredProcedure(storedProcedureOf("default", "calc_tax"))).thenReturn(procedureOf("default",
        "calc_tax", "bob", "TSQL\nCREATE PROCEDURE calc_tax AS ..."));

    Map<String, Object> result = MetadataQueries.listStoredProcedures(client, "hive", null, null);

    assertThat(result, is(row("catalog", "hive", "stored_procedures", List.of(
        procedureRow("default", "calc_tax", "tsql", "procedure"),
        procedureRow("sales", "load_orders", "lpsql", "procedure"),
        procedureRow("sales", "PIVOT", "hplsql", "function")), "truncated", false)));
    // The names of a whole catalog come without their databases: they only tell whether there are any
    verify(client).getAllStoredProcedures(new ListStoredProcedureRequest("hive"));
  }

  @Test
  public void theStoredProceduresOfADatabaseNeedNoDatabases() throws Exception {
    when(client.getAllStoredProcedures(proceduresOf("sales"))).thenReturn(List.of("CLOSE_DAY"));
    when(client.getStoredProcedure(storedProcedureOf("sales", "CLOSE_DAY"))).thenReturn(procedureOf("sales",
        "CLOSE_DAY", "bob", "CREATE OR REPLACE PROCEDURE CLOSE_DAY() ..."));

    Map<String, Object> result = MetadataQueries.listStoredProcedures(client, "hive", "sales", null);

    assertThat(result.get("database"), is("sales"));
    assertThat(result.get("stored_procedures"), is(List.of(procedureRow("sales", "CLOSE_DAY", "hplsql", "procedure"))));
    verify(client, never()).getDatabases(anyString(), anyString());
  }

  @Test
  public void theStoredProceduresMatchThePatternHere() throws Exception {
    when(client.getAllStoredProcedures(proceduresOf("sales"))).thenReturn(List.of("CLOSE_DAY", "load_orders"));
    when(client.getStoredProcedure(storedProcedureOf("sales", "load_orders")))
        .thenReturn(procedureOf("sales", "load_orders", "bob", "TSQL CREATE PROCEDURE load_orders() ..."));

    Map<String, Object> result = MetadataQueries.listStoredProcedures(
        client, "hive", "sales", Pattern.compile("load.*"));

    assertThat(result.get("stored_procedures"),
        is(List.of(procedureRow("sales", "load_orders", "tsql", "procedure"))));
    verify(client, never()).getStoredProcedure(storedProcedureOf("sales", "CLOSE_DAY"));
  }

  @Test
  public void aStoredProcedureGoneBetweenTheListingAndTheReadIsSkipped() throws Exception {
    when(client.getAllStoredProcedures(proceduresOf("sales"))).thenReturn(List.of("gone", "kept"));
    when(client.getStoredProcedure(storedProcedureOf("sales", "gone"))).thenThrow(new NoSuchObjectException("gone"));
    when(client.getStoredProcedure(storedProcedureOf("sales", "kept")))
        .thenReturn(procedureOf("sales", "kept", "bob", "SELECT 1"));

    Map<String, Object> result = MetadataQueries.listStoredProcedures(client, "hive", "sales", null);

    assertThat(result.get("stored_procedures"), is(List.of(procedureRow("sales", "kept", "unknown", "unknown"))));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void theListedStoredProceduresAreCutAtTwoHundred() throws Exception {
    List<String> many = new ArrayList<>();
    for (int i = 0; i < MetadataQueries.MAX_STORED_PROCEDURES + 1; i++) {
      String name = String.format("p_%03d", i);
      many.add(name);
      when(client.getStoredProcedure(storedProcedureOf("sales", name)))
          .thenReturn(procedureOf("sales", name, "bob", "TSQL SELECT 1"));
    }
    // The Metastore lists the names in no particular order: the ones left out are the last ones in that order
    Collections.reverse(many);
    when(client.getAllStoredProcedures(proceduresOf("sales"))).thenReturn(many);

    Map<String, Object> result = MetadataQueries.listStoredProcedures(client, "hive", "sales", null);

    assertThat(((List<?>) result.get("stored_procedures")).size(), is(MetadataQueries.MAX_STORED_PROCEDURES));
    assertThat(result.get("truncated"), is(true));
    // The ones past the cap are not read at all
    verify(client, times(MetadataQueries.MAX_STORED_PROCEDURES)).getStoredProcedure(any());
    verify(client, never()).getStoredProcedure(storedProcedureOf("sales", "p_200"));
  }

  @Test
  public void theProceduresLeftOutAreTheLastOnesWithoutRegardToCase() throws Exception {
    List<String> names = new ArrayList<>(List.of("apple"));
    for (int i = 0; i < MetadataQueries.MAX_STORED_PROCEDURES; i++) {
      String name = String.format("B_%03d", i);
      names.add(name);
      when(client.getStoredProcedure(storedProcedureOf("sales", name)))
          .thenReturn(procedureOf("sales", name, "bob", "TSQL SELECT 1"));
    }
    when(client.getStoredProcedure(storedProcedureOf("sales", "apple")))
        .thenReturn(procedureOf("sales", "apple", "bob", "TSQL SELECT 1"));
    when(client.getAllStoredProcedures(proceduresOf("sales"))).thenReturn(names);

    Map<String, Object> result = MetadataQueries.listStoredProcedures(client, "hive", "sales", null);

    // apple comes before B_000 without regard to case, and after every B name with it
    List<?> rows = (List<?>) result.get("stored_procedures");
    assertThat(rows.size(), is(MetadataQueries.MAX_STORED_PROCEDURES));
    assertThat(((Map<?, ?>) rows.get(0)).get("name"), is("apple"));
    assertThat(result.get("truncated"), is(true));
    verify(client, never()).getStoredProcedure(
        storedProcedureOf("sales", String.format("B_%03d", MetadataQueries.MAX_STORED_PROCEDURES - 1)));
  }

  @Test
  public void theProceduresOfADatabaseThatIsNotThereAreNotFound() throws Exception {
    when(client.getAllStoredProcedures(proceduresOf("nowhere"))).thenReturn(List.of());
    when(client.getDatabase("hive", "nowhere")).thenThrow(new NoSuchObjectException("database hive.nowhere"));

    NoSuchObjectException failure = assertThrows(NoSuchObjectException.class,
        () -> MetadataQueries.listStoredProcedures(client, "hive", "nowhere", null));

    assertThat(failure.getMessage(), is("There is no database named hive.nowhere"));
  }

  @Test
  public void aCatalogOfProceduresIsReadInTheOrderOfItsDatabases() throws Exception {
    // The Metastore lists the databases in no particular order
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("zeta", "zulu", "alpha", "omega"));
    when(client.getAllStoredProcedures(new ListStoredProcedureRequest("hive"))).thenReturn(List.of("o_1"));
    when(client.getAllStoredProcedures(proceduresOf("omega"))).thenReturn(List.of("o_1"));
    when(client.getStoredProcedure(storedProcedureOf("omega", "o_1")))
        .thenReturn(procedureOf("omega", "o_1", "bob", "TSQL SELECT 1"));
    List<String> ofAlpha = new ArrayList<>();
    List<String> ofZeta = new ArrayList<>();
    for (int i = 0; i < 150; i++) {
      String name = "p_" + String.format("%03d", i);
      ofAlpha.add(name);
      ofZeta.add(name);
      when(client.getStoredProcedure(storedProcedureOf("alpha", name)))
          .thenReturn(procedureOf("alpha", name, "bob", "TSQL SELECT 1"));
      when(client.getStoredProcedure(storedProcedureOf("zeta", name)))
          .thenReturn(procedureOf("zeta", name, "bob", "TSQL SELECT 1"));
    }
    when(client.getAllStoredProcedures(proceduresOf("alpha"))).thenReturn(ofAlpha);
    when(client.getAllStoredProcedures(proceduresOf("zeta"))).thenReturn(ofZeta);

    Map<String, Object> result = MetadataQueries.listStoredProcedures(client, "hive", null, null);

    // The ones left out are the last ones in the order of the databases and of the names
    List<?> rows = (List<?>) result.get("stored_procedures");
    assertThat(rows.size(), is(MetadataQueries.MAX_STORED_PROCEDURES));
    assertThat(result.get("truncated"), is(true));
    assertThat(((Map<?, ?>) rows.get(0)).get("database"), is("alpha"));
    assertThat(((Map<?, ?>) rows.get(150)).get("database"), is("omega"));
    assertThat(((Map<?, ?>) rows.get(151)).get("database"), is("zeta"));
    // Only the procedures that fit are read, and no database is asked once the answer is full
    verify(client, times(MetadataQueries.MAX_STORED_PROCEDURES)).getStoredProcedure(any());
    verify(client, never()).getStoredProcedure(storedProcedureOf("zeta", "p_100"));
    verify(client, never()).getAllStoredProcedures(proceduresOf("zulu"));
  }

  @Test
  public void aHeavyPatternIsCutOffWithinTheBudgetOfTheWholeCall() throws Exception {
    // The clock is read before every name: twenty seconds is all a call has
    when(client.getAllStoredProcedures(proceduresOf("sales")))
        .thenReturn(List.of("p_1", "p_2", "p_3", "p_4", "p_5"));
    AtomicLong clock = new AtomicLong();

    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> MetadataQueries.listStoredProcedures(client, "hive", "sales", Pattern.compile("p"),
            () -> clock.getAndAdd(Duration.ofSeconds(6).toNanos())));

    assertThat(failure.getMessage(), is("The pattern was not done matching 5 names within the time the call had "
        + "left: write it simpler"));
    verify(client, never()).getStoredProcedure(any());
  }

  @Test
  public void theProceduresOfACatalogWithoutAnyAreAnsweredInTwoCalls() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("a", "b", "c"));
    when(client.getAllStoredProcedures(new ListStoredProcedureRequest("hive"))).thenReturn(List.of());

    Map<String, Object> result = MetadataQueries.listStoredProcedures(client, "hive", null, null);

    assertThat(result, is(row("catalog", "hive", "stored_procedures", List.of(), "truncated", false)));
    verify(client, never()).getAllStoredProcedures(proceduresOf("a"));
  }

  @Test
  public void aCatalogIsNotWalkedForProceduresOnceTheTimeOfTheCallIsGone() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("a", "b", "c", "d", "e"));
    when(client.getAllStoredProcedures(new ListStoredProcedureRequest("hive"))).thenReturn(List.of("p"));
    for (String database : List.of("a", "b", "c", "d")) {
      when(client.getAllStoredProcedures(proceduresOf(database))).thenReturn(List.of());
    }
    AtomicLong clock = new AtomicLong();

    Map<String, Object> result = MetadataQueries.listStoredProcedures(client, "hive", null, null,
        () -> clock.getAndAdd(Duration.ofSeconds(6).toNanos()));

    assertThat(result, is(row("catalog", "hive", "stored_procedures", List.of(), "truncated", true)));
    verify(client, never()).getAllStoredProcedures(proceduresOf("e"));
  }

  @Test
  public void aCatalogOfProceduresIsNotSaidToBeCutWhenItsLastDatabaseEndsWithTheTimeOfTheCall() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("a", "b", "c"));
    when(client.getAllStoredProcedures(new ListStoredProcedureRequest("hive"))).thenReturn(List.of("p"));
    for (String database : List.of("a", "b")) {
      when(client.getAllStoredProcedures(proceduresOf(database))).thenReturn(List.of());
    }
    when(client.getAllStoredProcedures(proceduresOf("c"))).thenReturn(List.of("p"));
    when(client.getStoredProcedure(storedProcedureOf("c", "p")))
        .thenReturn(procedureOf("c", "p", "bob", "TSQL SELECT 1"));
    AtomicLong clock = new AtomicLong();

    Map<String, Object> result = MetadataQueries.listStoredProcedures(client, "hive", null, null,
        () -> clock.getAndAdd(Duration.ofSeconds(5).toNanos()));

    assertThat(result, is(row("catalog", "hive", "stored_procedures",
        List.of(procedureRow("c", "p", "tsql", "procedure")), "truncated", false)));
  }

  @Test
  public void aCallToTheMetastoreThatUsedUpTheTimeIsCutAndNotBlamedOnThePattern() throws Exception {
    // The listing of the databases, or of the whole catalog, can use up the time of the call by itself
    when(client.getDatabases("second", ".*")).thenReturn(List.of("a"));
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("a"));
    when(client.getAllFunctions()).thenReturn(allFunctions(functionOf("default", "f_1")));
    AtomicLong clock = new AtomicLong();
    LongSupplier spent = () -> clock.getAndAdd(Duration.ofSeconds(25).toNanos());
    Pattern pattern = Pattern.compile("f");

    assertThat(MetadataQueries.listFunctions(client, "second", null, pattern, spent),
        is(row("catalog", "second", "functions", List.of(), "truncated", true)));
    assertThat(MetadataQueries.listFunctions(client, "hive", null, pattern, spent),
        is(row("catalog", "hive", "functions", List.of(), "truncated", true)));
    assertThat(MetadataQueries.listStoredProcedures(client, "hive", null, pattern, spent),
        is(row("catalog", "hive", "stored_procedures", List.of(), "truncated", true)));
    verify(client, never()).getFunctionsRequest(any());
    verify(client, never()).getAllStoredProcedures(any());
  }

  @Test
  public void aListingCallThatUsedUpTheTimeIsCutAndNotBlamedOnThePattern() throws Exception {
    // The call that lists a database can cross the deadline by itself: the pattern had no time left
    AtomicInteger reads = new AtomicInteger();
    LongSupplier spent = () -> reads.incrementAndGet() < 3 ? 0L : Duration.ofSeconds(25).toNanos();
    when(client.getDatabases("second", ".*")).thenReturn(List.of("a", "b"));
    when(client.getFunctionsRequest(functionsOf("second", "a"))).thenReturn(functionsOf("a", 2));
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("a", "b"));
    when(client.getAllStoredProcedures(new ListStoredProcedureRequest("hive"))).thenReturn(List.of("p"));
    when(client.getAllStoredProcedures(proceduresOf("a"))).thenReturn(List.of("p_1", "p_2"));
    Pattern pattern = Pattern.compile("f");

    assertThat(MetadataQueries.listFunctions(client, "second", null, pattern, spent),
        is(row("catalog", "second", "functions", List.of(), "truncated", true)));
    reads.set(0);
    assertThat(MetadataQueries.listFunctions(client, "second", "a", pattern, spent),
        is(row("catalog", "second", "database", "a", "functions", List.of(), "truncated", true)));
    reads.set(0);
    assertThat(MetadataQueries.listStoredProcedures(client, "hive", null, pattern, spent),
        is(row("catalog", "hive", "stored_procedures", List.of(), "truncated", true)));
    reads.set(0);
    assertThat(MetadataQueries.listStoredProcedures(client, "hive", "a", pattern, spent),
        is(row("catalog", "hive", "database", "a", "stored_procedures", List.of(), "truncated", true)));
    verify(client, never()).getFunctionsRequest(functionsOf("second", "b"));
    verify(client, never()).getAllStoredProcedures(proceduresOf("b"));
  }

  @Test
  public void aWalkForProceduresThatRunsOutOfTimeWithAPatternIsCutAndNotBlamedOnThePattern() throws Exception {
    // The time goes into the listing calls, not into the pattern: the answer says what it left out
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("a", "b", "c"));
    when(client.getAllStoredProcedures(new ListStoredProcedureRequest("hive"))).thenReturn(List.of("p"));
    when(client.getAllStoredProcedures(proceduresOf("a"))).thenReturn(List.of("p_1", "p_2"));
    when(client.getAllStoredProcedures(proceduresOf("b"))).thenReturn(List.of("p_1", "p_2"));
    AtomicLong clock = new AtomicLong();

    Map<String, Object> result = MetadataQueries.listStoredProcedures(client, "hive", null, Pattern.compile("zzz"),
        () -> clock.getAndAdd(Duration.ofSeconds(3).toNanos()));

    assertThat(result, is(row("catalog", "hive", "stored_procedures", List.of(), "truncated", true)));
    verify(client, never()).getAllStoredProcedures(proceduresOf("c"));
  }

  @Test
  public void theReadsOfADatabaseStopWithTheTimeOfTheCall() throws Exception {
    when(client.getAllStoredProcedures(proceduresOf("sales"))).thenReturn(List.of("p_1", "p_2", "p_3"));
    for (String name : List.of("p_1", "p_2", "p_3")) {
      when(client.getStoredProcedure(storedProcedureOf("sales", name)))
          .thenReturn(procedureOf("sales", name, "bob", "TSQL SELECT 1"));
    }
    AtomicLong clock = new AtomicLong();

    Map<String, Object> result = MetadataQueries.listStoredProcedures(client, "hive", "sales", null,
        () -> clock.getAndAdd(Duration.ofSeconds(9).toNanos()));

    assertThat(result.get("stored_procedures"), is(List.of(procedureRow("sales", "p_1", "tsql", "procedure"))));
    assertThat(result.get("truncated"), is(true));
    verify(client, never()).getStoredProcedure(storedProcedureOf("sales", "p_2"));
    verify(client, never()).getStoredProcedure(storedProcedureOf("sales", "p_3"));
  }

  @Test
  public void aStoredProcedureIsFoundUnderAnotherCaseOfItsName() throws Exception {
    when(client.getStoredProcedure(storedProcedureOf("sales", "Load_Orders")))
        .thenThrow(new NoSuchObjectException("Load_Orders"));
    when(client.getStoredProcedure(storedProcedureOf("sales", "load_orders"))).thenReturn(procedureOf("sales",
        "load_orders", "bob", "TSQL CREATE PROCEDURE load_orders() ..."));

    Map<String, Object> result = MetadataQueries.storedProcedure(client, "hive", "sales", "Load_Orders");

    assertThat(result, is(row("catalog", "hive", "database", "sales", "name", "load_orders", "owner", "bob",
        "dialect", "tsql", "kind", "procedure", "source", "TSQL CREATE PROCEDURE load_orders() ...",
        "source_truncated", false)));
    verify(client, never()).getStoredProcedure(storedProcedureOf("sales", "LOAD_ORDERS"));
  }

  @Test
  public void aStoredProcedureIsAlsoLookedForInUpperCase() throws Exception {
    when(client.getStoredProcedure(storedProcedureOf("sales", "close_day")))
        .thenThrow(new NoSuchObjectException("close_day"));
    when(client.getStoredProcedure(storedProcedureOf("sales", "CLOSE_DAY"))).thenReturn(procedureOf("sales",
        "CLOSE_DAY", "bob", "CREATE PROCEDURE CLOSE_DAY() ..."));

    Map<String, Object> result = MetadataQueries.storedProcedure(client, "hive", "sales", "close_day");

    assertThat(result.get("dialect"), is("hplsql"));
    assertThat(result.get("kind"), is("procedure"));
  }

  @Test
  public void aStoredProcedureThatIsNotThereIsNotFound() throws Exception {
    for (String spelling : List.of("missing", "MISSING")) {
      when(client.getStoredProcedure(storedProcedureOf("sales", spelling)))
          .thenThrow(new NoSuchObjectException(spelling));
    }

    NoSuchObjectException failure = assertThrows(NoSuchObjectException.class,
        () -> MetadataQueries.storedProcedure(client, "hive", "sales", "Missing"));

    assertThat(failure.getMessage(), is("hive.sales.Missing stored procedure not found"));
  }

  @Test
  public void aBatchOfTsqlOrLpsqlIsAFunctionWhenItCreatesOne() throws Exception {
    assertThat(MetadataQueries.dialect("TSQL CREATE FUNCTION tax(@amount DECIMAL(10,2)) RETURNS DECIMAL(10,2) ..."),
        is("tsql"));
    assertThat(MetadataQueries.kind("TSQL CREATE FUNCTION tax(@amount DECIMAL(10,2)) RETURNS DECIMAL(10,2) ..."),
        is("function"));
    assertThat(MetadataQueries.kind("LPSQL $$ CREATE PROCEDURE close_day() ... $$"), is("procedure"));
    assertThat(MetadataQueries.dialect("LPSQL $$ CREATE PROCEDURE close_day() ... $$"), is("lpsql"));
  }

  @Test
  public void theStatementIsSeenPastLongCommentsAndWhitespace() {
    // The dialect and the kind are read from the start of the code, not of the source: what comes before it
    // is skipped however long it is
    String comment = "/* " + "x".repeat(1_000) + " */\n";
    String blank = " ".repeat(300) + "-- " + "y".repeat(1_000) + "\n";
    assertThat(MetadataQueries.dialect(comment + "TSQL SELECT 1"), is("tsql"));
    assertThat(MetadataQueries.dialect(blank + "CREATE PROCEDURE close_day() ..."), is("hplsql"));
    assertThat(MetadataQueries.kind("TSQL\n" + blank + "CREATE FUNCTION tax(@amount INT) RETURNS INT ..."),
        is("function"));
    assertThat(MetadataQueries.kind(comment + "CREATE FUNCTION PIVOT(x DOUBLE) ..."), is("function"));
    // The whitespace and the comments inside a statement count for one space, however long they are
    assertThat(MetadataQueries.dialect("CREATE" + " ".repeat(300) + "PROCEDURE close_day() ..."), is("hplsql"));
    assertThat(MetadataQueries.kind("CREATE  /* x */\nOR\tREPLACE FUNCTION tax() ..."), is("function"));
    assertThat(MetadataQueries.kind("TSQL CREATE /* nightly */ FUNCTION tax(@amount INT) ..."), is("function"));
  }

  @Test
  public void aLongSourceOfAStoredProcedureIsCut() throws Exception {
    String source = "TSQL SELECT '" + "x".repeat(MetadataQueries.MAX_SOURCE_LENGTH) + "'";
    when(client.getStoredProcedure(storedProcedureOf("sales", "big")))
        .thenReturn(procedureOf("sales", "big", "bob", source));

    Map<String, Object> result = MetadataQueries.storedProcedure(client, "hive", "sales", "big");

    assertThat(((String) result.get("source")).length(), is(MetadataQueries.MAX_SOURCE_LENGTH));
    assertThat(result.get("source_truncated"), is(true));
  }

  @Test
  public void aSourceIsNotCutInsideAPairOfSurrogates() throws Exception {
    // One character outside the basic plane takes two units: the cut lands on the first of a pair
    String source = "TSQL xy" + "\ud83d\ude00".repeat(MetadataQueries.MAX_SOURCE_LENGTH / 2 + 10);
    when(client.getStoredProcedure(storedProcedureOf("sales", "big")))
        .thenReturn(procedureOf("sales", "big", "bob", source));

    Map<String, Object> result = MetadataQueries.storedProcedure(client, "hive", "sales", "big");

    String cut = (String) result.get("source");
    assertThat(cut.length(), is(MetadataQueries.MAX_SOURCE_LENGTH - 1));
    assertThat(Character.isHighSurrogate(cut.charAt(cut.length() - 1)), is(false));
    assertThat(result.get("source_truncated"), is(true));
  }

  @Test
  public void aSearchWithoutTypesAsksForTheNamesAlone() throws Exception {
    // The call that tells the types reads the comments of every table too: it costs four times the names
    when(client.getTables("hive", "sales", ".*")).thenReturn(List.of("orders"));
    when(client.getTableObjectsByName("hive", "sales", List.of("orders"))).thenReturn(List.of(ordersTable()));

    Map<String, Object> result = MetadataQueries.searchColumns(client, "hive", "sales", Pattern.compile("id"), null,
        null, null);

    assertThat(result.get("scanned_tables"), is(1));
    verify(client, never()).getTableMeta(anyString(), anyString(), anyString(), any());
  }

  @Test
  public void aSearchWithoutTypesNamesAMissingDatabaseTheWayTheOtherCallsDo() throws Exception {
    // The call for the names alone says a missing database itself
    when(client.getTables("hive", "nowhere", ".*"))
        .thenThrow(new UnknownDBException("Could not find database nowhere"));
    when(client.getDatabase("hive", "nowhere")).thenThrow(new NoSuchObjectException("database hive.nowhere"));

    NoSuchObjectException failure = assertThrows(NoSuchObjectException.class, () -> MetadataQueries.searchColumns(
        client, "hive", "nowhere", Pattern.compile("id"), null, null, null));

    assertThat(failure.getMessage(), is("There is no database named hive.nowhere"));
  }

  private static Database databaseOf(String name) {
    Database database = new Database(name, "Orders", "hdfs://nn/warehouse/sales.db",
        Map.of("created_by", "hive", "password", "secret"));
    database.setCatalogName("hive");
    database.setOwnerName("alice");
    database.setOwnerType(PrincipalType.USER);
    database.setCreateTime(1_700_000_000);
    return database;
  }

  private static Function functionOf(String database, String name) {
    Function function = new Function(name, database, "org.example." + name.toLowerCase(Locale.ROOT), "alice",
        PrincipalType.USER, 1_700_000_000, FunctionType.JAVA,
        List.of(new ResourceUri(ResourceType.JAR, "hdfs://nn/lib/example.jar")));
    function.setCatName("hive");
    return function;
  }

  private static Map<String, Object> functionRow(String database, String name) {
    return row("database", database, "name", name, "class_name", "org.example." + name.toLowerCase(Locale.ROOT),
        "owner", "alice",
        "owner_type", "user", "type", "java", "resources",
        List.of(Map.of("type", "jar", "uri", "hdfs://nn/lib/example.jar")), "created_time", "2023-11-14T22:13:20Z");
  }

  /** The functions f_000, f_001, ... of a database. */
  private static GetFunctionsResponse functionsOf(String database, int count) {
    List<Function> functions = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      functions.add(functionOf(database, String.format("f_%03d", i)));
    }
    return functions(functions.toArray(new Function[0]));
  }

  private static GetAllFunctionsResponse allFunctions(Function... functions) {
    GetAllFunctionsResponse all = new GetAllFunctionsResponse();
    all.setFunctions(List.of(functions));
    return all;
  }

  /** What is asked of another catalog: every function of the database, whole. */
  private static GetFunctionsRequest functionsOf(String catalog, String database) {
    GetFunctionsRequest request = new GetFunctionsRequest(database);
    request.setCatalogName(catalog);
    request.setPattern(".*");
    request.setReturnNames(false);
    return request;
  }

  private static GetFunctionsResponse functions(Function... functions) {
    GetFunctionsResponse response = new GetFunctionsResponse();
    response.setFunctions(List.of(functions));
    return response;
  }

  private static ListStoredProcedureRequest proceduresOf(String database) {
    ListStoredProcedureRequest request = new ListStoredProcedureRequest("hive");
    request.setDbName(database);
    return request;
  }

  private static StoredProcedureRequest storedProcedureOf(String database, String name) {
    return new StoredProcedureRequest("hive", database, name);
  }

  private static StoredProcedure procedureOf(String database, String name, String owner, String source) {
    return new StoredProcedure(name, database, "hive", owner, source);
  }

  private static Map<String, Object> procedureRow(String database, String name, String dialect, String kind) {
    return row("database", database, "name", name, "owner", "bob", "dialect", dialect, "kind", kind);
  }

  private static SQLPrimaryKey primaryKey(String column, int sequence, String name) {
    return new SQLPrimaryKey("sales", "orders", column, sequence, name, true, false, true);
  }

  private static SQLUniqueConstraint unique(String column, int sequence, String name) {
    return new SQLUniqueConstraint("hive", "sales", "orders", column, sequence, name, true, false, true);
  }

  private static SQLNotNullConstraint notNull(String column, String name) {
    return new SQLNotNullConstraint("hive", "sales", "orders", column, name, true, false, true);
  }

  private static SQLForeignKey foreignKey(
      String column, int sequence, String name, String referencedTable, String referencedColumn) {
    return new SQLForeignKey("sales", referencedTable, referencedColumn, "sales", "orders", column, sequence,
        0, 0, name, "customers_pk", false, false, true);
  }

  private static SQLCheckConstraint check(String column, String expression, String name) {
    return new SQLCheckConstraint("hive", "sales", "orders", column, expression, name, true, false, true);
  }

  private static SQLDefaultConstraint defaultOf(String column, String value, String name) {
    return new SQLDefaultConstraint("hive", "sales", "orders", column, value, name, true, false, true);
  }

  private static Table ordersTable() {
    Table table = new Table();
    table.setDbName("sales");
    table.setTableName("orders");
    table.setTableType("MANAGED_TABLE");
    table.setOwner("etl");
    table.setCreateTime(1_700_000_000);
    table.setParameters(Map.of("numRows", "42", "comment", "Customer orders"));
    StorageDescriptor sd = new StorageDescriptor();
    sd.setCols(List.of(
        new FieldSchema("id", "int", "identifier"),
        new FieldSchema("name", "string", null),
        new FieldSchema("amount", "decimal(10,2)", null),
        new FieldSchema("created", "date", null),
        new FieldSchema("payload", "binary", null)));
    sd.setLocation("hdfs://nn/warehouse/sales.db/orders");
    sd.setInputFormat(ORC_INPUT);
    sd.setOutputFormat(ORC_OUTPUT);
    sd.setSerdeInfo(new SerDeInfo("orders", ORC_SERDE, null));
    table.setSd(sd);
    table.setPartitionKeys(List.of(
        new FieldSchema("dt", "string", "day"),
        new FieldSchema("country", "string", null)));
    return table;
  }

  private static Map<String, Object> column(String name, String type, String comment) {
    Map<String, Object> column = new LinkedHashMap<>();
    column.put("name", name);
    column.put("type", type);
    if (comment != null) {
      column.put("comment", comment);
    }
    return column;
  }

  private static Map<String, Object> statsRow(String column, String type, Object... stats) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("column", column);
    row.put("type", type);
    for (int i = 0; i < stats.length; i += 2) {
      row.put((String) stats[i], stats[i + 1]);
    }
    return row;
  }

  private static ColumnStatisticsObj statistics(String column, ColumnStatisticsData data) {
    ColumnStatisticsObj statistics = new ColumnStatisticsObj();
    statistics.setColName(column);
    statistics.setStatsData(data);
    return statistics;
  }

  private static ColumnStatisticsObj longStats(
      String column, Long low, Long high, long nulls, long dvs) {
    LongColumnStatsData data = new LongColumnStatsData();
    if (low != null) {
      data.setLowValue(low);
    }
    if (high != null) {
      data.setHighValue(high);
    }
    data.setNumNulls(nulls);
    data.setNumDVs(dvs);
    return statistics(column, union(data));
  }

  private static ColumnStatisticsObj doubleStats(String column, double low, double high, long nulls, long dvs) {
    DoubleColumnStatsData data = new DoubleColumnStatsData();
    data.setLowValue(low);
    data.setHighValue(high);
    data.setNumNulls(nulls);
    data.setNumDVs(dvs);
    return statistics(column, union(data));
  }

  private static ColumnStatisticsObj stringStats(
      String column, long maxLength, double avgLength, long nulls, long dvs) {
    StringColumnStatsData data = new StringColumnStatsData();
    data.setMaxColLen(maxLength);
    data.setAvgColLen(avgLength);
    data.setNumNulls(nulls);
    data.setNumDVs(dvs);
    return statistics(column, union(data));
  }

  private static ColumnStatisticsObj binaryStats(String column, long maxLength, double avgLength, long nulls) {
    BinaryColumnStatsData data = new BinaryColumnStatsData();
    data.setMaxColLen(maxLength);
    data.setAvgColLen(avgLength);
    data.setNumNulls(nulls);
    return statistics(column, union(data));
  }

  private static ColumnStatisticsObj decimalStats(
      String column, String low, String high, long nulls, long dvs) {
    DecimalColumnStatsData data = new DecimalColumnStatsData();
    data.setLowValue(decimal(low));
    data.setHighValue(decimal(high));
    data.setNumNulls(nulls);
    data.setNumDVs(dvs);
    return statistics(column, union(data));
  }

  private static ColumnStatisticsObj dateStats(String column, String low, String high, long nulls, long dvs) {
    DateColumnStatsData data = new DateColumnStatsData();
    data.setLowValue(new Date(LocalDate.parse(low).toEpochDay()));
    data.setHighValue(new Date(LocalDate.parse(high).toEpochDay()));
    data.setNumNulls(nulls);
    data.setNumDVs(dvs);
    return statistics(column, union(data));
  }

  private static ColumnStatisticsObj timestampStats(
      String column, String low, String high, long nulls, long dvs) {
    TimestampColumnStatsData data = new TimestampColumnStatsData();
    data.setLowValue(new Timestamp(Instant.parse(low).getEpochSecond()));
    data.setHighValue(new Timestamp(Instant.parse(high).getEpochSecond()));
    data.setNumNulls(nulls);
    data.setNumDVs(dvs);
    return statistics(column, union(data));
  }

  private static ColumnStatisticsObj booleanStats(String column, long trues, long falses, long nulls) {
    BooleanColumnStatsData data = new BooleanColumnStatsData();
    data.setNumTrues(trues);
    data.setNumFalses(falses);
    data.setNumNulls(nulls);
    return statistics(column, union(data));
  }

  private static Decimal decimal(String value) {
    BigDecimal decimal = new BigDecimal(value);
    return new Decimal((short) decimal.scale(), ByteBuffer.wrap(decimal.unscaledValue().toByteArray()));
  }

  private static ColumnStatisticsData union(LongColumnStatsData stats) {
    ColumnStatisticsData union = new ColumnStatisticsData();
    union.setLongStats(stats);
    return union;
  }

  private static ColumnStatisticsData union(DoubleColumnStatsData stats) {
    ColumnStatisticsData union = new ColumnStatisticsData();
    union.setDoubleStats(stats);
    return union;
  }

  private static ColumnStatisticsData union(StringColumnStatsData stats) {
    ColumnStatisticsData union = new ColumnStatisticsData();
    union.setStringStats(stats);
    return union;
  }

  private static ColumnStatisticsData union(BinaryColumnStatsData stats) {
    ColumnStatisticsData union = new ColumnStatisticsData();
    union.setBinaryStats(stats);
    return union;
  }

  private static ColumnStatisticsData union(DecimalColumnStatsData stats) {
    ColumnStatisticsData union = new ColumnStatisticsData();
    union.setDecimalStats(stats);
    return union;
  }

  private static ColumnStatisticsData union(DateColumnStatsData stats) {
    ColumnStatisticsData union = new ColumnStatisticsData();
    union.setDateStats(stats);
    return union;
  }

  private static ColumnStatisticsData union(TimestampColumnStatsData stats) {
    ColumnStatisticsData union = new ColumnStatisticsData();
    union.setTimestampStats(stats);
    return union;
  }

  private static ColumnStatisticsData union(BooleanColumnStatsData stats) {
    ColumnStatisticsData union = new ColumnStatisticsData();
    union.setBooleanStats(stats);
    return union;
  }

  /** The tables a database holds, as the list tools and the search for columns both ask for them. */
  private List<TableMeta> holds(String catalog, String database, List<TableMeta> tables) throws Exception {
    when(client.getTableMeta(catalog, database, ".*", null)).thenReturn(tables);
    when(client.getTables(catalog, database, ".*"))
        .thenReturn(tables.stream().map(TableMeta::getTableName).toList());
    return tables;
  }
}
