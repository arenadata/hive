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
import org.apache.hadoop.hive.metastore.api.BinaryColumnStatsData;
import org.apache.hadoop.hive.metastore.api.BooleanColumnStatsData;
import org.apache.hadoop.hive.metastore.api.ColumnStatisticsData;
import org.apache.hadoop.hive.metastore.api.ColumnStatisticsObj;
import org.apache.hadoop.hive.metastore.api.Date;
import org.apache.hadoop.hive.metastore.api.DateColumnStatsData;
import org.apache.hadoop.hive.metastore.api.Decimal;
import org.apache.hadoop.hive.metastore.api.DecimalColumnStatsData;
import org.apache.hadoop.hive.metastore.api.DoubleColumnStatsData;
import org.apache.hadoop.hive.metastore.api.FieldSchema;
import org.apache.hadoop.hive.metastore.api.LongColumnStatsData;
import org.apache.hadoop.hive.metastore.api.SerDeInfo;
import org.apache.hadoop.hive.metastore.api.StorageDescriptor;
import org.apache.hadoop.hive.metastore.api.StringColumnStatsData;
import org.apache.hadoop.hive.metastore.api.Table;
import org.apache.hadoop.hive.metastore.api.TableMeta;
import org.apache.hadoop.hive.metastore.api.Timestamp;
import org.apache.hadoop.hive.metastore.api.TimestampColumnStatsData;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests {@link MetadataQueries} on a mocked Metastore client.
 */
public class MetadataQueriesTest {
  private static final String ORC_INPUT = "org.apache.hadoop.hive.ql.io.orc.OrcInputFormat";
  private static final String ORC_OUTPUT = "org.apache.hadoop.hive.ql.io.orc.OrcOutputFormat";
  private static final String ORC_SERDE = "org.apache.hadoop.hive.ql.io.orc.OrcSerde";
  private static final List<String> ORDER_COLUMNS = List.of("id", "name", "amount", "created", "payload");

  private final IMetaStoreClient client = Mockito.mock(IMetaStoreClient.class);

  @Test
  public void listDatabasesReturnsNames() throws Exception {
    when(client.getDatabases("sa.*")).thenReturn(List.of("sales", "sandbox"));

    Map<String, Object> result = MetadataQueries.listDatabases(client, "sa.*");

    assertThat(result.get("databases"), is(List.of("sales", "sandbox")));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void listDatabasesCutsTheAnswerAtTheLimit() throws Exception {
    List<String> names = new ArrayList<>();
    for (int i = 0; i <= MetadataQueries.MAX_DATABASES; i++) {
      names.add("db" + i);
    }
    when(client.getDatabases(".*")).thenReturn(names);

    Map<String, Object> result = MetadataQueries.listDatabases(client, ".*");

    assertThat(((List<?>) result.get("databases")).size(), is(MetadataQueries.MAX_DATABASES));
    assertThat(result.get("truncated"), is(true));
  }

  @Test
  public void listTablesReturnsNamesAndTypes() throws Exception {
    when(client.getTableMeta("sales", ".*", null)).thenReturn(List.of(
        new TableMeta("sales", "orders", "MANAGED_TABLE"),
        new TableMeta("sales", "events", "EXTERNAL_TABLE")));

    Map<String, Object> result = MetadataQueries.listTables(client, "sales", ".*", null);

    assertThat(result.get("database"), is("sales"));
    assertThat(result.get("tables"), is(List.of(
        Map.of("name", "orders", "type", "MANAGED_TABLE"),
        Map.of("name", "events", "type", "EXTERNAL_TABLE"))));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void listTablesPassesTheTypeFilterToTheMetastore() throws Exception {
    when(client.getTableMeta("sales", ".*", List.of("EXTERNAL_TABLE")))
        .thenReturn(List.of(new TableMeta("sales", "events", "EXTERNAL_TABLE")));

    Map<String, Object> result =
        MetadataQueries.listTables(client, "sales", ".*", List.of("EXTERNAL_TABLE"));

    assertThat(result.get("tables"), is(List.of(Map.of("name", "events", "type", "EXTERNAL_TABLE"))));
  }

  @Test
  public void listTablesCutsTheAnswerAtTheLimit() throws Exception {
    List<TableMeta> tables = new ArrayList<>();
    for (int i = 0; i <= MetadataQueries.MAX_TABLES; i++) {
      tables.add(new TableMeta("sales", "t" + i, "MANAGED_TABLE"));
    }
    when(client.getTableMeta("sales", ".*", null)).thenReturn(tables);

    Map<String, Object> result = MetadataQueries.listTables(client, "sales", ".*", null);

    assertThat(((List<?>) result.get("tables")).size(), is(MetadataQueries.MAX_TABLES));
    assertThat(result.get("truncated"), is(true));
  }

  @Test
  public void describeTableReturnsSchemaAndStorage() throws Exception {
    when(client.getTable("sales", "orders")).thenReturn(ordersTable());

    Map<String, Object> result = MetadataQueries.describeTable(client, "sales", "orders");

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
    when(client.getTable("sales", "orders")).thenReturn(table);

    Map<String, Object> result = MetadataQueries.describeTable(client, "sales", "orders");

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
    when(client.getTable("sales", "orders")).thenReturn(table);

    Map<String, Object> result = MetadataQueries.describeTable(client, "sales", "orders");

    assertThat(result.get("properties"),
        is(Map.of("numRows", "42", "transient_lastDdlTime", "1700000000")));
    assertThat((List<String>) result.get("other_property_keys"),
        containsInAnyOrder("aws.secret.key", "spark.sql.create.version"));
  }

  @Test
  public void listPartitionsReturnsNamesAndReportsTruncation() throws Exception {
    when(client.listPartitionNames("sales", "orders", (short) 3))
        .thenReturn(List.of("dt=2024/country=RU", "dt=2024/country=US", "dt=2025/country=RU"));

    Map<String, Object> result = MetadataQueries.listPartitions(client, "sales", "orders", 2);

    assertThat(result.get("partitions"), is(List.of("dt=2024/country=RU", "dt=2024/country=US")));
    assertThat(result.get("truncated"), is(true));
  }

  @Test
  public void listPartitionsReportsAnUntruncatedAnswer() throws Exception {
    when(client.listPartitionNames("sales", "orders", (short) 6))
        .thenReturn(List.of("dt=2024/country=RU"));

    Map<String, Object> result = MetadataQueries.listPartitions(client, "sales", "orders", 5);

    assertThat(result.get("partitions"), is(List.of("dt=2024/country=RU")));
    assertThat(result.get("truncated"), is(false));
  }

  @Test
  public void tableStatisticsCoverTheSupportedColumnTypes() throws Exception {
    when(client.getTable("sales", "orders")).thenReturn(ordersTable());
    when(client.getTableColumnStatistics(eq("sales"), eq("orders"), eq(ORDER_COLUMNS), isNull()))
        .thenReturn(List.of(
            longStats("id", 1L, 999L, 3L, 100L),
            stringStats("name", 40L, 12.5, 0L, 80L),
            decimalStats("amount", "0.50", "99.99", 1L, 50L),
            dateStats("created", "2024-01-01", "2024-12-31", 0L, 10L),
            binaryStats("payload", 4096L, 1024.0, 0L)));

    Map<String, Object> result = MetadataQueries.getTableStatistics(client, "sales", "orders");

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
    when(client.getTable("sales", "orders")).thenReturn(ordersTable());
    when(client.getTableColumnStatistics(eq("sales"), eq("orders"), eq(ORDER_COLUMNS), isNull()))
        .thenReturn(List.of(
            doubleStats("id", 0.5, 9.5, 2L, 7L),
            timestampStats("name", "2024-01-01T00:00:00Z", "2024-12-31T23:59:59Z", 1L, 5L),
            booleanStats("amount", 30L, 10L, 2L)));

    Map<String, Object> result = MetadataQueries.getTableStatistics(client, "sales", "orders");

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
    when(client.getTable("sales", "orders")).thenReturn(table);
    when(client.getTableColumnStatistics(eq("sales"), eq("orders"), eq(ORDER_COLUMNS), isNull()))
        .thenReturn(List.of(longStats("id", null, null, 0L, 0L)));

    Map<String, Object> result = MetadataQueries.getTableStatistics(client, "sales", "orders");

    assertThat(result.get("column_statistics"),
        is(List.of(statsRow("id", "int", "null_count", 0L, "distinct_count", 0L))));
    assertThat(result.get("row_count"), is(nullValue()));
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
}
