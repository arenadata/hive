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
import org.apache.hadoop.hive.metastore.api.StorageDescriptor;
import org.apache.hadoop.hive.metastore.api.StringColumnStatsData;
import org.apache.hadoop.hive.metastore.api.Table;
import org.apache.hadoop.hive.metastore.api.TableMeta;
import org.apache.hadoop.hive.metastore.api.Timestamp;
import org.apache.hadoop.hive.metastore.api.TimestampColumnStatsData;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Read-only Metastore queries that return plain Java objects ready for JSON encoding.
 */
final class MetadataQueries {
  static final int MAX_DATABASES = 10_000;
  static final int MAX_TABLES = 5_000;

  private static final String ALL = ".*";
  private static final String COMMENT = "comment";
  private static final String VIEW_TYPE = "VIRTUAL_VIEW";

  // Table properties can carry credentials of external systems, so only well known ones leave with their values.
  private static final Set<String> EXPOSED_TABLE_PROPERTIES = Set.of(
      "numRows", "rawDataSize", "totalSize", "numFiles", "transient_lastDdlTime",
      "transactional", "transactional_properties", "bucketing_version", "auto.purge",
      "orc.compress", "parquet.compression", "skip.header.line.count", "skip.footer.line.count");

  private MetadataQueries() {
  }

  static Map<String, Object> listDatabases(IMetaStoreClient client, String pattern) throws Exception {
    List<String> databases = client.getDatabases(patternOrAll(pattern));
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("databases", cut(databases, MAX_DATABASES));
    answer.put("truncated", databases.size() > MAX_DATABASES);
    return answer;
  }

  static Map<String, Object> listTables(
      IMetaStoreClient client, String database, String pattern, List<String> tableTypes) throws Exception {
    List<TableMeta> tables = client.getTableMeta(database, patternOrAll(pattern), tableTypes);
    List<Map<String, Object>> names = new ArrayList<>();
    for (TableMeta table : cut(tables, MAX_TABLES)) {
      Map<String, Object> name = new LinkedHashMap<>();
      name.put("name", table.getTableName());
      name.put("type", table.getTableType());
      names.add(name);
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("database", database);
    answer.put("tables", names);
    answer.put("truncated", tables.size() > MAX_TABLES);
    return answer;
  }

  static Map<String, Object> describeTable(IMetaStoreClient client, String database, String tableName)
      throws Exception {
    Table table = client.getTable(database, tableName);
    Map<String, String> parameters = nullToEmpty(table.getParameters());
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("database", table.getDbName());
    answer.put("table", table.getTableName());
    answer.put("type", table.getTableType());
    answer.put("comment", parameters.get(COMMENT));
    answer.put("owner", table.getOwner());
    if (table.isSetCreateTime()) {
      answer.put("created_time", Instant.ofEpochSecond(table.getCreateTime()).toString());
    }
    StorageDescriptor sd = table.getSd();
    if (sd != null) {
      putStorage(answer, sd);
    }
    answer.put("columns", columns(sd == null ? Collections.emptyList() : sd.getCols()));
    answer.put("partition_columns", columns(nullToEmpty(table.getPartitionKeys())));
    if (VIEW_TYPE.equals(table.getTableType()) && table.isSetViewOriginalText()) {
      answer.put("view_text", table.getViewOriginalText());
    }
    putProperties(answer, parameters);
    return answer;
  }

  static Map<String, Object> listPartitions(
      IMetaStoreClient client, String database, String tableName, int limit) throws Exception {
    // One name beyond the limit tells whether the table has more partitions than the caller asked for.
    List<String> partitions = client.listPartitionNames(database, tableName, (short) (limit + 1));
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("database", database);
    answer.put("table", tableName);
    answer.put("partitions", cut(partitions, limit));
    answer.put("truncated", partitions.size() > limit);
    return answer;
  }

  static Map<String, Object> getTableStatistics(IMetaStoreClient client, String database, String tableName)
      throws Exception {
    Table table = client.getTable(database, tableName);
    StorageDescriptor sd = table.getSd();
    List<FieldSchema> schema = sd == null ? Collections.emptyList() : nullToEmpty(sd.getCols());
    Map<String, String> types = new LinkedHashMap<>();
    for (FieldSchema column : schema) {
      types.put(column.getName(), column.getType());
    }
    List<ColumnStatisticsObj> statistics = types.isEmpty()
        ? Collections.emptyList()
        : client.getTableColumnStatistics(database, tableName, new ArrayList<>(types.keySet()), null);
    List<Map<String, Object>> columns = new ArrayList<>();
    for (ColumnStatisticsObj columnStatistics : statistics) {
      columns.add(columnStatistics(columnStatistics, types.get(columnStatistics.getColName())));
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("database", table.getDbName());
    answer.put("table", table.getTableName());
    answer.put("row_count", nullToEmpty(table.getParameters()).get("numRows"));
    answer.put("column_statistics", columns);
    return answer;
  }

  private static void putStorage(Map<String, Object> answer, StorageDescriptor sd) {
    answer.put("location", sd.getLocation());
    answer.put("input_format", sd.getInputFormat());
    answer.put("output_format", sd.getOutputFormat());
    if (sd.isSetSerdeInfo()) {
      answer.put("serde_library", sd.getSerdeInfo().getSerializationLib());
    }
    if (sd.getNumBuckets() > 0) {
      answer.put("bucket_count", sd.getNumBuckets());
      answer.put("bucket_columns", new ArrayList<>(nullToEmpty(sd.getBucketCols())));
    }
  }

  private static List<Map<String, Object>> columns(List<FieldSchema> schemas) {
    return schemas.stream().map(MetadataQueries::column).collect(Collectors.toList());
  }

  private static Map<String, Object> column(FieldSchema schema) {
    Map<String, Object> column = new LinkedHashMap<>();
    column.put("name", schema.getName());
    column.put("type", schema.getType());
    if (schema.getComment() != null && !schema.getComment().isEmpty()) {
      column.put(COMMENT, schema.getComment());
    }
    return column;
  }

  private static void putProperties(Map<String, Object> answer, Map<String, String> parameters) {
    Map<String, Object> exposed = new LinkedHashMap<>();
    List<String> withheld = new ArrayList<>();
    for (Map.Entry<String, String> parameter : parameters.entrySet()) {
      if (EXPOSED_TABLE_PROPERTIES.contains(parameter.getKey())) {
        exposed.put(parameter.getKey(), parameter.getValue());
      } else if (!COMMENT.equals(parameter.getKey())) {
        withheld.add(parameter.getKey());
      }
    }
    Collections.sort(withheld);
    answer.put("properties", exposed);
    answer.put("other_property_keys", withheld);
  }

  private static Map<String, Object> columnStatistics(ColumnStatisticsObj statistics, String type) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("column", statistics.getColName());
    row.put("type", type);
    ColumnStatisticsData data = statistics.getStatsData();
    if (data.isSetLongStats()) {
      LongColumnStatsData stats = data.getLongStats();
      putCounts(row, stats.getNumNulls(), stats.getNumDVs());
      if (stats.isSetLowValue()) {
        row.put("low_value", Long.toString(stats.getLowValue()));
      }
      if (stats.isSetHighValue()) {
        row.put("high_value", Long.toString(stats.getHighValue()));
      }
    } else if (data.isSetDoubleStats()) {
      DoubleColumnStatsData stats = data.getDoubleStats();
      putCounts(row, stats.getNumNulls(), stats.getNumDVs());
      if (stats.isSetLowValue()) {
        row.put("low_value", Double.toString(stats.getLowValue()));
      }
      if (stats.isSetHighValue()) {
        row.put("high_value", Double.toString(stats.getHighValue()));
      }
    } else if (data.isSetStringStats()) {
      StringColumnStatsData stats = data.getStringStats();
      putCounts(row, stats.getNumNulls(), stats.getNumDVs());
      row.put("avg_length", stats.getAvgColLen());
      row.put("max_length", stats.getMaxColLen());
    } else if (data.isSetBinaryStats()) {
      BinaryColumnStatsData stats = data.getBinaryStats();
      row.put("null_count", stats.getNumNulls());
      row.put("avg_length", stats.getAvgColLen());
      row.put("max_length", stats.getMaxColLen());
    } else if (data.isSetDecimalStats()) {
      DecimalColumnStatsData stats = data.getDecimalStats();
      putCounts(row, stats.getNumNulls(), stats.getNumDVs());
      if (stats.isSetLowValue()) {
        row.put("low_value", decimal(stats.getLowValue()));
      }
      if (stats.isSetHighValue()) {
        row.put("high_value", decimal(stats.getHighValue()));
      }
    } else if (data.isSetDateStats()) {
      DateColumnStatsData stats = data.getDateStats();
      putCounts(row, stats.getNumNulls(), stats.getNumDVs());
      if (stats.isSetLowValue()) {
        row.put("low_value", LocalDate.ofEpochDay(days(stats.getLowValue())).toString());
      }
      if (stats.isSetHighValue()) {
        row.put("high_value", LocalDate.ofEpochDay(days(stats.getHighValue())).toString());
      }
    } else if (data.isSetTimestampStats()) {
      TimestampColumnStatsData stats = data.getTimestampStats();
      putCounts(row, stats.getNumNulls(), stats.getNumDVs());
      if (stats.isSetLowValue()) {
        row.put("low_value", Instant.ofEpochSecond(seconds(stats.getLowValue())).toString());
      }
      if (stats.isSetHighValue()) {
        row.put("high_value", Instant.ofEpochSecond(seconds(stats.getHighValue())).toString());
      }
    } else if (data.isSetBooleanStats()) {
      BooleanColumnStatsData stats = data.getBooleanStats();
      row.put("true_count", stats.getNumTrues());
      row.put("false_count", stats.getNumFalses());
      row.put("null_count", stats.getNumNulls());
    }
    return row;
  }

  private static void putCounts(Map<String, Object> row, long nulls, long distinct) {
    row.put("null_count", nulls);
    row.put("distinct_count", distinct);
  }

  private static String decimal(Decimal decimal) {
    return new BigDecimal(new BigInteger(decimal.getUnscaled()), decimal.getScale()).toPlainString();
  }

  private static long days(Date date) {
    return date.getDaysSinceEpoch();
  }

  private static long seconds(Timestamp timestamp) {
    return timestamp.getSecondsSinceEpoch();
  }

  private static String patternOrAll(String pattern) {
    return pattern == null || pattern.isEmpty() ? ALL : pattern;
  }

  private static <K, V> Map<K, V> nullToEmpty(Map<K, V> map) {
    return map == null ? Collections.emptyMap() : map;
  }

  private static <T> List<T> nullToEmpty(List<T> list) {
    return list == null ? Collections.emptyList() : list;
  }

  private static <T> List<T> cut(List<T> values, int max) {
    return values.size() > max ? new ArrayList<>(values.subList(0, max)) : values;
  }
}
