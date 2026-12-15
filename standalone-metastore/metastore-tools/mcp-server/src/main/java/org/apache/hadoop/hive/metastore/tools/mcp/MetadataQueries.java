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
import org.apache.hadoop.hive.metastore.api.BooleanColumnStatsData;
import org.apache.hadoop.hive.metastore.api.Catalog;
import org.apache.hadoop.hive.metastore.api.ColumnStatisticsData;
import org.apache.hadoop.hive.metastore.api.ColumnStatisticsObj;
import org.apache.hadoop.hive.metastore.api.Date;
import org.apache.hadoop.hive.metastore.api.DateColumnStatsData;
import org.apache.hadoop.hive.metastore.api.Database;
import org.apache.hadoop.hive.metastore.api.Decimal;
import org.apache.hadoop.hive.metastore.api.DecimalColumnStatsData;
import org.apache.hadoop.hive.metastore.api.DoubleColumnStatsData;
import org.apache.hadoop.hive.metastore.api.FieldSchema;
import org.apache.hadoop.hive.metastore.api.Function;
import org.apache.hadoop.hive.metastore.api.GetFunctionsRequest;
import org.apache.hadoop.hive.metastore.api.GetPartitionsByNamesRequest;
import org.apache.hadoop.hive.metastore.api.ListStoredProcedureRequest;
import org.apache.hadoop.hive.metastore.api.LongColumnStatsData;
import org.apache.hadoop.hive.metastore.api.NoSuchObjectException;
import org.apache.hadoop.hive.metastore.api.Partition;
import org.apache.hadoop.hive.metastore.api.ResourceUri;
import org.apache.hadoop.hive.metastore.api.StorageDescriptor;
import org.apache.hadoop.hive.metastore.api.StoredProcedure;
import org.apache.hadoop.hive.metastore.api.StoredProcedureRequest;
import org.apache.hadoop.hive.metastore.api.StringColumnStatsData;
import org.apache.hadoop.hive.metastore.api.Table;
import org.apache.hadoop.hive.metastore.api.TableMeta;
import org.apache.hadoop.hive.metastore.api.Timestamp;
import org.apache.hadoop.hive.metastore.api.TimestampColumnStatsData;
import org.apache.hadoop.hive.metastore.api.UnknownDBException;
import org.apache.hadoop.hive.metastore.utils.MetaStoreUtils;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.ListIterator;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Read-only Metastore queries that return plain Java objects ready for JSON encoding.
 */
final class MetadataQueries {
  static final int MAX_DATABASES = 10_000;
  static final int MAX_TABLES = 5_000;
  static final int MAX_SEARCHED_TABLES = 1_000;
  static final int SEARCH_BATCH = 100;
  static final int MAX_FOUND_COLUMNS = 2_000;
  static final int MAX_CATALOGS = 100;
  static final int MAX_DESCRIBED_COLUMNS = 2_000;
  static final int MAX_STATISTICS_VALUES = 1_000;
  static final int MAX_FUNCTIONS = 500;
  static final int MAX_STORED_PROCEDURES = 200;
  static final int MAX_SOURCE_LENGTH = 64_000;
  /** How much of the source is read at a time to tell its dialect and its kind. */
  private static final int HEAD = 256;
  /** How long one search for columns, or one walk through the databases of a catalog, may take. */
  private static final int SEARCH_TIME_BUDGET_SECONDS = 20;
  static final long SEARCH_TIME_BUDGET_NANOS = Duration.ofSeconds(SEARCH_TIME_BUDGET_SECONDS).toNanos();
  /** The first batch of a search is small: its duration tells how large the next ones may be. */
  private static final int FIRST_BATCH = 5;
  /** Forty characters of the text of a view count as one column of the answer. */
  private static final int VIEW_TEXT_UNIT = 40;

  /** get_all_functions reads this catalog alone, whatever the default one is. */
  private static final String FUNCTIONS_CATALOG = "hive";
  private static final String ALL = ".*";
  private static final String COMMENT = "comment";
  private static final String VIEW_TYPE = "VIRTUAL_VIEW";

  // Table properties can carry credentials of external systems, so only well known ones leave with their values.
  private static final Set<String> EXPOSED_TABLE_PROPERTIES = Set.of(
      "numRows", "rawDataSize", "totalSize", "numFiles", "transient_lastDdlTime",
      "transactional", "transactional_properties", "bucketing_version", "auto.purge",
      "orc.compress", "parquet.compression", "skip.header.line.count", "skip.footer.line.count");

  // The parameters of a database can carry the options of the connector of a remote database, so only
  // well known ones leave with their values.
  private static final Set<String> EXPOSED_DATABASE_PROPERTIES = Set.of("created_by", "date", "transient_lastDdlTime");

  private static final Pattern KEYWORD_DIALECT = Pattern.compile("\\A(TSQL|LPSQL)\\b", Pattern.CASE_INSENSITIVE);
  private static final Pattern STATEMENT = Pattern.compile(
      "\\ACREATE\\s+(?:OR\\s+REPLACE\\s+)?(?:TEMPORARY\\s+)?(FUNCTION|PROCEDURE)\\b", Pattern.CASE_INSENSITIVE);

  private MetadataQueries() {
  }

  static Map<String, Object> listDatabases(IMetaStoreClient client, String catalog, Pattern pattern)
      throws Exception {
    return listDatabases(client, catalog, pattern, System::nanoTime);
  }

  static Map<String, Object> listDatabases(
      IMetaStoreClient client, String catalog, Pattern pattern, LongSupplier clock) throws Exception {
    long startedAt = clock.getAsLong();
    List<String> databases = databasesOf(client, catalog);
    if (pattern != null) {
      databases.retainAll(new HashSet<>(matching(pattern, databases, clock, startedAt)));
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalog", catalog);
    answer.put("databases", cut(databases, MAX_DATABASES));
    answer.put("truncated", databases.size() > MAX_DATABASES);
    return answer;
  }

  /**
   * The names of the databases of a catalog: the Metastore answers a catalog that does not exist
   * like one without databases.
   */
  private static List<String> databasesOf(IMetaStoreClient client, String catalog) throws Exception {
    List<String> databases = new ArrayList<>(client.getDatabases(catalog, ALL));
    if (databases.isEmpty() && client.getCatalog(catalog) == null) {
      throw new NoSuchObjectException("No catalog " + catalog);
    }
    return databases;
  }

  /** The names of the databases to read: the one given, or every one of the catalog in the order of the names. */
  private static List<String> databasesOf(IMetaStoreClient client, String catalog, String database)
      throws Exception {
    if (database != null) {
      return List.of(database);
    }
    // The Metastore lists them in no particular order
    List<String> databases = databasesOf(client, catalog);
    Collections.sort(databases);
    return databases;
  }

  /** The catalogs of the Metastore, with what it keeps about every one of them. */
  static Map<String, Object> listCatalogs(IMetaStoreClient client, MetastoreDefaults defaults) throws Exception {
    List<String> names = nullToEmpty(client.getCatalogs());
    List<Map<String, Object>> catalogs = new ArrayList<>();
    for (String name : cut(names, MAX_CATALOGS)) {
      Catalog catalog;
      try {
        catalog = client.getCatalog(name);
      } catch (NoSuchObjectException e) {
        // A catalog can be gone between the two calls
        continue;
      }
      if (catalog == null) {
        // The client gives none back for what its filter leaves out
        continue;
      }
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("name", catalog.getName());
      row.put("default", name.toLowerCase(Locale.ROOT).equals(defaults.catalog()));
      row.put("description", catalog.getDescription());
      row.put("location", catalog.getLocationUri());
      catalogs.add(row);
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalogs", catalogs);
    answer.put("truncated", names.size() > MAX_CATALOGS);
    return answer;
  }

  static Map<String, Object> listTables(
      IMetaStoreClient client, String catalog, String database, Pattern pattern, List<String> tableTypes)
      throws Exception {
    return listTables(client, catalog, database, pattern, tableTypes, System::nanoTime);
  }

  static Map<String, Object> listTables(IMetaStoreClient client, String catalog, String database, Pattern pattern,
      List<String> tableTypes, LongSupplier clock) throws Exception {
    long startedAt = clock.getAsLong();
    List<TableMeta> found = nullToEmpty(client.getTableMeta(catalog, database, ALL, tableTypes));
    List<String> namesOf = new ArrayList<>();
    for (TableMeta table : found) {
      namesOf.add(table.getTableName());
    }
    Set<String> kept = pattern == null ? null : new HashSet<>(matching(pattern, namesOf, clock, startedAt));
    List<TableMeta> tables = new ArrayList<>();
    for (TableMeta table : found) {
      if (kept == null || kept.contains(table.getTableName())) {
        tables.add(table);
      }
    }
    if (tables.isEmpty()) {
      requireDatabase(client, catalog, database);
    }
    List<Map<String, Object>> names = new ArrayList<>();
    for (TableMeta table : cut(tables, MAX_TABLES)) {
      Map<String, Object> name = new LinkedHashMap<>();
      name.put("name", table.getTableName());
      name.put("type", table.getTableType());
      names.add(name);
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalog", catalog);
    answer.put("database", database);
    answer.put("tables", names);
    answer.put("truncated", tables.size() > MAX_TABLES);
    return answer;
  }

  static Map<String, Object> describeTable(
      IMetaStoreClient client, MetastoreDefaults defaults, String catalog, String database, String tableName)
      throws Exception {
    Table table = client.getTable(catalog, database, tableName);
    Map<String, String> parameters = nullToEmpty(table.getParameters());
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalog", catalog);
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
    answer.put("columns", columns(dataColumns(table)));
    answer.put("partition_columns", columns(nullToEmpty(table.getPartitionKeys())));
    Map<String, Object> constraints = TableConstraints.section(client.getAllTableConstraints(
        new AllTableConstraintsRequest(database, tableName, catalog)));
    if (!constraints.isEmpty()) {
      answer.put("constraints", constraints);
    }
    if (VIEW_TYPE.equals(table.getTableType()) && table.isSetViewOriginalText()) {
      answer.put("view_text", table.getViewOriginalText());
    }
    putProperties(answer, parameters, EXPOSED_TABLE_PROPERTIES);
    return answer;
  }

  static Map<String, Object> listPartitions(IMetaStoreClient client, MetastoreDefaults defaults, String catalog,
      String database, String tableName, String filter, int limit) throws Exception {
    // One partition beyond the limit tells whether the table has more of them than the caller asked for.
    List<String> partitions = filter == null
        ? client.listPartitionNames(catalog, database, tableName, limit + 1)
        : namesOf(client, defaults, catalog, database, tableName, filter, limit + 1);
    // The Metastore lists no partitions of a table or a database that does not exist either
    if (filter == null && partitions.isEmpty()) {
      client.getTable(catalog, database, tableName);
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalog", catalog);
    answer.put("database", database);
    answer.put("table", tableName);
    answer.put("partitions", cut(partitions, limit));
    answer.put("truncated", partitions.size() > limit);
    return answer;
  }

  /**
   * The names of the partitions the filter selects. The Metastore answers a filter with whole
   * partitions and keeps no names in them, so the names are built the way the Metastore builds
   * them when it stores a partition.
   */
  private static List<String> namesOf(IMetaStoreClient client, MetastoreDefaults defaults, String catalog,
      String database, String tableName, String filter, int atMost) throws Exception {
    List<FieldSchema> partitionColumns = nullToEmpty(client.getTable(catalog, database, tableName).getPartitionKeys());
    List<String> names = new ArrayList<>();
    for (Partition partition : client.listPartitionsByFilter(catalog, database, tableName, filter, atMost)) {
      names.add(PartitionNames.of(partitionColumns, nullToEmpty(partition.getValues()),
          defaults.emptyPartitionValue()));
    }
    return names;
  }

  /**
   * Describes several tables with one call of the Metastore: the columns of every table, its
   * partition columns and, for a view, its text. The tables come back in the order they were
   * named, and the ones that do not exist are named as missing. The Metastore matches the name
   * of a table without regard to case. An answer carries at most {@link #MAX_DESCRIBED_COLUMNS}
   * columns, forty characters of the text of a view counting as one; the tables that do not fit
   * are named as not described.
   */
  static Map<String, Object> describeTables(
      IMetaStoreClient client, String catalog, String database, List<String> tables) throws Exception {
    Map<String, Table> byName = new HashMap<>();
    // The Metastore answers only with the tables that exist, in no particular order
    for (Table table : nullToEmpty(client.getTableObjectsByName(catalog, database, tables))) {
      byName.put(table.getTableName().toLowerCase(Locale.ROOT), table);
    }
    List<Map<String, Object>> described = new ArrayList<>();
    List<String> missing = new ArrayList<>();
    List<String> notDescribed = new ArrayList<>();
    Set<String> named = new HashSet<>();
    int carried = 0;
    for (String table : tables) {
      String key = table.toLowerCase(Locale.ROOT);
      if (!named.add(key)) {
        continue;
      }
      Table found = byName.get(key);
      if (found == null) {
        missing.add(table);
      } else {
        int width = dataColumns(found).size() + nullToEmpty(found.getPartitionKeys()).size();
        if (VIEW_TYPE.equals(found.getTableType()) && found.isSetViewOriginalText()) {
          width += (found.getViewOriginalText().length() + VIEW_TEXT_UNIT - 1) / VIEW_TEXT_UNIT;
        }
        if (carried + width > MAX_DESCRIBED_COLUMNS) {
          notDescribed.add(table);
        } else {
          described.add(brief(found));
          carried += width;
        }
      }
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalog", catalog);
    answer.put("database", database);
    answer.put("tables", described);
    if (!missing.isEmpty()) {
      answer.put("missing", missing);
    }
    if (!notDescribed.isEmpty()) {
      answer.put("not_described", notDescribed);
    }
    return answer;
  }

  private static Map<String, Object> brief(Table table) {
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("table", table.getTableName());
    answer.put("type", table.getTableType());
    answer.put(COMMENT, nullToEmpty(table.getParameters()).get(COMMENT));
    answer.put("columns", columns(dataColumns(table)));
    answer.put("partition_columns", columns(nullToEmpty(table.getPartitionKeys())));
    if (VIEW_TYPE.equals(table.getTableType()) && table.isSetViewOriginalText()) {
      answer.put("view_text", table.getViewOriginalText());
    }
    return answer;
  }

  /**
   * Finds the columns whose names match the expression. The Metastore has no call for that: the
   * tables of the database are read in batches and looked through here, at most
   * {@link #MAX_SEARCHED_TABLES} of them and within {@link #SEARCH_TIME_BUDGET_NANOS} of the
   * call, in the order of their names from the first one past {@code after}. A table never spans
   * two answers, unless it alone has more matching columns than one answer carries. A search that
   * stopped early names the last table it looked through, to be asked to go on from there; when the
   * first table of a search cannot be looked through in time, the search is an error that
   * names it, to be started past it, and when fetching the tables takes the whole budget, an error
   * that says so.
   *
   * @param after the name of the table the search starts after, or null to start at the first one
   */
  static Map<String, Object> searchColumns(IMetaStoreClient client, String catalog, String database,
      Pattern column, Pattern pattern, List<String> tableTypes, String after) throws Exception {
    return searchColumns(client, catalog, database, column, pattern, tableTypes, after, System::nanoTime);
  }

  static Map<String, Object> searchColumns(IMetaStoreClient client, String catalog, String database,
      Pattern column, Pattern pattern, List<String> tableTypes, String after, LongSupplier clock)
      throws Exception {
    long startedAt = clock.getAsLong();
    List<String> names = tableNames(client, catalog, database, tableTypes);
    if (pattern != null) {
      names.retainAll(new HashSet<>(matching(pattern, names, clock, startedAt)));
    }
    Collections.sort(names);
    // The names of the Metastore are in lower case, and the cursor is compared with them as such
    String cursor = after == null ? null : after.toLowerCase(Locale.ROOT);
    int first = 0;
    while (cursor != null && first < names.size() && names.get(first).compareTo(cursor) <= 0) {
      first++;
    }
    boolean cut = names.size() - first > MAX_SEARCHED_TABLES;
    names = new ArrayList<>(names.subList(first, Math.min(names.size(), first + MAX_SEARCHED_TABLES)));
    long deadline = startedAt + SEARCH_TIME_BUDGET_NANOS;
    if (clock.getAsLong() > deadline) {
      throw new IllegalArgumentException("Naming the tables took the " + SEARCH_TIME_BUDGET_SECONDS
          + " seconds a search has: narrow it with pattern or table_types");
    }
    List<Map<String, Object>> found = new ArrayList<>();
    int scanned = 0;
    String last = null;
    int size = Math.min(FIRST_BATCH, names.size());
    int from = 0;
    batches:
    while (from < names.size()) {
      if (from > 0 && clock.getAsLong() > deadline) {
        cut = true;
        break;
      }
      int to = Math.min(from + size, names.size());
      long fetchedAt = clock.getAsLong();
      // The Metastore answers a batch in no particular order
      List<Table> batch = new ArrayList<>(nullToEmpty(
          client.getTableObjectsByName(catalog, database, new ArrayList<>(names.subList(from, to)))));
      batch.sort(Comparator.comparing(Table::getTableName));
      for (int i = 0; i < batch.size(); i++) {
        Table table = batch.get(i);
        int before = found.size();
        int width = dataColumns(table).size() + nullToEmpty(table.getPartitionKeys()).size();
        if (before > 0 && before + width > MAX_FOUND_COLUMNS) {
          // The table cannot fit whole whatever it matches: matching it would be spent on nothing
          cut = true;
          break batches;
        }
        try {
          int[] looked = {0};
          findColumns(table, dataColumns(table), column, false, found, clock, deadline, looked);
          findColumns(table, nullToEmpty(table.getPartitionKeys()), column, true, found, clock, deadline, looked);
        } catch (OutOfTime e) {
          // The table is left whole to the next page, which starts past it when it was the first one
          found.subList(before, found.size()).clear();
          if (scanned == 0) {
            // Starting past a table would pass a healthy one over when the fetching took the time
            throw new IllegalArgumentException(e.looked == 0
                ? "Fetching the tables took the " + SEARCH_TIME_BUDGET_SECONDS
                    + " seconds a search has: narrow it with pattern or table_types"
                : "Table " + table.getTableName() + " was not looked through within the " + SEARCH_TIME_BUDGET_SECONDS
                    + " seconds a search has: start past it with after = '" + table.getTableName()
                    + "', or narrow the search with pattern or a simpler column");
          }
          cut = true;
          break batches;
        }
        scanned++;
        boolean left = i + 1 < batch.size() || to < names.size();
        if (found.size() >= MAX_FOUND_COLUMNS) {
          // A table with more matching columns than one answer carries is reported in part, and one
          // that fills the answer exactly is the last table of the page
          last = table.getTableName();
          cut = found.size() > MAX_FOUND_COLUMNS || cut || left;
          break batches;
        }
        last = table.getTableName();
        // A slow Metastore is not held any longer; the search goes on from the last table when asked to
        if (left && clock.getAsLong() > deadline) {
          cut = true;
          break batches;
        }
      }
      // The next batch is as large as the time left takes at the pace of this one, fetching and matching
      long nanosPerTable = Math.max(1, (clock.getAsLong() - fetchedAt) / Math.max(1, batch.size()));
      long nanosLeft = SEARCH_TIME_BUDGET_NANOS - (clock.getAsLong() - startedAt);
      size = (int) Math.max(1, Math.min(SEARCH_BATCH, nanosLeft * 4 / 5 / nanosPerTable));
      if (found.size() > 0) {
        // A table that does not fit in the answer is never matched: fetching it is spent on nothing
        int matchingPerTable = (found.size() + scanned - 1) / scanned;
        size = Math.max(1, Math.min(size, (MAX_FOUND_COLUMNS - found.size()) / matchingPerTable));
      }
      from = to;
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalog", catalog);
    answer.put("database", database);
    answer.put("columns", cut(found, MAX_FOUND_COLUMNS));
    answer.put("scanned_tables", scanned);
    answer.put("truncated", cut);
    if (cut && last != null) {
      answer.put("last_table", last);
    }
    return answer;
  }

  /** The search is out of its time; it carries no stack trace, being the expected end of a search. */
  private static final class OutOfTime extends RuntimeException {
    /** How many names of the table were looked at before the time ran out. */
    private final int looked;

    private OutOfTime(int looked) {
      super(null, null, false, false);
      this.looked = looked;
    }
  }

  private static void findColumns(Table table, List<FieldSchema> schemas, Pattern column, boolean partition,
      List<Map<String, Object>> found, LongSupplier clock, long deadline, int[] looked) {
    for (FieldSchema schema : schemas) {
      looked[0]++;
      // A wide table costs its own time: the clock is looked at for every name
      if (clock.getAsLong() > deadline) {
        throw new OutOfTime(looked[0] - 1);
      }
      String name = schema.getName();
      boolean matched;
      try {
        matched = CheckedExpression.find(column, name);
      } catch (StackOverflowError | IllegalArgumentException e) {
        // The engine of the regular expressions recurses on the nesting of the expression
        throw tooCostly(table, name);
      }
      if (matched) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("table", table.getTableName());
        row.put("column", name);
        row.put("type", schema.getType());
        if (schema.getComment() != null && !schema.getComment().isEmpty()) {
          row.put(COMMENT, schema.getComment());
        }
        if (partition) {
          row.put("partition_column", true);
        }
        found.add(row);
      }
    }
  }

  private static IllegalArgumentException tooCostly(Table table, String column) {
    return new IllegalArgumentException("The regular expression of 'column' is too costly to match against "
        + table.getTableName() + "." + column + ": simplify it");
  }

  /**
   * The names of the tables of a database. Without types the names alone are asked for, which the
   * Metastore reads with one plain query; with types it has no such call and reads a comment for
   * every table as well.
   */
  private static List<String> tableNames(
      IMetaStoreClient client, String catalog, String database, List<String> tableTypes) throws Exception {
    List<String> names = new ArrayList<>();
    if (tableTypes == null) {
      try {
        names.addAll(nullToEmpty(client.getTables(catalog, database, ALL)));
      } catch (UnknownDBException e) {
        // This call says a missing database itself; the tool says it its own way below
      }
    } else {
      for (TableMeta table : nullToEmpty(client.getTableMeta(catalog, database, ALL, tableTypes))) {
        names.add(table.getTableName());
      }
    }
    if (names.isEmpty()) {
      requireDatabase(client, catalog, database);
    }
    return names;
  }

  /**
   * The names the pattern matches against the whole name, without regard to case. The clock is
   * looked at before every name: the costliest expression allowed takes some tens of milliseconds
   * for one name, and a database can have tens of thousands of them.
   */
  private static List<String> matching(
      Pattern pattern, List<String> names, LongSupplier clock, long startedAt) {
    List<String> matched = matchingWhileInTime(pattern, names, clock, startedAt + SEARCH_TIME_BUDGET_NANOS);
    if (matched == null) {
      throw patternNotDone(names.size());
    }
    return matched;
  }

  private static IllegalArgumentException patternNotDone(int names) {
    return new IllegalArgumentException("The pattern was not done matching " + names + " names within the time "
        + "the call had left: write it simpler");
  }

  /**
   * The names the pattern matches, the clock being looked at before every one of them; null once
   * the deadline has passed, whatever was matched before being of no use.
   */
  private static List<String> matchingWhileInTime(
      Pattern pattern, List<String> names, LongSupplier clock, long deadline) {
    List<String> matched = new ArrayList<>();
    for (String name : names) {
      if (clock.getAsLong() > deadline) {
        return null;
      }
      try {
        if (CheckedExpression.whole(pattern, name)) {
          matched.add(name);
        }
      } catch (StackOverflowError | IllegalArgumentException e) {
        throw new IllegalArgumentException("The regular expression of 'pattern' is too costly to match against "
            + name + ": simplify it");
      }
    }
    return matched;
  }

  /**
   * The statistics of partitions. The basic ones (the row count, the size of the data and the
   * number of files) are the parameters of the partition; the column statistics come from the
   * Metastore for the columns named, if any.
   *
   * @param partitions the names of the partitions, or null to select them another way
   * @param filter a condition on the partition columns, or null to take the first partitions
   * @param columns the columns to return the column statistics of, or null for the basic statistics only
   * @param limit how many partitions a selection by the filter or from the first ones returns, at
   *     most as many as the statistics of their columns fit in an answer
   */
  static Map<String, Object> getPartitionStatistics(IMetaStoreClient client, MetastoreDefaults defaults,
      String catalog, String database, String tableName, List<String> partitions, String filter, List<String> columns,
      int limit) throws Exception {
    Table table = client.getTable(catalog, database, tableName);
    List<FieldSchema> partitionColumns = nullToEmpty(table.getPartitionKeys());
    if (partitionColumns.isEmpty()) {
      throw new IllegalArgumentException("Table " + database + "." + tableName + " has no partition columns");
    }
    // Asked for before the partitions are read, which is the expensive part
    Map<String, FieldSchema> columnsByName = columnsByName(table);
    List<String> named = columns == null ? null : spelled(columns, columnsByName);
    if (partitions != null && named != null && (long) partitions.size() * named.size() > MAX_STATISTICS_VALUES) {
      throw tooManyStatistics(partitions.size(), named.size());
    }
    if (partitions == null && named != null) {
      // One partition alone cannot be cut
      if (named.size() > MAX_STATISTICS_VALUES) {
        throw tooManyStatistics(1, named.size());
      }
      limit = Math.max(1, Math.min(limit, MAX_STATISTICS_VALUES / named.size()));
    }
    // One partition beyond the limit tells whether the table has more of them than the caller asked for.
    List<Partition> found = partitions != null
        ? client.getPartitionsByNames(byNames(catalog, database, tableName, partitions)).getPartitions()
        : filter != null
            ? client.listPartitionsByFilter(catalog, database, tableName, filter, limit + 1)
            : client.listPartitions(catalog, database, tableName, limit + 1);
    Map<String, Partition> byName = new LinkedHashMap<>();
    Map<String, String> spelledByLowerName = new HashMap<>();
    for (Partition partition : nullToEmpty(found)) {
      String name = PartitionNames.of(partitionColumns, nullToEmpty(partition.getValues()),
          defaults.emptyPartitionValue());
      byName.put(name, partition);
      spelledByLowerName.put(name.toLowerCase(Locale.ROOT), name);
    }
    List<String> names = new ArrayList<>();
    List<String> shown = new ArrayList<>();
    List<String> missing = new ArrayList<>();
    Set<String> namedPartitions = new HashSet<>();
    if (partitions == null) {
      names.addAll(cut(new ArrayList<>(byName.keySet()), limit));
      shown.addAll(names);
    } else {
      // The partitions named keep the order and the spelling of the caller, and are found whatever their case
      for (String partition : partitions) {
        String key = partition.toLowerCase(Locale.ROOT);
        String name = spelledByLowerName.get(key);
        if (!namedPartitions.add(key)) {
          continue;
        }
        if (name == null) {
          missing.add(partition);
        } else {
          names.add(name);
          shown.add(partition);
        }
      }
    }
    Map<String, List<ColumnStatisticsObj>> statistics = named == null || names.isEmpty()
        ? Collections.emptyMap()
        : client.getPartitionColumnStatistics(catalog, database, tableName, names, named, null);
    List<Map<String, Object>> rows = new ArrayList<>();
    for (int i = 0; i < names.size(); i++) {
      Map<String, Object> row = new LinkedHashMap<>();
      row.put("partition", shown.get(i));
      Map<String, String> parameters = nullToEmpty(byName.get(names.get(i)).getParameters());
      putStatistics(row, parameters, "numRows", "row_count");
      putStatistics(row, parameters, "rawDataSize", "raw_data_size");
      putStatistics(row, parameters, "totalSize", "total_size");
      putStatistics(row, parameters, "numFiles", "num_files");
      if (named != null) {
        List<Map<String, Object>> ofColumns = new ArrayList<>();
        for (ColumnStatisticsObj ofColumn : nullToEmpty(statistics.get(names.get(i)))) {
          // The Metastore keeps the statistics under the names of the columns in lower case
          FieldSchema schema = columnsByName.get(ofColumn.getColName().toLowerCase(Locale.ROOT));
          ofColumns.add(columnStatistics(ofColumn, schema));
        }
        row.put("column_statistics", ofColumns);
      }
      rows.add(row);
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalog", catalog);
    answer.put("database", table.getDbName());
    answer.put("table", table.getTableName());
    answer.put("partitions", rows);
    if (!missing.isEmpty()) {
      answer.put("missing", missing);
    }
    answer.put("truncated", partitions == null && byName.size() > limit);
    return answer;
  }

  private static void putStatistics(
      Map<String, Object> row, Map<String, String> parameters, String parameter, String key) {
    if (parameters.containsKey(parameter)) {
      row.put(key, parameters.get(parameter));
    }
  }

  /** The columns of a table by their names in lower case, the partition columns included. */
  private static Map<String, FieldSchema> columnsByName(Table table) {
    Map<String, FieldSchema> columns = dataColumnsByName(table);
    for (FieldSchema column : nullToEmpty(table.getPartitionKeys())) {
      columns.put(column.getName().toLowerCase(Locale.ROOT), column);
    }
    return columns;
  }

  private static Map<String, FieldSchema> dataColumnsByName(Table table) {
    Map<String, FieldSchema> columns = new LinkedHashMap<>();
    for (FieldSchema column : dataColumns(table)) {
      columns.put(column.getName().toLowerCase(Locale.ROOT), column);
    }
    return columns;
  }

  /** The data columns of a table; the Metastore can answer without a storage descriptor. */
  private static List<FieldSchema> dataColumns(Table table) {
    StorageDescriptor sd = table.getSd();
    return sd == null ? Collections.emptyList() : nullToEmpty(sd.getCols());
  }

  /** The names of the columns as the table spells them; the Metastore matches them without regard to case. */
  private static List<String> spelled(List<String> columns, Map<String, FieldSchema> columnsByName) {
    List<String> unknown = new ArrayList<>();
    List<String> spelled = new ArrayList<>();
    Set<String> named = new HashSet<>();
    for (String column : columns) {
      String key = column.toLowerCase(Locale.ROOT);
      FieldSchema schema = columnsByName.get(key);
      if (schema == null) {
        unknown.add(column);
      } else if (named.add(key)) {
        spelled.add(schema.getName());
      }
    }
    if (!unknown.isEmpty()) {
      throw new IllegalArgumentException(
          "Column statistics are asked of columns the table does not have: " + String.join(", ", unknown));
    }
    return spelled;
  }

  // The request has no field for the catalog: it goes before the name of the database.
  // The tools read no storage of a partition, and the columns of every partition repeat the ones of the table
  private static GetPartitionsByNamesRequest byNames(
      String catalog, String database, String tableName, List<String> partitions) {
    GetPartitionsByNamesRequest request = new GetPartitionsByNamesRequest(
        MetaStoreUtils.prependNotNullCatToDbName(catalog, database), tableName);
    request.setNames(partitions);
    request.setSkipColumnSchemaForPartition(true);
    return request;
  }

  private static IllegalArgumentException tooManyStatistics(int partitions, int columns) {
    return new IllegalArgumentException("Column statistics of " + partitions + " partitions for " + columns
        + " columns make " + partitions * columns + " values, more than the " + MAX_STATISTICS_VALUES
        + " an answer carries: ask for fewer columns or fewer partitions");
  }

  /** The Metastore answers a database that does not exist like one with nothing in it. */
  private static void requireDatabase(IMetaStoreClient client, String catalog, String database) throws Exception {
    databaseOf(client, catalog, database);
  }

  private static Database databaseOf(IMetaStoreClient client, String catalog, String database) throws Exception {
    Database described;
    try {
      described = client.getDatabase(catalog, database);
    } catch (NoSuchObjectException | UnknownDBException e) {
      // The client says a missing database with either of these, by the way inside the Metastore it takes
      described = null;
    }
    if (described == null) {
      // The client gives none back for what its filter leaves out
      throw new NoSuchObjectException("There is no database named " + catalog + "." + database);
    }
    return described;
  }

  static Map<String, Object> getTableStatistics(
      IMetaStoreClient client, String catalog, String database, String tableName) throws Exception {
    Table table = client.getTable(catalog, database, tableName);
    Map<String, FieldSchema> columnsByName = dataColumnsByName(table);
    List<ColumnStatisticsObj> statistics = columnsByName.isEmpty()
        ? Collections.emptyList()
        : client.getTableColumnStatistics(catalog, database, tableName,
            columnsByName.values().stream().map(FieldSchema::getName).collect(Collectors.toList()), null);
    List<Map<String, Object>> columns = new ArrayList<>();
    for (ColumnStatisticsObj ofColumn : statistics) {
      // The Metastore keeps the statistics under the names of the columns in lower case
      columns.add(columnStatistics(ofColumn, columnsByName.get(ofColumn.getColName().toLowerCase(Locale.ROOT))));
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalog", catalog);
    answer.put("database", table.getDbName());
    answer.put("table", table.getTableName());
    answer.put("row_count", nullToEmpty(table.getParameters()).get("numRows"));
    answer.put("column_statistics", columns);
    return answer;
  }

  /** What the Metastore keeps about one database; its parameters leave as the ones of a table do. */
  static Map<String, Object> describeDatabase(IMetaStoreClient client, String catalog, String database)
      throws Exception {
    Database described = databaseOf(client, catalog, database);
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalog", catalog);
    answer.put("database", described.getName());
    answer.put("description", described.getDescription());
    answer.put("location", described.getLocationUri());
    answer.put("owner", described.getOwnerName());
    answer.put("owner_type", lowerCase(described.getOwnerType()));
    if (described.getCreateTime() > 0) {
      answer.put("created_time", Instant.ofEpochSecond(described.getCreateTime()).toString());
    }
    if (described.isSetManagedLocationUri()) {
      answer.put("managed_location", described.getManagedLocationUri());
    }
    if (described.isSetType()) {
      answer.put("type", described.getType().name().toLowerCase(Locale.ROOT));
    }
    if (described.isSetConnector_name()) {
      answer.put("connector", described.getConnector_name());
    }
    if (described.isSetRemote_dbname()) {
      answer.put("remote_database", described.getRemote_dbname());
    }
    putProperties(answer, nullToEmpty(described.getParameters()), EXPOSED_DATABASE_PROPERTIES);
    return answer;
  }

  static Map<String, Object> listFunctions(
      IMetaStoreClient client, String catalog, String database, Pattern pattern) throws Exception {
    return listFunctions(client, catalog, database, pattern, System::nanoTime);
  }

  /**
   * The functions of a database or of a whole catalog, in the order of the databases and of the
   * names. The functions of the whole catalog get_all_functions reads come in one call, which
   * brings every function of it; of a database, or of another catalog, every database is asked
   * on its own, for its functions whole.
   */
  static Map<String, Object> listFunctions(
      IMetaStoreClient client, String catalog, String database, Pattern pattern, LongSupplier clock)
      throws Exception {
    long deadline = clock.getAsLong() + SEARCH_TIME_BUDGET_NANOS;
    List<Function> found = new ArrayList<>();
    boolean truncated = false;
    if (database == null && FUNCTIONS_CATALOG.equals(catalog)) {
      List<Function> all = nullToEmpty(client.getAllFunctions().getFunctions());
      if (pattern != null && clock.getAsLong() > deadline) {
        // The call that brought the whole catalog used up the time of the call: the pattern is not to blame
        truncated = true;
      } else {
        found = keptFunctions(pattern, clock, deadline, all);
        if (found == null) {
          throw patternNotDone(all.size());
        }
        truncated = found.size() > MAX_FUNCTIONS;
      }
    } else {
      ListIterator<String> databases = databasesOf(client, catalog, database).listIterator();
      while (databases.hasNext()) {
        // No database is asked for once the time of the call is gone, the first one included
        if (clock.getAsLong() > deadline) {
          truncated = true;
          break;
        }
        GetFunctionsRequest request = new GetFunctionsRequest(databases.next());
        request.setCatalogName(catalog);
        request.setPattern(ALL);
        // Whole functions: reading them one by one would cost a call for each
        request.setReturnNames(false);
        List<Function> ofDatabase = nullToEmpty(client.getFunctionsRequest(request).getFunctions());
        // The listing call can have used up what was left of the time: the pattern is not to blame
        if (pattern != null && clock.getAsLong() > deadline) {
          truncated = true;
          break;
        }
        List<Function> kept = keptFunctions(pattern, clock, deadline, ofDatabase);
        if (kept == null) {
          // The pattern alone is to blame when the first database cannot be matched in time
          if (databases.nextIndex() == 1) {
            throw patternNotDone(ofDatabase.size());
          }
          truncated = true;
          break;
        }
        // The ones left out are the last ones in the order of the databases and of the names
        kept.sort(BY_NAME);
        truncated = kept.size() > MAX_FUNCTIONS - found.size();
        found.addAll(cut(kept, MAX_FUNCTIONS - found.size()));
        if (truncated) {
          break;
        }
      }
    }
    // A walk that ran out of time says so itself; the database is looked for only when nothing else explains
    // an empty answer
    if (database != null && found.isEmpty() && !truncated) {
      requireDatabase(client, catalog, database);
    }
    found.sort(BY_DATABASE_AND_NAME);
    List<Map<String, Object>> functions = new ArrayList<>();
    for (Function function : cut(found, MAX_FUNCTIONS)) {
      functions.add(functionRow(function));
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalog", catalog);
    if (database != null) {
      answer.put("database", database);
    }
    answer.put("functions", functions);
    answer.put("truncated", truncated);
    return answer;
  }

  /**
   * The functions whose names the pattern matches; all of them when there is none, and null when
   * the clock ends the matching before the last name.
   */
  private static List<Function> keptFunctions(Pattern pattern, LongSupplier clock, long deadline,
      List<Function> functions) {
    if (pattern == null) {
      return new ArrayList<>(functions);
    }
    List<String> names = new ArrayList<>();
    for (Function function : functions) {
      names.add(function.getFunctionName());
    }
    List<String> matching = matchingWhileInTime(pattern, names, clock, deadline);
    if (matching == null) {
      return null;
    }
    Set<String> kept = new HashSet<>(matching);
    List<Function> keptFunctions = new ArrayList<>();
    for (Function function : functions) {
      if (kept.contains(function.getFunctionName())) {
        keptFunctions.add(function);
      }
    }
    return keptFunctions;
  }

  // HPL/SQL keeps the names in upper case and Impala in lower case: the order does not depend on it
  private static final Comparator<Function> BY_NAME =
      Comparator.comparing(Function::getFunctionName, String.CASE_INSENSITIVE_ORDER);
  private static final Comparator<Function> BY_DATABASE_AND_NAME =
      Comparator.comparing(Function::getDbName, String.CASE_INSENSITIVE_ORDER).thenComparing(BY_NAME);

  private static Map<String, Object> functionRow(Function function) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("database", function.getDbName());
    row.put("name", function.getFunctionName());
    row.put("class_name", function.getClassName());
    row.put("owner", function.getOwnerName());
    row.put("owner_type", lowerCase(function.getOwnerType()));
    row.put("type", function.isSetFunctionType() ? function.getFunctionType().name().toLowerCase(Locale.ROOT) : null);
    List<Map<String, Object>> resources = new ArrayList<>();
    for (ResourceUri resource : nullToEmpty(function.getResourceUris())) {
      Map<String, Object> uri = new LinkedHashMap<>();
      uri.put("type", lowerCase(resource.getResourceType()));
      uri.put("uri", resource.getUri());
      resources.add(uri);
    }
    row.put("resources", resources);
    if (function.getCreateTime() > 0) {
      row.put("created_time", Instant.ofEpochSecond(function.getCreateTime()).toString());
    }
    return row;
  }

  static Map<String, Object> listStoredProcedures(
      IMetaStoreClient client, String catalog, String database, Pattern pattern) throws Exception {
    return listStoredProcedures(client, catalog, database, pattern, System::nanoTime);
  }

  /**
   * The stored procedures of a database or of a whole catalog with their owner, dialect and kind,
   * in the order of the databases and of the names. The Metastore lists the procedures of a whole
   * catalog without their databases, so they are listed database by database and read one by one;
   * a catalog without a single one is told by that call and is not walked.
   */
  static Map<String, Object> listStoredProcedures(
      IMetaStoreClient client, String catalog, String database, Pattern pattern, LongSupplier clock)
      throws Exception {
    long deadline = clock.getAsLong() + SEARCH_TIME_BUDGET_NANOS;
    List<StoredProcedure> found = new ArrayList<>();
    int listed = 0;
    boolean leftOut = false;
    List<String> databases = databasesOf(client, catalog, database);
    // The names of a whole catalog come without their databases: they only tell whether a walk can find any
    if (databases.size() > 1 && nullToEmpty(client.getAllStoredProcedures(new ListStoredProcedureRequest(catalog)))
        .isEmpty()) {
      databases = List.of();
    }
    ListIterator<String> walk = databases.listIterator();
    while (walk.hasNext()) {
      // No database is asked for, and no procedure is read, once the time of the call is gone, the
      // first database included
      if (clock.getAsLong() > deadline) {
        leftOut = true;
        break;
      }
      String name = walk.next();
      ListStoredProcedureRequest request = new ListStoredProcedureRequest(catalog);
      request.setDbName(name);
      // The Metastore lists the names in no particular order: the ones left out are the last ones in it
      List<String> names = new ArrayList<>(nullToEmpty(client.getAllStoredProcedures(request)));
      Collections.sort(names, String.CASE_INSENSITIVE_ORDER);
      if (pattern != null) {
        int ofDatabase = names.size();
        // The listing call can have used up what was left of the time: the pattern is not to blame
        if (clock.getAsLong() > deadline) {
          leftOut = true;
          break;
        }
        names = matchingWhileInTime(pattern, names, clock, deadline);
        if (names == null) {
          // The pattern alone is to blame when the first database cannot be matched in time
          if (walk.nextIndex() == 1) {
            throw patternNotDone(ofDatabase);
          }
          leftOut = true;
          break;
        }
      }
      listed += names.size();
      // Only the ones that fit in the answer are read
      for (String procedure : cut(names, MAX_STORED_PROCEDURES - found.size())) {
        if (clock.getAsLong() > deadline) {
          leftOut = true;
          break;
        }
        StoredProcedure read = readStoredProcedure(client, catalog, name, procedure);
        if (read != null) {
          found.add(read);
        }
      }
      if (leftOut || listed > MAX_STORED_PROCEDURES) {
        leftOut = true;
        break;
      }
    }
    if (database != null && listed == 0 && !leftOut) {
      requireDatabase(client, catalog, database);
    }
    found.sort(Comparator.comparing(StoredProcedure::getDbName, String.CASE_INSENSITIVE_ORDER)
        .thenComparing(StoredProcedure::getName, String.CASE_INSENSITIVE_ORDER));
    List<Map<String, Object>> procedures = new ArrayList<>();
    for (StoredProcedure procedure : found) {
      procedures.add(storedProcedureRow(procedure));
    }
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("catalog", catalog);
    if (database != null) {
      answer.put("database", database);
    }
    answer.put("stored_procedures", procedures);
    answer.put("truncated", listed > MAX_STORED_PROCEDURES || leftOut);
    return answer;
  }

  /** The stored procedure of that exact name, or null when a listing has just lost it. */
  private static StoredProcedure readStoredProcedure(
      IMetaStoreClient client, String catalog, String database, String name) throws Exception {
    try {
      return client.getStoredProcedure(new StoredProcedureRequest(catalog, database, name));
    } catch (NoSuchObjectException e) {
      return null;
    }
  }

  /** One stored procedure with its source. The name is looked for as given, in lower and in upper case. */
  static Map<String, Object> storedProcedure(
      IMetaStoreClient client, String catalog, String database, String name) throws Exception {
    // The T-SQL and LPSQL procedures of Impala keep their names in lower case, the ones of HPL/SQL in upper case
    Set<String> spellings = new LinkedHashSet<>();
    spellings.add(name);
    spellings.add(name.toLowerCase(Locale.ROOT));
    spellings.add(name.toUpperCase(Locale.ROOT));
    StoredProcedure procedure = null;
    for (String spelling : spellings) {
      procedure = readStoredProcedure(client, catalog, database, spelling);
      if (procedure != null) {
        break;
      }
    }
    if (procedure == null) {
      throw new NoSuchObjectException(catalog + "." + database + "." + name + " stored procedure not found");
    }
    Map<String, Object> answer = storedProcedureRow(procedure);
    String source = procedure.getSource() == null ? "" : procedure.getSource();
    // The keys of the answer go before the ones of the row
    Map<String, Object> ordered = new LinkedHashMap<>();
    ordered.put("catalog", catalog);
    ordered.putAll(answer);
    int end = Math.min(source.length(), MAX_SOURCE_LENGTH);
    // A character outside the basic plane takes two units: the cut does not part a pair of them
    if (end < source.length() && Character.isHighSurrogate(source.charAt(end - 1))) {
      end--;
    }
    ordered.put("source", source.substring(0, end));
    ordered.put("source_truncated", end < source.length());
    return ordered;
  }

  private static Map<String, Object> storedProcedureRow(StoredProcedure procedure) {
    String source = procedure.getSource() == null ? "" : procedure.getSource();
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("database", procedure.getDbName());
    row.put("name", procedure.getName());
    row.put("owner", procedure.getOwnerName());
    row.put("dialect", dialect(source));
    row.put("kind", kind(source));
    return row;
  }

  /**
   * The dialect of the source, as the engines choose it: by the keyword a batch of T-SQL or LPSQL
   * starts with, and by the statement of HPL/SQL, which keeps its functions and procedures here too.
   */
  static String dialect(String source) {
    int code = code(source, 0);
    Matcher keyword = KEYWORD_DIALECT.matcher(head(source, code));
    if (keyword.find()) {
      return keyword.group(1).toLowerCase(Locale.ROOT);
    }
    return STATEMENT.matcher(head(source, code)).find() ? "hplsql" : "unknown";
  }

  /**
   * procedure or function by the CREATE statement, at the start or after the keyword of a batch;
   * a batch of T-SQL or LPSQL without one is a procedure.
   */
  static String kind(String source) {
    int code = code(source, 0);
    Matcher keyword = KEYWORD_DIALECT.matcher(head(source, code));
    boolean batch = keyword.find();
    Matcher statement = STATEMENT.matcher(head(source, batch ? code(source, code + keyword.end()) : code));
    if (statement.find()) {
      return statement.group(1).toLowerCase(Locale.ROOT);
    }
    return batch ? "procedure" : "unknown";
  }

  /** Where the code of the source starts at or after a position: past the whitespace and the comments. */
  private static int code(String source, int at) {
    while (at < source.length()) {
      if (Character.isWhitespace(source.charAt(at))) {
        at++;
      } else if (source.startsWith("--", at)) {
        int end = source.indexOf('\n', at);
        at = end < 0 ? source.length() : end + 1;
      } else if (source.startsWith("/*", at)) {
        int end = source.indexOf("*/", at + 2);
        at = end < 0 ? source.length() : end + 2;
      } else {
        break;
      }
    }
    return at;
  }

  /**
   * The source from a position on, as far as the keyword and the statement can start in, with the
   * whitespace and the comments between two characters counted for one space.
   */
  private static String head(String source, int from) {
    StringBuilder head = new StringBuilder();
    int at = code(source, from);
    while (head.length() < HEAD && at < source.length()) {
      head.append(source.charAt(at));
      int next = code(source, at + 1);
      if (next > at + 1 && head.length() < HEAD) {
        head.append(' ');
      }
      at = next;
    }
    return head.toString();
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

  private static void putProperties(
      Map<String, Object> answer, Map<String, String> parameters, Set<String> exposedKeys) {
    Map<String, Object> exposed = new LinkedHashMap<>();
    List<String> withheld = new ArrayList<>();
    for (Map.Entry<String, String> parameter : parameters.entrySet()) {
      if (exposedKeys.contains(parameter.getKey())) {
        exposed.put(parameter.getKey(), parameter.getValue());
      } else if (!COMMENT.equals(parameter.getKey())) {
        withheld.add(parameter.getKey());
      }
    }
    Collections.sort(withheld);
    answer.put("properties", exposed);
    answer.put("other_property_keys", withheld);
  }

  private static Map<String, Object> columnStatistics(ColumnStatisticsObj statistics, FieldSchema column) {
    Map<String, Object> row = new LinkedHashMap<>();
    row.put("column", column == null ? statistics.getColName() : column.getName());
    row.put("type", column == null ? null : column.getType());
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

  private static String lowerCase(Enum<?> value) {
    return value == null ? null : value.name().toLowerCase(Locale.ROOT);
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
