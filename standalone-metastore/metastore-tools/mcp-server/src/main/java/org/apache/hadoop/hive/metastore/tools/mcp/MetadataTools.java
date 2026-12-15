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

import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.modern.McpSchema;
import io.modelcontextprotocol.modern.server.McpRequestContext;
import io.modelcontextprotocol.modern.server.McpSyncResponse;
import io.modelcontextprotocol.modern.server.feature.McpSyncTool;
import org.apache.hadoop.hive.metastore.api.NoSuchObjectException;
import org.apache.hadoop.hive.metastore.api.UnknownDBException;
import org.apache.thrift.TException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The read-only metadata tools of the MCP server.
 */
public final class MetadataTools {
  /** Key under which the transport context carries the short name of the user a request is made for. */
  public static final String USER_KEY = "hive.metastore.user";

  static final int DEFAULT_PARTITIONS = 1_000;
  static final int MAX_PARTITIONS = 10_000;
  static final int DEFAULT_STATISTICS_PARTITIONS = 100;
  static final int MAX_STATISTICS_PARTITIONS = 1_000;
  static final int MAX_DESCRIBED_TABLES = 20;

  private static final Logger LOG = LoggerFactory.getLogger(MetadataTools.class);

  private static final String CATALOG = "catalog";
  private static final String DATABASE = "database";
  private static final String TABLE = "table";
  private static final String TABLES = "tables";
  private static final String PROCEDURE = "name";
  private static final String COLUMN = "column";
  private static final String PATTERN = "pattern";
  private static final String AFTER = "after";
  private static final String TABLE_TYPES = "table_types";
  private static final String LIMIT = "limit";
  private static final String FILTER = "filter";
  private static final String PARTITIONS = "partitions";
  private static final String COLUMNS = "columns";
  private static final int MAX_FILTERED_PARTITIONS = MAX_STATISTICS_PARTITIONS;
  private static final int MAX_EXPRESSION_LENGTH = 256;
  private static final int MAX_PATTERN_LENGTH = 1_000;
  private static final int MAX_FILTER_LENGTH = 2_000;
  private static final int MAX_FILTER_NESTING = 50;
  private static final String MAX_NAME_LENGTH = "128";
  private static final Pattern NAME = Pattern.compile("[A-Za-z0-9_]{1," + MAX_NAME_LENGTH + "}");
  private static final String CATALOG_ARGUMENT =
      "Catalog of the Metastore that holds the database. When it is left out the default catalog is read.";
  private static final String PATTERN_ARGUMENT =
      "Regular expression matched against the whole name without regard to case, for example fact_.* or "
          + "dim_.*|stg_.*; a lone * names everything. It takes the same checks as the expression of search_columns.";
  private static final McpSchema.ToolAnnotations READ_ONLY = McpSchema.ToolAnnotations.builder()
      .readOnlyHint(true).destructiveHint(false).idempotentHint(true).openWorldHint(false).build();

  private final McpJsonMapper jsonMapper;
  private final MetastoreAccess access;
  private final MetastoreDefaults defaults;
  private final Map<String, Specification> specifications = new LinkedHashMap<>();

  MetadataTools(McpJsonMapper jsonMapper, MetastoreAccess access, MetastoreDefaults defaults) {
    this.jsonMapper = jsonMapper;
    this.access = access;
    this.defaults = defaults;
    register("list_catalogs",
        "Lists the catalogs of the Metastore and tells which one is read when a tool is called without a catalog.",
        new Schema(),
        arguments -> client -> MetadataQueries.listCatalogs(client, defaults));
    register("list_databases",
        "Lists the databases of a catalog of the Hive Metastore, the ones whose names match pattern when it is "
            + "given.",
        new Schema().string(CATALOG, CATALOG_ARGUMENT).string(PATTERN, PATTERN_ARGUMENT),
        arguments -> client -> MetadataQueries.listDatabases(client, catalog(arguments), pattern(arguments)));
    register("describe_database",
        "Describes one database of the Hive Metastore: its description, location, owner and type, the "
            + "connector and the name of the remote database when it is a remote one, and the well known "
            + "properties of it; the other properties are named without their values.",
        new Schema().string(CATALOG, CATALOG_ARGUMENT)
            .string(DATABASE, "Name of the database.", true),
        arguments -> client -> MetadataQueries.describeDatabase(client, catalog(arguments),
            name(arguments, DATABASE)));
    register("list_tables",
        "Lists the tables and views of a database with their types, the ones whose names match pattern when it "
            + "is given.",
        new Schema().string(CATALOG, CATALOG_ARGUMENT)
            .string(DATABASE, "Name of the database.", true)
            .string(PATTERN, PATTERN_ARGUMENT)
            .strings(TABLE_TYPES, "Hive table types to keep, for example MANAGED_TABLE, EXTERNAL_TABLE, "
                + "VIRTUAL_VIEW or MATERIALIZED_VIEW."),
        arguments -> client -> MetadataQueries.listTables(client, catalog(arguments),
            name(arguments, DATABASE), pattern(arguments), strings(arguments, TABLE_TYPES, true)));
    register("describe_table",
        "Describes one table or view: columns with types and comments, partition columns, storage formats, "
            + "location, bucketing, the known table properties, and its constraints when it has any: primary "
            + "and unique keys, not null columns, foreign keys with the tables they reference, checks and "
            + "defaults.",
        new Schema().string(CATALOG, CATALOG_ARGUMENT)
            .string(DATABASE, "Name of the database.", true)
            .string(TABLE, "Name of the table or view.", true),
        arguments -> client -> MetadataQueries.describeTable(client, defaults, catalog(arguments),
            name(arguments, DATABASE), name(arguments, TABLE)));
    register("describe_tables",
        "Describes several tables or views at once: the columns with types and comments, the partition "
            + "columns and, for a view, its text. An answer carries at most "
            + count(MetadataQueries.MAX_DESCRIBED_COLUMNS)
            + " columns, forty characters of the text of a view counting as one; a table that does not fit "
            + "is left out whole and named in not_described; the tables that do not exist are named in missing. "
            + "describe_table tells more about one table, its storage and its properties, and describes a "
            + "table wider than that.",
        new Schema().string(CATALOG, CATALOG_ARGUMENT)
            .string(DATABASE, "Name of the database.", true)
            .strings(TABLES, "Names of the tables or views, at most " + MAX_DESCRIBED_TABLES + ".", true),
        arguments -> client -> MetadataQueries.describeTables(client, catalog(arguments),
            name(arguments, DATABASE), describedTables(arguments)));
    register("search_columns",
        "Finds the columns whose names match column: a regular expression of at most "
            + MAX_EXPRESSION_LENGTH + " characters matched against any part of the name, without regard to "
            + "case, among the columns and the partition columns of the tables of a database; a partition "
            + "column is marked as partition_column. The answer names the table, the column, its type and "
            + "comment, and tells how many tables it looked through: at most 1,000 of them, in the order of "
            + "their names, within 20 seconds. pattern and table_types narrow the tables, pattern as in "
            + "list_tables. The answer carries at most 2,000 columns and a table is never split "
            + "between two answers, unless it alone has more matching columns than that. The truncated flag "
            + "tells that the search stopped before the last table; last_table names the last table of the "
            + "answer, to be given as after to go on from there. A first table that cannot be looked through "
            + "within the 20 seconds is an error that names it: start past it with after. The time is looked "
            + "at between the calls to the Metastore, so one call that takes long stretches the search past "
            + "the 20 seconds.",
        new Schema().string(CATALOG, CATALOG_ARGUMENT)
            .string(DATABASE, "Name of the database.", true)
            .string(COLUMN, "Regular expression matched against the column names, for example user_?id.", true)
            .string(PATTERN, "Regular expression matched against the whole table name without regard to case, "
                + "the checks of column applying to it; when it is left out every table is looked through.")
            .string(AFTER, "Name of the table the search starts after: the tables are looked through in the "
                + "order of their names. last_table of a truncated search is given here to go on from where "
                + "it stopped.")
            .strings(TABLE_TYPES, "Hive table types to look through, for example MANAGED_TABLE or "
                + "EXTERNAL_TABLE."),
        arguments -> client -> MetadataQueries.searchColumns(client, catalog(arguments),
            name(arguments, DATABASE), expression(arguments), pattern(arguments),
            strings(arguments, TABLE_TYPES, true), optionalString(arguments, AFTER)));
    register("list_partitions",
        "Lists the partition names of a partitioned table, at most limit names in the order of their names. "
            + "The truncated flag of the answer tells whether the table has more partitions than it lists. "
            + "Without a filter the names are taken from the first and at most 10,000 are listed; with a "
            + "filter at most 1,000, because the Metastore reads whole partitions for a filter. A filter "
            + "selects the partitions by the values of the partition columns, in the syntax of the "
            + "Metastore: comparisons = != <> < <= > >= "
            + "with quoted strings or numbers, (column) IN (...), BETWEEN ... AND ..., LIKE with % and _, "
            + "joined by AND and OR and grouped in parentheses. For example dt='2024-05-01', "
            + "dt>='2024-05-01' AND dt<'2024-06-01', (hr='00' OR hr='12') AND dt LIKE '2024-05-%', "
            + "(dt) IN ('2024-05-01', '2024-05-02').",
        new Schema().string(CATALOG, CATALOG_ARGUMENT)
            .string(DATABASE, "Name of the database.", true)
            .string(TABLE, "Name of the table.", true)
            .string(FILTER, "Condition on the partition columns that selects the partitions, for example "
                + "dt>='2024-05-01' AND dt<'2024-06-01'. When it is left out the partitions are taken "
                + "from the first.")
            .integer(LIMIT, "Maximum number of partition names to return: 10,000 without a filter, "
                + "1,000 with one.", 1, MAX_PARTITIONS),
        arguments -> client -> MetadataQueries.listPartitions(client, defaults, catalog(arguments),
            name(arguments, DATABASE), name(arguments, TABLE), filter(arguments), partitionLimit(arguments)));
    register("get_partition_statistics",
        "Returns the statistics of the partitions of a partitioned table: the row count, the size of the data "
            + "and the number of files of every partition, and the column statistics collected by Hive for the "
            + "columns named in columns when it is given. Their values are at most "
            + count(MetadataQueries.MAX_STATISTICS_VALUES) + " in one call: a call that names partitions and columns "
            + "and asks for more is refused, and with a filter, or without partitions, limit comes down to "
            + "as many partitions as fit. limit applies to the partitions a filter selects or the first ones.",
        new Schema().string(CATALOG, CATALOG_ARGUMENT)
            .string(DATABASE, "Name of the database.", true)
            .string(TABLE, "Name of the table.", true)
            .strings(PARTITIONS, "Names of the partitions, as list_partitions returns them.")
            .string(FILTER, "Condition on the partition columns that selects the partitions, in the syntax of "
                + "list_partitions. Not together with partitions.")
            .strings(COLUMNS, "Columns to return the column statistics of; without them the answer carries "
                + "the basic statistics only.")
            .integer(LIMIT, "Maximum number of partitions a filter or the first ones return.", 1,
                MAX_STATISTICS_PARTITIONS),
        arguments -> {
          Selection selection = selection(arguments);
          return client -> MetadataQueries.getPartitionStatistics(client, defaults, catalog(arguments),
              name(arguments, DATABASE), name(arguments, TABLE), selection.partitions(),
              selection.filter(), strings(arguments, COLUMNS, true), selection.limit());
        });
    register("get_table_statistics",
        "Returns the row count of a table and the column statistics collected by Hive for it: null and "
            + "distinct counts, low and high values, and the average and maximum length of strings and "
            + "binary values.",
        new Schema().string(CATALOG, CATALOG_ARGUMENT)
            .string(DATABASE, "Name of the database.", true)
            .string(TABLE, "Name of the table.", true),
        arguments -> client -> MetadataQueries.getTableStatistics(client, catalog(arguments),
            name(arguments, DATABASE), name(arguments, TABLE)));
    register("list_functions",
        "Lists the functions of a database or of a whole catalog with their class, owner, type and "
            + "resources, the ones whose names match pattern when it is given. The functions of the "
            + "whole catalog hive come in one call, which reads every function of it; of a database, or of "
            + "another catalog, every database is asked on its own. "
            + "An answer carries at most " + MetadataQueries.MAX_FUNCTIONS + " functions.",
        new Schema().string(CATALOG, CATALOG_ARGUMENT)
            .string(DATABASE, "Name of the database. When it is left out the whole catalog is read.")
            .string(PATTERN, PATTERN_ARGUMENT),
        arguments -> client -> MetadataQueries.listFunctions(client, catalog(arguments),
            optionalName(arguments, DATABASE), pattern(arguments)));
    register("list_stored_procedures",
        "Lists the stored procedures of a database or of a whole catalog: the name of each with its "
            + "owner, dialect (tsql, lpsql, hplsql or unknown) and kind (procedure, function or unknown), "
            + "the ones whose names match pattern when it is given. HPL/SQL keeps its functions here as well "
            + "as its procedures. The source of a procedure is read by get_stored_procedure. An answer "
            + "carries at most " + MetadataQueries.MAX_STORED_PROCEDURES + " stored procedures.",
        new Schema().string(CATALOG, CATALOG_ARGUMENT)
            .string(DATABASE, "Name of the database. When it is left out the whole catalog is read.")
            .string(PATTERN, PATTERN_ARGUMENT),
        arguments -> client -> MetadataQueries.listStoredProcedures(client, catalog(arguments),
            optionalName(arguments, DATABASE), pattern(arguments)));
    register("get_stored_procedure",
        "Returns one stored procedure with its source, owner, dialect and kind; it is found whatever the "
            + "case of its name is. The source is cut at " + count(MetadataQueries.MAX_SOURCE_LENGTH)
            + " characters, which the source_truncated flag of the answer tells.",
        new Schema().string(CATALOG, CATALOG_ARGUMENT)
            .string(DATABASE, "Name of the database.", true)
            .string(PROCEDURE, "Name of the stored procedure.", true),
        arguments -> client -> MetadataQueries.storedProcedure(client, catalog(arguments),
            name(arguments, DATABASE), name(arguments, PROCEDURE)));
  }

  /**
   * Returns the tools to register with the MCP server.
   *
   * @return the tools
   */
  public List<McpSyncTool> mcpTools() {
    List<McpSyncTool> tools = new ArrayList<>();
    for (Specification specification : specifications.values()) {
      String name = specification.tool().name();
      tools.add(McpSyncTool.of(specification.tool(),
          (context, request) -> McpSyncResponse.result(invoke(name, user(context), request.arguments()))));
    }
    return tools;
  }

  McpSchema.CallToolResult invoke(String tool, String user, Map<String, Object> arguments) {
    Map<String, Object> given = arguments == null ? Map.of() : arguments;
    try {
      Specification specification = specifications.get(tool);
      if (specification == null) {
        throw new IllegalArgumentException("Unknown tool: " + tool);
      }
      Map<String, Object> answer = access.read(user, specification.binder().bind(given));
      return result(jsonMapper.writeValueAsString(answer), false);
    } catch (NoSuchObjectException | UnknownDBException e) {
      return result("Not found: " + e.getMessage(), true);
    } catch (IllegalArgumentException e) {
      return result(e.getMessage(), true);
    } catch (TException e) {
      return result(metastoreFailure(e), true);
    } catch (Exception e) {
      LOG.error("Tool {} failed", tool, e);
      return result("Tool failed: " + firstLine(e.toString()), true);
    }
  }

  /** The number as the README writes it. */
  private static String count(int number) {
    return String.format(Locale.ROOT, "%,d", number);
  }

  // A Metastore failure carries the stack trace of its cause after the first line of its message.
  static String firstLine(String message) {
    return message == null ? "" : message.strip().lines().findFirst().orElse("");
  }

  private static String metastoreFailure(TException failure) {
    String answer = "Metastore request failed: " + firstLine(failure.getMessage());
    // The Metastore says of a partition filter only that it did not parse
    if (answer.contains("Error parsing partition filter")) {
      answer += ". A filter compares partition columns with quoted values and joins the comparisons with AND "
          + "and OR in parentheses; IN takes the column in parentheses too: (column) IN ('value', ...)";
    }
    return answer;
  }

  private void register(String name, String description, Schema schema, Binder binder) {
    specifications.put(name, new Specification(
        McpSchema.Tool.builder(name, schema.build()).description(description).annotations(READ_ONLY).build(),
        binder));
  }

  private static String user(McpRequestContext context) {
    if (context.transportContext() == null) {
      return null;
    }
    Object user = context.transportContext().get(USER_KEY);
    return user == null ? null : user.toString();
  }

  private static McpSchema.CallToolResult result(String text, boolean isError) {
    return McpSchema.CallToolResult.builder()
        .addContent(McpSchema.TextContent.builder(text).build())
        .isError(isError)
        .build();
  }

  /** The catalog the call names, or the default one; the Metastore finds a catalog under its name in lower case. */
  private String catalog(Map<String, Object> arguments) {
    String catalog = optionalString(arguments, CATALOG);
    if (catalog == null) {
      return defaults.catalog();
    }
    checkName(CATALOG, catalog, "be a name");
    return catalog.toLowerCase(Locale.ROOT);
  }

  private static String optionalString(Map<String, Object> arguments, String name) {
    Object value = arguments.get(name);
    if (value == null) {
      return null;
    }
    if (!(value instanceof String)) {
      throw new IllegalArgumentException("Argument '" + name + "' must be a string");
    }
    String string = ((String) value).trim();
    return string.isEmpty() ? null : string;
  }

  /** The same, refusing a value longer than the maximum: it goes to the Metastore as it is. */
  private static String optionalString(Map<String, Object> arguments, String name, int maxLength) {
    String value = optionalString(arguments, name);
    if (value != null && value.length() > maxLength) {
      throw new IllegalArgumentException("Argument '" + name + "' is longer than " + maxLength + " characters");
    }
    return value;
  }

  private static List<String> describedTables(Map<String, Object> arguments) {
    List<String> tables = strings(arguments, TABLES, true);
    if (tables == null) {
      throw new IllegalArgumentException("Argument '" + TABLES + "' is required and must name tables");
    }
    if (tables.size() > MAX_DESCRIBED_TABLES) {
      throw new IllegalArgumentException("Argument '" + TABLES + "' must name at most " + MAX_DESCRIBED_TABLES
          + " tables");
    }
    for (String table : tables) {
      checkName(TABLES, table, "name tables");
    }
    return tables;
  }

  /**
   * The name of a database or of a table. The Metastore takes it as a pattern in the calls that
   * match names, where % selects a whole catalog and a regular expression runs without any limit
   * under CachedStore: only what its validators accept by default goes on.
   */
  private static String name(Map<String, Object> arguments, String argument) {
    String value = requiredString(arguments, argument);
    checkName(argument, value, "be a name");
    return value;
  }

  /** The same of an argument that names a database only when it is given. */
  private static String optionalName(Map<String, Object> arguments, String argument) {
    String value = optionalString(arguments, argument);
    if (value != null) {
      checkName(argument, value, "be a name");
    }
    return value;
  }

  private static void checkName(String argument, String value, String what) {
    if (!NAME.matcher(value).matches()) {
      throw new IllegalArgumentException("Argument '" + argument + "' must " + what + " of at most "
          + MAX_NAME_LENGTH + " letters, digits and underscores");
    }
  }

  /**
   * The strings of an array argument, or null when it is left out or empty. The strings are trimmed
   * unless they name something: a value of a partition may end with a space, which the Metastore keeps.
   */
  private static List<String> strings(Map<String, Object> arguments, String name, boolean trimmed) {
    Object value = arguments.get(name);
    if (value == null) {
      return null;
    }
    if (!(value instanceof List<?>)) {
      throw new IllegalArgumentException("Argument '" + name + "' must be an array of strings");
    }
    List<String> strings = new ArrayList<>();
    for (Object element : (List<?>) value) {
      if (!(element instanceof String) || ((String) element).trim().isEmpty()) {
        throw new IllegalArgumentException("Argument '" + name + "' must be an array of strings");
      }
      strings.add(trimmed ? ((String) element).trim() : (String) element);
    }
    return strings.isEmpty() ? null : strings;
  }

  private static Pattern expression(Map<String, Object> arguments) {
    return CheckedExpression.compile(COLUMN, requiredString(arguments, COLUMN, MAX_EXPRESSION_LENGTH));
  }

  private static String requiredString(Map<String, Object> arguments, String name) {
    String value = optionalString(arguments, name);
    if (value == null) {
      throw new IllegalArgumentException("Argument '" + name + "' is required and must not be blank");
    }
    return value;
  }

  private static String requiredString(Map<String, Object> arguments, String name, int maxLength) {
    String value = requiredString(arguments, name);
    if (value.length() > maxLength) {
      throw new IllegalArgumentException("Argument '" + name + "' is longer than " + maxLength + " characters");
    }
    return value;
  }

  /**
   * The pattern of the names, or null for all of them. It is matched here, against the whole name
   * without regard to case: the Metastore reads a pattern in its own way, as LIKE on some databases
   * and as a regular expression without any limit under CachedStore. A lone * names everything.
   */
  private static Pattern pattern(Map<String, Object> arguments) {
    String pattern = optionalString(arguments, PATTERN, MAX_PATTERN_LENGTH);
    return pattern == null || pattern.equals("*") ? null : CheckedExpression.compile(PATTERN, pattern);
  }

  /**
   * The filter of the partitions: short and flat enough for the parser of the Metastore, which
   * recurses on every parenthesis.
   */
  private static String filter(Map<String, Object> arguments) {
    String filter = optionalString(arguments, FILTER, MAX_FILTER_LENGTH);
    if (filter != null && nesting(filter) > MAX_FILTER_NESTING) {
      throw new IllegalArgumentException(
          "Argument '" + FILTER + "' nests more than " + MAX_FILTER_NESTING + " parentheses");
    }
    return filter;
  }

  /** How deep the parentheses of the filter are nested outside its quoted values. */
  private static int nesting(String filter) {
    int depth = 0;
    int deepest = 0;
    boolean quoted = false;
    for (int i = 0; i < filter.length(); i++) {
      char c = filter.charAt(i);
      if (c == '\'') {
        quoted = !quoted;
      } else if (!quoted && c == '(') {
        depth++;
        deepest = Math.max(deepest, depth);
      } else if (!quoted && c == ')' && depth > 0) {
        depth--;
      }
    }
    return deepest;
  }

  private static int partitionLimit(Map<String, Object> arguments) {
    if (filter(arguments) != null) {
      // The Metastore reads whole partitions for a filter
      return limit(arguments, DEFAULT_PARTITIONS, MAX_FILTERED_PARTITIONS);
    }
    return limit(arguments, DEFAULT_PARTITIONS, MAX_PARTITIONS);
  }

  /** The partitions the statistics tool selects: by names, by a filter, or from the first ones. */
  private record Selection(List<String> partitions, String filter, int limit) {
  }

  /** The limit is checked even for the partitions named, to which it does not apply. */
  private static Selection selection(Map<String, Object> arguments) {
    int limit = limit(arguments, DEFAULT_STATISTICS_PARTITIONS, MAX_STATISTICS_PARTITIONS);
    List<String> partitions = strings(arguments, PARTITIONS, false);
    if (partitions == null && arguments.get(PARTITIONS) instanceof List) {
      // Not the first partitions: an empty array says nothing else than the argument does
      throw new IllegalArgumentException("Argument '" + PARTITIONS + "' must name partitions");
    }
    String filter = filter(arguments);
    if (partitions != null && filter != null) {
      throw new IllegalArgumentException(
          "Argument '" + PARTITIONS + "' and argument '" + FILTER + "' cannot be given together");
    }
    if (partitions != null && partitions.size() > MAX_STATISTICS_PARTITIONS) {
      throw new IllegalArgumentException(
          "Argument '" + PARTITIONS + "' must name at most " + MAX_STATISTICS_PARTITIONS + " partitions");
    }
    return new Selection(partitions, filter, limit);
  }

  private static int limit(Map<String, Object> arguments, int byDefault, int atMost) {
    Object value = arguments.get(LIMIT);
    if (value == null) {
      return byDefault;
    }
    String expected = "Argument '" + LIMIT + "' must be an integer between 1 and " + atMost;
    if (!(value instanceof Number)) {
      throw new IllegalArgumentException(expected);
    }
    double number = ((Number) value).doubleValue();
    if (number != Math.rint(number) || number < 1 || number > atMost) {
      throw new IllegalArgumentException(expected);
    }
    return (int) number;
  }

  private record Specification(McpSchema.Tool tool, Binder binder) {
  }

  @FunctionalInterface
  private interface Binder {
    MetastoreOperation bind(Map<String, Object> arguments);
  }

  /**
   * Builds the JSON schema of the arguments of one tool.
   */
  private static final class Schema {
    private final Map<String, Object> properties = new LinkedHashMap<>();
    private final List<String> required = new ArrayList<>();

    Schema string(String name, String description, boolean isRequired) {
      return add(name, property("string", description), isRequired);
    }

    Schema string(String name, String description) {
      return string(name, description, false);
    }

    Schema strings(String name, String description) {
      return strings(name, description, false);
    }

    Schema strings(String name, String description, boolean isRequired) {
      Map<String, Object> property = new LinkedHashMap<>();
      property.put("type", "array");
      property.put("description", description);
      property.put("items", Map.of("type", "string"));
      return add(name, property, isRequired);
    }

    Schema integer(String name, String description, int minimum, int maximum) {
      Map<String, Object> property = property("integer", description);
      property.put("minimum", minimum);
      property.put("maximum", maximum);
      return add(name, property, false);
    }

    Map<String, Object> build() {
      Map<String, Object> schema = new LinkedHashMap<>();
      schema.put("type", "object");
      schema.put("properties", properties);
      schema.put("required", List.copyOf(required));
      schema.put("additionalProperties", false);
      return schema;
    }

    private static Map<String, Object> property(String type, String description) {
      Map<String, Object> property = new LinkedHashMap<>();
      property.put("type", type);
      property.put("description", description);
      return property;
    }

    private Schema add(String name, Map<String, Object> property, boolean isRequired) {
      properties.put(name, property);
      if (isRequired) {
        required.add(name);
      }
      return this;
    }
  }
}
