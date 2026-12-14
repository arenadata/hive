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
import java.util.Map;

/**
 * The read-only metadata tools of the MCP server.
 */
public final class MetadataTools {
  /** Key under which the transport context carries the short name of the user a request is made for. */
  public static final String USER_KEY = "hive.metastore.user";

  static final int DEFAULT_PARTITIONS = 1_000;
  static final int MAX_PARTITIONS = 10_000;

  private static final Logger LOG = LoggerFactory.getLogger(MetadataTools.class);

  private static final String DATABASE = "database";
  private static final String TABLE = "table";
  private static final String PATTERN = "pattern";
  private static final String LIMIT = "limit";
  private static final McpSchema.ToolAnnotations READ_ONLY = McpSchema.ToolAnnotations.builder()
      .readOnlyHint(true).destructiveHint(false).idempotentHint(true).openWorldHint(false).build();

  private final McpJsonMapper jsonMapper;
  private final MetastoreAccess access;
  private final Map<String, Specification> specifications = new LinkedHashMap<>();

  MetadataTools(McpJsonMapper jsonMapper, MetastoreAccess access) {
    this.jsonMapper = jsonMapper;
    this.access = access;
    register("list_databases",
        "Lists the databases of the Hive Metastore. pattern is a regular expression matched against the "
            + "database name; when it is left out every database is listed.",
        new Schema().string(PATTERN, "Regular expression matched against the database name."),
        arguments -> client -> MetadataQueries.listDatabases(client, optionalString(arguments, PATTERN)));
    register("list_tables",
        "Lists the tables and views of a database with their types. pattern is a regular expression matched "
            + "against the table name; when it is left out every table is listed.",
        new Schema().string(DATABASE, "Name of the database.", true)
            .string(PATTERN, "Regular expression matched against the table name.")
            .strings("table_types", "Hive table types to keep, for example MANAGED_TABLE, EXTERNAL_TABLE, "
                + "VIRTUAL_VIEW or MATERIALIZED_VIEW."),
        arguments -> client -> MetadataQueries.listTables(client, requiredString(arguments, DATABASE),
            optionalString(arguments, PATTERN), strings(arguments, "table_types")));
    register("describe_table",
        "Describes one table or view: columns with types and comments, partition columns, storage formats, "
            + "location, bucketing and the known table properties.",
        new Schema().string(DATABASE, "Name of the database.", true)
            .string(TABLE, "Name of the table or view.", true),
        arguments -> client -> MetadataQueries.describeTable(client, requiredString(arguments, DATABASE),
            requiredString(arguments, TABLE)));
    register("list_partitions",
        "Lists the partition names of a partitioned table, at most limit names starting from the first. "
            + "The truncated flag of the answer tells whether the table has more partitions.",
        new Schema().string(DATABASE, "Name of the database.", true)
            .string(TABLE, "Name of the table.", true)
            .integer(LIMIT, "Maximum number of partition names to return.", 1, MAX_PARTITIONS),
        arguments -> client -> MetadataQueries.listPartitions(client, requiredString(arguments, DATABASE),
            requiredString(arguments, TABLE), partitionLimit(arguments)));
    register("get_table_statistics",
        "Returns the row count of a table and the column statistics collected for it: null and distinct counts, "
            + "low and high values, and the average and maximum length of strings and binary values.",
        new Schema().string(DATABASE, "Name of the database.", true)
            .string(TABLE, "Name of the table.", true),
        arguments -> client -> MetadataQueries.getTableStatistics(client, requiredString(arguments, DATABASE),
            requiredString(arguments, TABLE)));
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
      return result("Metastore request failed: " + firstLine(e.getMessage()), true);
    } catch (Exception e) {
      LOG.error("Tool {} failed", tool, e);
      return result("Tool failed: " + firstLine(e.toString()), true);
    }
  }

  // A Metastore failure carries the stack trace of its cause after the first line of its message.
  private static String firstLine(String message) {
    return message == null ? "" : message.strip().lines().findFirst().orElse("");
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

  private static String requiredString(Map<String, Object> arguments, String name) {
    String value = optionalString(arguments, name);
    if (value == null) {
      throw new IllegalArgumentException("Argument '" + name + "' is required and must not be blank");
    }
    return value;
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

  private static List<String> strings(Map<String, Object> arguments, String name) {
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
      strings.add(((String) element).trim());
    }
    return strings.isEmpty() ? null : strings;
  }

  private static int partitionLimit(Map<String, Object> arguments) {
    Object value = arguments.get(LIMIT);
    if (value == null) {
      return DEFAULT_PARTITIONS;
    }
    String expected = "Argument '" + LIMIT + "' must be an integer between 1 and " + MAX_PARTITIONS;
    if (!(value instanceof Number)) {
      throw new IllegalArgumentException(expected);
    }
    double number = ((Number) value).doubleValue();
    if (number != Math.rint(number) || number < 1 || number > MAX_PARTITIONS) {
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
      Map<String, Object> property = new LinkedHashMap<>();
      property.put("type", "array");
      property.put("description", description);
      property.put("items", Map.of("type", "string"));
      return add(name, property, false);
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
