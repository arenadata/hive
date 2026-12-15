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

import org.apache.hadoop.hive.metastore.api.SQLAllTableConstraints;
import org.apache.hadoop.hive.metastore.api.SQLCheckConstraint;
import org.apache.hadoop.hive.metastore.api.SQLDefaultConstraint;
import org.apache.hadoop.hive.metastore.api.SQLForeignKey;
import org.apache.hadoop.hive.metastore.api.SQLNotNullConstraint;
import org.apache.hadoop.hive.metastore.api.SQLPrimaryKey;
import org.apache.hadoop.hive.metastore.api.SQLUniqueConstraint;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * The constraints of a table as the answers carry them. The Metastore keeps one row per column
 * of a key, so the rows of a key are put together again.
 */
final class TableConstraints {
  private static final Comparator<String> STRING_ORDER = Comparator.nullsFirst(Comparator.naturalOrder());

  private TableConstraints() {
  }

  /**
   * The constraints of a table, each kind only when the table has a constraint of it; empty for
   * a table without any.
   */
  static Map<String, Object> section(SQLAllTableConstraints constraints) {
    Map<String, Object> section = new LinkedHashMap<>();
    if (constraints == null) {
      return section;
    }
    putKeys(section, "primary_keys", nullToEmpty(constraints.getPrimaryKeys()),
        SQLPrimaryKey::getPk_name, SQLPrimaryKey::getKey_seq, SQLPrimaryKey::getColumn_name);
    putKeys(section, "unique_keys", nullToEmpty(constraints.getUniqueConstraints()),
        SQLUniqueConstraint::getUk_name, SQLUniqueConstraint::getKey_seq,
        SQLUniqueConstraint::getColumn_name);
    putForeignKeys(section, nullToEmpty(constraints.getForeignKeys()));
    List<String> notNull = nullToEmpty(constraints.getNotNullConstraints()).stream()
        .map(SQLNotNullConstraint::getColumn_name).sorted(STRING_ORDER).collect(Collectors.toList());
    if (!notNull.isEmpty()) {
      section.put("not_null", notNull);
    }
    List<SQLCheckConstraint> checks = new ArrayList<>(nullToEmpty(constraints.getCheckConstraints()));
    checks.sort(Comparator.comparing(SQLCheckConstraint::getCheck_expression, STRING_ORDER)
        .thenComparing(SQLCheckConstraint::getDc_name, STRING_ORDER));
    if (!checks.isEmpty()) {
      List<Map<String, Object>> listed = new ArrayList<>();
      for (SQLCheckConstraint check : checks) {
        Map<String, Object> element = new LinkedHashMap<>();
        putName(element, check.getDc_name());
        element.put("expression", check.getCheck_expression());
        listed.add(element);
      }
      section.put("checks", listed);
    }
    List<SQLDefaultConstraint> defaults = new ArrayList<>(nullToEmpty(constraints.getDefaultConstraints()));
    defaults.sort(Comparator.comparing(SQLDefaultConstraint::getColumn_name, STRING_ORDER));
    if (!defaults.isEmpty()) {
      List<Map<String, Object>> listed = new ArrayList<>();
      for (SQLDefaultConstraint def : defaults) {
        Map<String, Object> element = new LinkedHashMap<>();
        element.put("column", def.getColumn_name());
        element.put("value", def.getDefault_value());
        listed.add(element);
      }
      section.put("defaults", listed);
    }
    return section;
  }

  /**
   * Puts the keys of one kind under the kind, in the order of their names. A key without a name
   * is normally named by the Metastore itself; when its rows all bring a column position of
   * their own they form one key, and otherwise every row is a key of its own.
   */
  private static <R> void putKeys(Map<String, Object> section, String kind, List<R> rows,
      Function<R, String> names, Function<R, Integer> sequences, Function<R, String> columns) {
    Map<String, List<R>> byKey = new TreeMap<>();
    for (R row : rows) {
      byKey.computeIfAbsent(nameOrEmpty(names.apply(row)), key -> new ArrayList<>()).add(row);
    }
    List<Map<String, Object>> keys = new ArrayList<>();
    byKey.forEach((name, keyRows) -> {
      if (name.isEmpty() && !positionsTellApart(keyRows, sequences)) {
        for (R row : keyRows) {
          keys.add(key("", List.of(columns.apply(row))));
        }
      } else {
        keys.add(key(name, byPosition(keyRows, sequences, columns)));
      }
    });
    if (!keys.isEmpty()) {
      section.put(kind, keys);
    }
  }

  /** The keys that reference another table, with the columns of that table in the matching positions. */
  private static void putForeignKeys(Map<String, Object> section, List<SQLForeignKey> rows) {
    Map<String, List<SQLForeignKey>> byKey = new TreeMap<>();
    Map<String, String> names = new HashMap<>();
    for (SQLForeignKey row : rows) {
      String name = nameOrEmpty(row.getFk_name());
      // A key without a name is told apart by the table it references; no name starts with NUL
      String referenced =
          row.getPktable_db() + "." + row.getPktable_name() + "." + nameOrEmpty(row.getPk_name());
      String id = name.isEmpty() ? "\u0000" + referenced : name;
      names.put(id, name);
      byKey.computeIfAbsent(id, key -> new ArrayList<>()).add(row);
    }
    List<Map<String, Object>> keys = new ArrayList<>();
    byKey.forEach((id, keyRows) -> {
      String name = names.get(id);
      if (name.isEmpty() && !positionsTellApart(keyRows, SQLForeignKey::getKey_seq)) {
        for (SQLForeignKey row : keyRows) {
          keys.add(foreignKey("", List.of(row)));
        }
      } else {
        keys.add(foreignKey(name, keyRows));
      }
    });
    if (!keys.isEmpty()) {
      section.put("foreign_keys", keys);
    }
  }

  private static Map<String, Object> foreignKey(String name, List<SQLForeignKey> rows) {
    SQLForeignKey first = rows.get(0);
    Map<String, Object> key = key(name, byPosition(rows, SQLForeignKey::getKey_seq, SQLForeignKey::getFkcolumn_name));
    Map<String, Object> references = new LinkedHashMap<>();
    references.put("database", first.getPktable_db());
    references.put("table", first.getPktable_name());
    references.put("columns", byPosition(rows, SQLForeignKey::getKey_seq, SQLForeignKey::getPkcolumn_name));
    key.put("references", references);
    return key;
  }

  /** Whether every row brings a column position of its own, as the rows of one key do. */
  private static <R> boolean positionsTellApart(List<R> rows, Function<R, Integer> sequences) {
    return rows.stream().map(sequences).distinct().count() == rows.size();
  }

  private static <R> List<String> byPosition(
      List<R> rows, Function<R, Integer> sequences, Function<R, String> columns) {
    SortedMap<Integer, String> bySequence = new TreeMap<>();
    for (R row : rows) {
      bySequence.put(sequences.apply(row), columns.apply(row));
    }
    return new ArrayList<>(bySequence.values());
  }

  /** The key as the answer carries it; a key without a name carries its columns only. */
  private static Map<String, Object> key(String name, List<String> columns) {
    Map<String, Object> key = new LinkedHashMap<>();
    putName(key, name);
    key.put("columns", columns);
    return key;
  }

  private static void putName(Map<String, Object> element, String name) {
    if (!nameOrEmpty(name).isEmpty()) {
      element.put("name", nameOrEmpty(name));
    }
  }

  private static String nameOrEmpty(String name) {
    return name == null ? "" : name.trim();
  }

  private static <T> List<T> nullToEmpty(List<T> list) {
    return list == null ? Collections.emptyList() : list;
  }
}
