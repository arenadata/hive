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
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

/**
 * Tests {@link TableConstraints}.
 */
public class TableConstraintsTest {
  private static final String DB = "sales";
  private static final String CAT = "hive";

  @Test
  public void aTableWithoutConstraintsHasAnEmptySection() {
    assertThat(TableConstraints.section(new SQLAllTableConstraints()), is(Map.of()));
    assertThat(TableConstraints.section(null), is(Map.of()));
    SQLAllTableConstraints empty = new SQLAllTableConstraints();
    empty.setPrimaryKeys(List.of());
    empty.setForeignKeys(List.of());
    empty.setUniqueConstraints(List.of());
    empty.setNotNullConstraints(List.of());
    empty.setDefaultConstraints(List.of());
    empty.setCheckConstraints(List.of());
    assertThat(TableConstraints.section(empty), is(Map.of()));
  }

  @Test
  public void theRowsOfAKeyArePutTogetherInOneKeyInTheOrderOfItsColumns() {
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setUniqueConstraints(List.of(
        new SQLUniqueConstraint(CAT, DB, "orders", "country", 2, "orders_pair", true, false, true),
        new SQLUniqueConstraint(CAT, DB, "orders", "order_id", 1, "orders_pair", true, false, true),
        new SQLUniqueConstraint(CAT, DB, "orders", "status", 1, "orders_status", true, false, true)));

    assertThat(TableConstraints.section(constraints), is(Map.of("unique_keys", List.of(
        Map.of("name", "orders_pair", "columns", List.of("order_id", "country")),
        Map.of("name", "orders_status", "columns", List.of("status"))))));
  }

  @Test
  public void aKeyWithoutANameCarriesItsColumnsOnly() {
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setPrimaryKeys(List.of(new SQLPrimaryKey(DB, "orders", "order_id", 1, null, true, false, true)));

    assertThat(TableConstraints.section(constraints),
        is(Map.of("primary_keys", List.of(Map.of("columns", List.of("order_id"))))));
  }

  @Test
  public void twoKeysWithoutANameStayTwoKeys() {
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setUniqueConstraints(List.of(
        new SQLUniqueConstraint(CAT, DB, "orders", "amount", 1, null, true, false, true),
        new SQLUniqueConstraint(CAT, DB, "orders", "status", 1, null, true, false, true)));

    assertThat(TableConstraints.section(constraints), is(Map.of("unique_keys", List.of(
        Map.of("columns", List.of("amount")), Map.of("columns", List.of("status"))))));
  }

  @Test
  public void unnamedForeignKeysAreToldApartByTheTablesTheyReference() {
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setForeignKeys(List.of(
        foreignKey("owner_id", 1, null, "customers", "id"),
        foreignKey("customer_id", 2, null, "customers", "region"),
        foreignKey("manager_id", 1, null, "managers", "id")));

    List<?> keys = (List<?>) TableConstraints.section(constraints).get("foreign_keys");
    assertThat(keys, is(List.of(
        Map.of("columns", List.of("owner_id", "customer_id"),
            "references", Map.of("database", DB, "table", "customers", "columns", List.of("id", "region"))),
        Map.of("columns", List.of("manager_id"),
            "references", Map.of("database", DB, "table", "managers", "columns", List.of("id"))))));
  }

  @Test
  public void twoUnnamedForeignKeysWithTheSameFirstColumnToOneTableStayTwoKeys() {
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setForeignKeys(List.of(
        foreignKey("owner_id", 1, null, "customers", "id"),
        foreignKey("manager_id", 1, null, "customers", "id")));

    List<?> keys = (List<?>) TableConstraints.section(constraints).get("foreign_keys");
    assertThat(keys, is(List.of(
        Map.of("columns", List.of("owner_id"),
            "references", Map.of("database", DB, "table", "customers", "columns", List.of("id"))),
        Map.of("columns", List.of("manager_id"),
            "references", Map.of("database", DB, "table", "customers", "columns", List.of("id"))))));
  }

  @Test
  public void theKindsAreListedInOneOrderAndTheUnnamedChecksAndDefaultsCarryNoName() {
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setNotNullConstraints(List.of(
        new SQLNotNullConstraint(CAT, DB, "orders", "status", "orders_status", true, false, true),
        new SQLNotNullConstraint(CAT, DB, "orders", "amount", null, true, false, true)));
    constraints.setDefaultConstraints(List.of(
        new SQLDefaultConstraint(CAT, DB, "orders", "status", "'new'", "orders_status", true, false, true),
        new SQLDefaultConstraint(CAT, DB, "orders", "amount", "0", null, true, false, true)));
    constraints.setCheckConstraints(List.of(
        new SQLCheckConstraint(CAT, DB, "orders", "amount", "amount >= 0", null, true, false, true),
        new SQLCheckConstraint(CAT, DB, "orders", "", "status in ('new', 'paid')", "orders_status", true, false,
            true)));

    Map<String, Object> section = TableConstraints.section(constraints);
    assertThat(new ArrayList<>(section.keySet()), is(List.of("not_null", "checks", "defaults")));
    assertThat(section.get("not_null"), is(List.of("amount", "status")));
    assertThat(section.get("checks"), is(List.of(Map.of("expression", "amount >= 0"),
        Map.of("name", "orders_status", "expression", "status in ('new', 'paid')"))));
    assertThat(section.get("defaults"), is(List.of(
        Map.of("column", "amount", "value", "0"), Map.of("column", "status", "value", "'new'"))));
  }

  @Test
  public void theRowsKeepTheOrderTheyCameInWhenNothingTellsThemApart() {
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setDefaultConstraints(List.of(
        new SQLDefaultConstraint(CAT, DB, "orders", "status", "'new'", "a", true, false, true),
        new SQLDefaultConstraint(CAT, DB, "orders", "status", "'paid'", "b", true, false, true)));

    assertThat(TableConstraints.section(constraints), is(Map.of("defaults", List.of(
        Map.of("column", "status", "value", "'new'"), Map.of("column", "status", "value", "'paid'")))));
  }

  private static SQLForeignKey foreignKey(
      String column, int sequence, String name, String referencedTable, String referencedColumn) {
    return new SQLForeignKey(DB, referencedTable, referencedColumn, DB, "orders", column, sequence, 0, 0, name,
        "pk", false, false, true);
  }
}
