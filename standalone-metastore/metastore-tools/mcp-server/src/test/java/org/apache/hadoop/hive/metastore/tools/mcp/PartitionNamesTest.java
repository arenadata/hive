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

import org.apache.hadoop.hive.metastore.api.FieldSchema;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

/**
 * Tests {@link PartitionNames}.
 */
public class PartitionNamesTest {
  private static final List<FieldSchema> COLUMNS = List.of(
      new FieldSchema("dt", "string", null), new FieldSchema("Country", "string", null));

  @Test
  public void aNameJoinsTheLowerCaseColumnsAndTheValues() {
    assertThat(PartitionNames.of(COLUMNS, List.of("2024-01-01", "RU"), "__HIVE_DEFAULT_PARTITION__"),
        is("dt=2024-01-01/country=RU"));
  }

  @Test
  public void theCharactersTheMetastoreEscapesAreWrittenAsHex() {
    assertThat(PartitionNames.of(COLUMNS, List.of("a%b", "x:y"), "D"),
        is("dt=a%25b/country=x%3Ay"));
    assertThat(PartitionNames.of(COLUMNS, List.of("a/b", "q=r"), "D"),
        is("dt=a%2Fb/country=q%3Dr"));
    assertThat(PartitionNames.of(COLUMNS, List.of("a\"b#c'd", "e*f?g"), "D"),
        is("dt=a%22b%23c%27d/country=e%2Af%3Fg"));
    // The Metastore escapes the opening brace and not the closing one
    assertThat(PartitionNames.of(COLUMNS, List.of("a{b[c]", "d}e\\f"), "D"),
        is("dt=a%7Bb%5Bc%5D/country=d}e%5Cf"));
    assertThat(PartitionNames.of(COLUMNS, List.of("a^b", "c\u007Fd"), "D"),
        is("dt=a%5Eb/country=c%7Fd"));
    assertThat(PartitionNames.of(COLUMNS, List.of("a\nb", "c\td"), "D"),
        is("dt=a%0Ab/country=c%09d"));
  }

  @Test
  public void aSpaceAndLettersOfAnyCaseStayAsTheyAre() {
    assertThat(PartitionNames.of(COLUMNS, List.of("U S=A", "RU"), "D"), is("dt=U S%3DA/country=RU"));
    assertThat(PartitionNames.of(COLUMNS, List.of("\u00e9t\u00e9", "ru"), "D"), is("dt=\u00e9t\u00e9/country=ru"));
  }

  @Test
  public void aNullOrEmptyValueBecomesTheDefaultName() {
    assertThat(PartitionNames.of(COLUMNS, Arrays.asList("2024", null), "__HIVE_DEFAULT_PARTITION__"),
        is("dt=2024/country=__HIVE_DEFAULT_PARTITION__"));
    assertThat(PartitionNames.of(COLUMNS, List.of("", "RU"), "D"), is("dt=D/country=RU"));
  }

  @Test
  public void aValueMissingForAColumnBecomesTheDefaultName() {
    assertThat(PartitionNames.of(COLUMNS, List.of("2024"), "D"), is("dt=2024/country=D"));
  }

  @Test
  public void aColumnOfTheNameIsEscapedToo() {
    assertThat(PartitionNames.of(List.of(new FieldSchema("D/T", "string", null)), List.of("x"), "D"),
        is("d%2Ft=x"));
  }
}
