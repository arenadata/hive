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

import java.util.BitSet;
import java.util.List;
import java.util.Locale;

/**
 * The names of partitions, the way the Metastore spells them.
 */
final class PartitionNames {
  private PartitionNames() {
  }

  /**
   * The name of a partition, built the way the Metastore builds it when it stores a partition:
   * the names of the partition columns in lower case and the values, joined by {@code =} and
   * {@code /}, with the characters the Metastore escapes written as {@code %XX} and a null or empty
   * value as the default one. Built here and not with the utilities of the Metastore, which need the
   * classes of HDFS.
   */
  static String of(List<FieldSchema> partitionColumns, List<String> values, String emptyValue) {
    StringBuilder name = new StringBuilder();
    for (int i = 0; i < partitionColumns.size(); i++) {
      if (i > 0) {
        name.append('/');
      }
      String value = i < values.size() ? values.get(i) : null;
      name.append(escaped(partitionColumns.get(i).getName().toLowerCase(Locale.ROOT), emptyValue)).append('=')
          .append(escaped(value, emptyValue));
    }
    return name.toString();
  }

  /** The characters the Metastore writes as {@code %XX} in the names of partitions. */
  private static final BitSet ESCAPED = new BitSet(128);

  static {
    ESCAPED.set(0, ' ');
    for (char c : "\"#%'*/:=?\\{[]^".toCharArray()) {
      ESCAPED.set(c);
    }
    ESCAPED.set('\u007F');
  }

  private static String escaped(String value, String emptyValue) {
    if (value == null || value.isEmpty()) {
      return emptyValue;
    }
    StringBuilder escaped = new StringBuilder();
    for (char c : value.toCharArray()) {
      if (c < ESCAPED.size() && ESCAPED.get(c)) {
        escaped.append(String.format("%%%02X", (int) c));
      } else {
        escaped.append(c);
      }
    }
    return escaped.toString();
  }
}
