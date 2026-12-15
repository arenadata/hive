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

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf;
import org.apache.hadoop.hive.metastore.utils.MetaStoreUtils;

import java.util.Locale;

/**
 * What the tools need to know about the Metastore and cannot learn from its client: the catalog of
 * the databases they read, and how the Metastore names a partition value that is null or empty.
 */
public record MetastoreDefaults(String catalog, String emptyPartitionValue) {
  /**
   * Reads the defaults from the configuration of the Metastore client.
   *
   * @param conf the configuration
   * @return the defaults, the catalog in lower case as the Metastore keeps its name
   */
  public static MetastoreDefaults of(Configuration conf) {
    return new MetastoreDefaults(MetaStoreUtils.getDefaultCatalog(conf).trim().toLowerCase(Locale.ROOT),
        MetastoreConf.getVar(conf, MetastoreConf.ConfVars.DEFAULTPARTITIONNAME));
  }
}
