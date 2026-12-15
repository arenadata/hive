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
import org.junit.jupiter.api.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

/**
 * Tests {@link MetastoreDefaults}.
 */
public class MetastoreDefaultsTest {
  @Test
  public void theDefaultsAreTheOnesOfTheMetastore() {
    MetastoreDefaults defaults = MetastoreDefaults.of(new Configuration());

    assertThat(defaults.catalog(), is("hive"));
    assertThat(defaults.emptyPartitionValue(), is("__HIVE_DEFAULT_PARTITION__"));
  }

  @Test
  public void theSettingsOfTheConfigurationWin() {
    Configuration conf = new Configuration();
    MetastoreConf.setVar(conf, MetastoreConf.ConfVars.CATALOG_DEFAULT, "main");
    MetastoreConf.setVar(conf, MetastoreConf.ConfVars.DEFAULTPARTITIONNAME, "unknown");

    MetastoreDefaults defaults = MetastoreDefaults.of(conf);

    assertThat(defaults.catalog(), is("main"));
    assertThat(defaults.emptyPartitionValue(), is("unknown"));
  }

  @Test
  public void theDefaultCatalogIsTakenInLowerCase() {
    Configuration conf = new Configuration();
    MetastoreConf.setVar(conf, MetastoreConf.ConfVars.CATALOG_DEFAULT, " Main ");

    // The Metastore finds a catalog under its name in lower case only
    assertThat(MetastoreDefaults.of(conf).catalog(), is("main"));
  }
}
