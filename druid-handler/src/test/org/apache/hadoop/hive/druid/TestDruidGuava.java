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
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.hadoop.hive.druid;

import com.google.common.util.concurrent.Futures;
import org.apache.druid.client.indexing.QueryStatus;
import org.apache.druid.java.util.common.concurrent.ListenableFutures;
import org.apache.druid.server.DruidNode;
import org.junit.Assert;
import org.junit.Test;

public class TestDruidGuava {
  @Test
  public void statusAndAddress() {
    QueryStatus status = new QueryStatus("audit", QueryStatus.Status.RUNNING, 42L);
    Assert.assertTrue(status.toString().contains("id=audit"));
    DruidNode node = new DruidNode("broker", "localhost", false, 8082, null, true, false);
    Assert.assertEquals("localhost:8082", node.getHostAndPort());
  }

  @Test
  public void futureCallbacks() throws Exception {
    Assert.assertEquals(Integer.valueOf(42), ListenableFutures.transformAsync(
        Futures.immediateFuture(41), value -> Futures.immediateFuture(value + 1)).get());
  }
}
