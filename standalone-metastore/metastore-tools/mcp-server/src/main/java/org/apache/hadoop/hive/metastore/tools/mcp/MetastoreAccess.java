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

import java.util.Map;

/**
 * Runs Metastore calls on behalf of a user.
 */
@FunctionalInterface
public interface MetastoreAccess {
  /**
   * Runs one call under the identity of a user.
   *
   * @param user the short name of the user the call is made for
   * @param operation the call
   * @return the answer of the Metastore
   * @throws Exception if the Metastore rejects or fails the call
   */
  Map<String, Object> read(String user, MetastoreOperation operation) throws Exception;
}
