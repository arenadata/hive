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

import jakarta.servlet.http.HttpServletRequest;
import org.apache.hadoop.hive.metastore.IMetaStoreClient;

import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * A server on a mocked Metastore client that records the user of every call.
 */
final class TestServer {
  /** Takes the user of a request from the {@code X-Test-User} header. */
  static final HttpSecurity USER_SECURITY = new HttpSecurity((request, response, chain) -> {
    String user = ((HttpServletRequest) request).getHeader("X-Test-User");
    if (user != null) {
      request.setAttribute(MetadataTools.USER_KEY, user);
    }
    chain.doFilter(request, response);
  }, Map.of());

  static final String VERSION = "1.0-test";

  static final MetastoreDefaults DEFAULTS = new MetastoreDefaults("hive", "__HIVE_DEFAULT_PARTITION__");

  private TestServer() {
  }

  /** The listener on the loopback address; port 0 picks a free one. */
  static HttpSettings loopback(int port, TlsSettings tls) {
    return loopback(port, tls, List.of(), List.of());
  }

  /** The same, answering only to the given origins and hosts. */
  static HttpSettings loopback(int port, TlsSettings tls, List<String> origins, List<String> hosts) {
    return new HttpSettings("127.0.0.1", port, 2, 8, Duration.ofSeconds(30), tls, origins, hosts);
  }

  static MetadataMcpServer create(IMetaStoreClient client, List<String> users) {
    return new MetadataMcpServer(VERSION, (user, operation) -> {
      users.add(user);
      return operation.run(client);
    }, DEFAULTS);
  }
}
