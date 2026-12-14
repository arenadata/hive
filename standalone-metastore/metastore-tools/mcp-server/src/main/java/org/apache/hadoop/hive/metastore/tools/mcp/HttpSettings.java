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
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;

import java.io.IOException;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

/**
 * Settings of the HTTP listener.
 *
 * @param host address to bind to, null or empty binds every address
 * @param port port to listen on, 0 picks a free port
 * @param minThreads threads kept even when idle
 * @param maxThreads upper bound of the threads serving requests
 * @param idleTimeout time an idle thread is kept
 * @param tls the key and the certificate to serve TLS with, null serves plain HTTP
 * @param allowedOrigins the origins a web page may send its requests from; a request from any
 *        other page is refused, and so is a request of a page when there are none
 * @param allowedHosts the host names, with a port or {@code *}, a request may name in its Host
 *        header; any host goes when there are none
 */
public record HttpSettings(String host, int port, int minThreads, int maxThreads, Duration idleTimeout,
    TlsSettings tls, List<String> allowedOrigins, List<String> allowedHosts) {
  // Jetty binds the loopback address for an empty host, and every address for none
  public HttpSettings {
    host = host == null || host.isEmpty() ? null : host;
    allowedOrigins = List.copyOf(allowedOrigins);
    allowedHosts = List.copyOf(allowedHosts);
  }

  /** The listener that answers no web page and any host. */
  public HttpSettings(String host, int port, int minThreads, int maxThreads, Duration idleTimeout, TlsSettings tls) {
    this(host, port, minThreads, maxThreads, idleTimeout, tls, List.of(), List.of());
  }

  /**
   * Reads the settings of the configuration, the {@code hive.metastore.mcp.http.*},
   * {@code hive.metastore.mcp.use.ssl} and {@code hive.metastore.mcp.keystore.*} settings among
   * them.
   *
   * @param conf the configuration
   * @return the settings
   * @throws IOException if the password of the keystore cannot be read
   */
  public static HttpSettings from(Configuration conf) throws IOException {
    boolean tls = MetastoreConf.getBoolVar(conf, ConfVars.MCP_USE_SSL);
    String keystorePath = MetastoreConf.getVar(conf, ConfVars.MCP_KEYSTORE_PATH).trim();
    String keystoreType = MetastoreConf.getVar(conf, ConfVars.MCP_KEYSTORE_TYPE).trim();
    if (tls && keystorePath.isEmpty()) {
      throw new IllegalArgumentException(ConfVars.MCP_KEYSTORE_PATH.getHiveName() + " is not configured");
    }
    return new HttpSettings(
        MetastoreConf.getVar(conf, ConfVars.MCP_HTTP_BIND_HOST).trim(),
        MetastoreConf.getIntVar(conf, ConfVars.MCP_HTTP_PORT),
        MetastoreConf.getIntVar(conf, ConfVars.MCP_HTTP_THREADPOOL_MIN),
        MetastoreConf.getIntVar(conf, ConfVars.MCP_HTTP_THREADPOOL_MAX),
        Duration.ofMillis(MetastoreConf.getLongVar(conf, ConfVars.MCP_HTTP_THREADPOOL_IDLE)),
        tls ? new TlsSettings(keystorePath, MetastoreConf.getPassword(conf, ConfVars.MCP_KEYSTORE_PASSWORD),
            keystoreType) : null,
        list(conf, ConfVars.MCP_HTTP_ALLOWED_ORIGINS),
        list(conf, ConfVars.MCP_HTTP_ALLOWED_HOSTS));
  }

  private static List<String> list(Configuration conf, ConfVars setting) {
    return Arrays.stream(MetastoreConf.getVar(conf, setting).split(","))
        .map(String::trim)
        .filter(value -> !value.isEmpty())
        .toList();
  }
}
