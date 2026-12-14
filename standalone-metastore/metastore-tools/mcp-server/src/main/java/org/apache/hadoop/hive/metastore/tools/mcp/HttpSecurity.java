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

import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServlet;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;

import java.io.IOException;
import java.util.Locale;
import java.util.Map;

/**
 * What the HTTP transport does with a request before it reaches the MCP endpoint.
 *
 * @param filter run before the requests to the endpoint; it sets the request attribute
 *        {@link MetadataTools#USER_KEY} to the user a call runs for
 * @param servlets published beside the endpoint, by path specification
 */
public record HttpSecurity(Filter filter, Map<String, HttpServlet> servlets) {
  /**
   * Lets every request through without a user.
   *
   * @return the security
   */
  public static HttpSecurity none() {
    return new HttpSecurity((request, response, chain) -> chain.doFilter(request, response), Map.of());
  }

  /**
   * Reads the authentication mode from {@code hive.metastore.mcp.auth} in the configuration.
   *
   * @param conf the configuration
   * @return the security
   * @throws IOException if the authorization server cannot be reached
   */
  public static HttpSecurity from(Configuration conf) throws IOException {
    String mode = MetastoreConf.getVar(conf, ConfVars.MCP_AUTH).trim().toLowerCase(Locale.ROOT);
    switch (mode) {
      case "none" -> {
        return none();
      }
      case "oauth2" -> {
        return OAuth2Security.from(conf);
      }
      default -> throw new IllegalArgumentException(
          ConfVars.MCP_AUTH.getHiveName() + " must be none or oauth2: " + mode);
    }
  }

  /**
   * Authenticates the requests with OAuth 2.0 bearer tokens and publishes the protected resource
   * metadata. The tokens are validated with the settings of
   * {@code hive.metastore.mcp.oauth2.*}; {@code hive.metastore.mcp.oauth2.resource} must name the
   * URL by which the clients reach the endpoint.
   *
   * @param conf the configuration
   * @return the security
   * @throws IOException if the authorization server cannot be reached
   */
  public static HttpSecurity oauth2(Configuration conf) throws IOException {
    return OAuth2Security.from(conf);
  }
}
