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

import io.modelcontextprotocol.modern.server.transport.HttpServletMcpTransport;
import io.modelcontextprotocol.server.transport.HttpServletStatelessServerTransport;
import io.modelcontextprotocol.server.transport.ServerHttpHeaderValidator;
import jakarta.servlet.Servlet;
import jakarta.servlet.ServletConfig;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;

/**
 * Serves the requests of both protocol eras on one endpoint.
 */
final class DualEraServlet extends HttpServlet {
  // Only the protocol versions without an initialize handshake send this header.
  private static final String METHOD_HEADER = "Mcp-Method";

  private final HttpServlet modern;
  private final HttpServlet legacy;

  private DualEraServlet(HttpServlet modern, HttpServlet legacy) {
    this.modern = modern;
    this.legacy = legacy;
  }

  static DualEraServlet of(MetadataMcpServer mcp, String endpoint, ServerHttpHeaderValidator headerValidator) {
    HttpServlet modern = HttpServletMcpTransport.builder(mcp.modern())
        .jsonMapper(mcp.jsonMapper())
        .endpoint(endpoint)
        .contextExtractor(mcp::transportContext)
        .httpHeaderValidator(headerValidator)
        .build();
    HttpServletStatelessServerTransport legacy = HttpServletStatelessServerTransport.builder()
        .jsonMapper(mcp.jsonMapper())
        .messageEndpoint(endpoint)
        .contextExtractor(mcp::transportContext)
        .httpHeaderValidator(headerValidator)
        .build();
    legacy.setMcpHandler(mcp.legacy());
    return new DualEraServlet(modern, legacy);
  }

  @Override
  public void init(ServletConfig config) throws ServletException {
    modern.init(config);
    legacy.init(config);
  }

  @Override
  protected void service(HttpServletRequest request, HttpServletResponse response)
      throws ServletException, IOException {
    ((Servlet) (request.getHeader(METHOD_HEADER) != null ? modern : legacy)).service(request, response);
  }

  @Override
  public void destroy() {
    modern.destroy();
    legacy.destroy();
  }
}
