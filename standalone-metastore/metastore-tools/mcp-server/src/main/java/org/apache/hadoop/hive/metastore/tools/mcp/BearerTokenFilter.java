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
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.hadoop.hive.metastore.auth.HttpAuthenticationException;
import org.apache.hadoop.hive.metastore.auth.oauth2.OAuth2Authenticator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.List;

/**
 * Answers the requests to the MCP endpoint with a challenge unless they carry a bearer token
 * that the token authenticator accepts. A valid token names the user of the request.
 */
final class BearerTokenFilter implements Filter {
  private static final Logger LOG = LoggerFactory.getLogger(BearerTokenFilter.class);

  private static final String AUTHORIZATION = "Authorization";
  private static final String BEARER = "Bearer";
  private static final String WWW_AUTHENTICATE = "WWW-Authenticate";

  private final OAuth2Authenticator authenticator;
  private final String metadataParameter;
  private final String unauthenticatedChallenge;
  private final List<String> requiredScopes;

  BearerTokenFilter(OAuth2Authenticator authenticator, String metadataUri, List<String> requiredScopes) {
    this.authenticator = authenticator;
    this.requiredScopes = List.copyOf(requiredScopes);
    this.metadataParameter = "resource_metadata=\"" + metadataUri + "\"";
    this.unauthenticatedChallenge = requiredScopes.isEmpty()
        ? BEARER + " " + metadataParameter
        : BEARER + " " + metadataParameter + ", scope=\"" + String.join(" ", requiredScopes) + "\"";
  }

  @Override
  public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
      throws IOException, ServletException {
    HttpServletRequest httpRequest = (HttpServletRequest) request;
    HttpServletResponse httpResponse = (HttpServletResponse) response;
    String token = bearerToken(httpRequest.getHeader(AUTHORIZATION));
    if (token == null) {
      // RFC 6750 keeps the challenge free of an error code when the request carries no credentials.
      httpResponse.setHeader(WWW_AUTHENTICATE, unauthenticatedChallenge);
      httpResponse.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
      return;
    }
    try {
      String user = authenticator.resolveUserName(token, requiredScopes);
      if (user == null || user.isBlank()) {
        // A token that names no user cannot be authenticated
        throw new HttpAuthenticationException("The token names no user", null,
            HttpServletResponse.SC_UNAUTHORIZED, "Bearer error=\"invalid_token\"");
      }
      httpRequest.setAttribute(MetadataTools.USER_KEY, user);
      chain.doFilter(request, response);
    } catch (HttpAuthenticationException e) {
      LOG.info("Rejected a request to {}: {}", httpRequest.getRequestURI(), e.getMessage());
      reject(httpResponse, e);
    }
  }

  private void reject(HttpServletResponse response, HttpAuthenticationException failure) throws IOException {
    response.setStatus(failure.getStatusCode());
    if (failure.getStatusCode() != HttpServletResponse.SC_INTERNAL_SERVER_ERROR) {
      response.setHeader(WWW_AUTHENTICATE, challenge(failure));
    }
    response.setContentType("text/plain; charset=utf-8");
    response.getWriter().printf("Authentication error: %s", failure.getMessage());
  }

  private String challenge(HttpAuthenticationException failure) {
    // A failure that carries no challenge of its own is reported as an invalid token.
    return failure.getWwwAuthenticateHeader().orElse(BEARER + " error=\"invalid_token\"")
        + ", " + metadataParameter;
  }

  private static String bearerToken(String authorization) {
    if (authorization == null || authorization.length() <= BEARER.length()
        || !authorization.regionMatches(true, 0, BEARER, 0, BEARER.length())
        || !Character.isWhitespace(authorization.charAt(BEARER.length()))) {
      return null;
    }
    String token = authorization.substring(BEARER.length()).trim();
    return token.isEmpty() ? null : token;
  }
}
