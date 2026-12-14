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

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.hadoop.hive.metastore.auth.HttpAuthenticationException;
import org.apache.hadoop.hive.metastore.auth.oauth2.OAuth2Authenticator;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.Writer;
import java.util.ArrayList;
import java.util.List;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests the bearer token filter with a stubbed token authenticator.
 */
public class BearerTokenFilterTest {
  private static final String METADATA =
      "https://metastore.example.com/.well-known/oauth-protected-resource/mcp";
  private static final String METADATA_PARAMETER = "resource_metadata=\"" + METADATA + "\"";
  private static final List<String> NO_SCOPES = List.of();

  private final HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
  private final HttpServletResponse response = Mockito.mock(HttpServletResponse.class);
  private final FilterChain chain = Mockito.mock(FilterChain.class);

  public BearerTokenFilterTest() throws IOException {
    when(response.getWriter()).thenReturn(new PrintWriter(Writer.nullWriter()));
  }
  private final List<String> tokens = new ArrayList<>();
  private final List<List<String>> scopes = new ArrayList<>();

  @Test
  public void aRequestWithoutATokenIsChallenged() throws Exception {
    filter((token, required) -> "alice", NO_SCOPES).doFilter(request, response, chain);

    verify(response).setStatus(401);
    verify(response).setHeader("WWW-Authenticate", "Bearer " + METADATA_PARAMETER);
    verify(chain, never()).doFilter(any(), any());
  }

  @Test
  public void anEmptyBearerTokenIsChallenged() throws Exception {
    when(request.getHeader("Authorization")).thenReturn("Bearer ");

    filter((token, required) -> "alice", NO_SCOPES).doFilter(request, response, chain);

    verify(response).setStatus(401);
    verify(chain, never()).doFilter(any(), any());
  }

  @Test
  public void aRequestWithAnotherSchemeIsChallenged() throws Exception {
    when(request.getHeader("Authorization")).thenReturn("Basic YWxpY2U6c2VjcmV0");

    filter((token, required) -> "alice", NO_SCOPES).doFilter(request, response, chain);

    verify(response).setStatus(401);
    verify(response).setHeader("WWW-Authenticate", "Bearer " + METADATA_PARAMETER);
    verify(chain, never()).doFilter(any(), any());
  }

  @Test
  public void theChallengeNamesTheRequiredScopes() throws Exception {
    filter((token, required) -> "alice", List.of("metadata:read", "tools:call"))
        .doFilter(request, response, chain);

    verify(response).setHeader("WWW-Authenticate",
        "Bearer " + METADATA_PARAMETER + ", scope=\"metadata:read tools:call\"");
  }

  @Test
  public void aValidTokenNamesTheUserOfTheRequest() throws Exception {
    when(request.getHeader("Authorization")).thenReturn("Bearer a-token");

    filter(this::alice, List.of("metadata:read")).doFilter(request, response, chain);

    assertThat(tokens, is(List.of("a-token")));
    assertThat(scopes, is(List.of(List.of("metadata:read"))));
    verify(request).setAttribute(MetadataTools.USER_KEY, "alice");
    verify(chain).doFilter(request, response);
  }

  @Test
  public void anInvalidTokenIsRejected() throws Exception {
    when(request.getHeader("Authorization")).thenReturn("Bearer a-token");

    filter((token, required) -> {
      throw new HttpAuthenticationException("Expired JWT", null, 401, "Bearer error=\"invalid_token\"");
    }, NO_SCOPES).doFilter(request, response, chain);

    verify(response).setStatus(401);
    verify(response).setHeader("WWW-Authenticate", "Bearer error=\"invalid_token\", " + METADATA_PARAMETER);
    verify(chain, never()).doFilter(any(), any());
  }

  @Test
  public void aTokenThatNamesNoUserIsRejected() throws Exception {
    when(request.getHeader("Authorization")).thenReturn("Bearer a-token");

    filter((token, required) -> " ", NO_SCOPES).doFilter(request, response, chain);

    verify(response).setStatus(401);
    verify(response).setHeader("WWW-Authenticate", "Bearer error=\"invalid_token\", " + METADATA_PARAMETER);
    verify(chain, never()).doFilter(any(), any());
  }

  @Test
  public void aTokenWithoutTheScopesIsForbidden() throws Exception {
    when(request.getHeader("Authorization")).thenReturn("Bearer a-token");

    filter((token, required) -> {
      throw new HttpAuthenticationException("Insufficient scopes: [metadata:read]", null, 403,
          "Bearer error=\"insufficient_scope\", scope=\"metadata:read\"");
    }, List.of("metadata:read")).doFilter(request, response, chain);

    verify(response).setStatus(403);
    verify(response).setHeader("WWW-Authenticate", "Bearer error=\"insufficient_scope\", "
        + "scope=\"metadata:read\", " + METADATA_PARAMETER);
  }

  @Test
  public void aFailureWithoutAChallengeKeepsItsStatus() throws Exception {
    when(request.getHeader("Authorization")).thenReturn("Bearer a-token");

    filter((token, required) -> {
      throw new HttpAuthenticationException("The authorization server is unavailable", null, 500);
    }, NO_SCOPES).doFilter(request, response, chain);

    verify(response).setStatus(500);
    verify(response, never()).setHeader(eq("WWW-Authenticate"), any());
    verify(chain, never()).doFilter(any(), any());
  }

  private BearerTokenFilter filter(OAuth2Authenticator authenticator, List<String> requiredScopes) {
    return new BearerTokenFilter(authenticator, METADATA, requiredScopes);
  }

  private String alice(String token, List<String> requiredScopes) {
    tokens.add(token);
    scopes.add(requiredScopes);
    return "alice";
  }
}
