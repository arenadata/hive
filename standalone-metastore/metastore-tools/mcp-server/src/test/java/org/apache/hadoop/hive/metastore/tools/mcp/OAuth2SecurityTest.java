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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.hive.metastore.IMetaStoreClient;
import org.apache.hadoop.hive.metastore.auth.HttpAuthenticationException;
import org.apache.hadoop.hive.metastore.auth.oauth2.OAuth2Authenticator;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.startsWith;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests the OAuth 2.0 security of the HTTP transport on a real Jetty, with a stubbed token
 * authenticator.
 */
public class OAuth2SecurityTest {
  private static final ObjectMapper JSON = new ObjectMapper();
  private static final String RESOURCE = "https://metastore.example.com/mcp";
  private static final String ISSUER = "https://sso.example.com/realms/hive";
  private static final String WELL_KNOWN = "/.well-known/oauth-protected-resource";
  private static final String METADATA =
      "https://metastore.example.com/.well-known/oauth-protected-resource/mcp";

  private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
  private HttpTransport transport;

  @AfterEach
  public void stopTransport() {
    if (transport != null) {
      transport.close();
    }
  }

  @Test
  public void theMetadataNamesTheResourceAndItsAuthorizationServer() throws Exception {
    start(List.of("metadata:read"));

    HttpResponse<String> response = get(transport.uri().resolve(WELL_KNOWN));

    assertThat(response.statusCode(), is(200));
    assertThat(response.headers().firstValue("Content-Type").orElse(""), startsWith("application/json"));
    JsonNode metadata = JSON.readTree(response.body());
    assertThat(metadata.get("resource").asText(), is(RESOURCE));
    assertThat(metadata.get("authorization_servers").toString(), is("[\"" + ISSUER + "\"]"));
    assertThat(metadata.get("bearer_methods_supported").toString(), is("[\"header\"]"));
    assertThat(metadata.get("scopes_supported").toString(), is("[\"metadata:read\"]"));
    assertThat(metadata.get("resource_name").asText(), is("Hive Metastore"));
  }

  @Test
  public void theMetadataIsAlsoServedBelowTheWellKnownPathOfTheEndpoint() throws Exception {
    start(List.of());

    HttpResponse<String> response = get(transport.uri().resolve(WELL_KNOWN + "/mcp"));

    assertThat(response.statusCode(), is(200));
    JsonNode metadata = JSON.readTree(response.body());
    assertThat(metadata.get("resource").asText(), is(RESOURCE));
    assertThat(metadata.has("scopes_supported"), is(false));
  }

  @Test
  public void aRequestToTheEndpointWithoutATokenIsChallenged() throws Exception {
    start(List.of("metadata:read"));

    HttpResponse<String> response = postToolsList(null);

    assertThat(response.statusCode(), is(401));
    assertThat(challenge(response), is("Bearer resource_metadata=\"" + METADATA
        + "\", scope=\"metadata:read\""));
  }

  @Test
  public void aValidTokenOpensTheEndpoint() throws Exception {
    start(List.of());

    HttpResponse<String> response = postToolsList("Bearer a-token");

    assertThat(response.statusCode(), is(200));
    assertThat(JSON.readTree(response.body()).get("result").has("tools"), is(true));
  }

  @Test
  public void anInvalidTokenIsRejected() throws Exception {
    start((token, required) -> {
      throw new HttpAuthenticationException("Expired JWT", null, 401, "Bearer error=\"invalid_token\"");
    }, List.of());

    HttpResponse<String> response = postToolsList("Bearer a-token");

    assertThat(response.statusCode(), is(401));
    assertThat(challenge(response), is("Bearer error=\"invalid_token\", resource_metadata=\"" + METADATA + "\""));
  }

  @Test
  public void aTokenWithoutTheScopesIsForbidden() throws Exception {
    start((token, required) -> {
      throw new HttpAuthenticationException("Insufficient scopes: [metadata:read]", null, 403,
          "Bearer error=\"insufficient_scope\", scope=\"metadata:read\"");
    }, List.of("metadata:read"));

    HttpResponse<String> response = postToolsList("Bearer a-token");

    assertThat(response.statusCode(), is(403));
    assertThat(challenge(response), is("Bearer error=\"insufficient_scope\", scope=\"metadata:read\", "
        + "resource_metadata=\"" + METADATA + "\""));
  }

  @Test
  public void theResourceMustBeAnHttpUrlWithoutAQuery() {
    for (String resource : List.of("metastore.example.com/mcp", "ftp://metastore.example.com/mcp",
        "https://metastore.example.com/mcp?tenant=a", "https://metastore.example.com/mcp#fragment")) {
      assertThrows(IllegalArgumentException.class, () -> OAuth2Security.create(
          (token, scopes) -> "alice", URI.create(resource), ISSUER, List.of()));
    }
  }

  @Test
  public void theSettingsMustBeComplete() throws Exception {
    Configuration conf = new Configuration(false);
    assertMissing(conf, ConfVars.MCP_OAUTH2_RESOURCE);

    conf.set(ConfVars.MCP_OAUTH2_RESOURCE.getHiveName(), RESOURCE);
    assertMissing(conf, ConfVars.MCP_OAUTH2_ISSUER);

    conf.set(ConfVars.MCP_OAUTH2_ISSUER.getVarname(), ISSUER);
    assertMissing(conf, ConfVars.MCP_OAUTH2_AUDIENCE);
  }

  @Test
  public void theSettingsOfTheCatalogServletAreNotRead() throws Exception {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_OAUTH2_RESOURCE.getVarname(), RESOURCE);
    conf.set(ConfVars.CATALOG_SERVLET_AUTH_OAUTH2_ISSUER.getVarname(), ISSUER);
    conf.set(ConfVars.CATALOG_SERVLET_AUTH_OAUTH2_AUDIENCE.getVarname(), "hive-metastore");

    assertMissing(conf, ConfVars.MCP_OAUTH2_ISSUER);
  }

  @Test
  public void anUnknownValidationMethodIsRejected() throws Exception {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_OAUTH2_RESOURCE.getVarname(), RESOURCE);
    conf.set(ConfVars.MCP_OAUTH2_ISSUER.getVarname(), ISSUER);
    conf.set(ConfVars.MCP_OAUTH2_AUDIENCE.getVarname(), "hive-metastore");
    conf.set(ConfVars.MCP_OAUTH2_VALIDATION_METHOD.getVarname(), "none");

    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> OAuth2Security.from(conf));

    assertThat(failure.getMessage(),
        is("hive.metastore.mcp.oauth2.validation.method must be jwt or introspection: none"));
  }

  @Test
  public void aPrincipalPatternWithoutExactlyOneGroupIsRejected() throws Exception {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_OAUTH2_RESOURCE.getVarname(), RESOURCE);
    conf.set(ConfVars.MCP_OAUTH2_ISSUER.getVarname(), ISSUER);
    conf.set(ConfVars.MCP_OAUTH2_AUDIENCE.getVarname(), "hive-metastore");
    for (String pattern : List.of("(.*)@(.*)", ".*", "[")) {
      conf.set(ConfVars.MCP_OAUTH2_PRINCIPAL_MAPPER_REGEX_PATTERN.getVarname(), pattern);
      IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
          () -> OAuth2Security.from(conf));

      assertThat(failure.getMessage(), containsString(ConfVars.MCP_OAUTH2_PRINCIPAL_MAPPER_REGEX_PATTERN.getHiveName()));
      assertThat(failure.getMessage(), containsString(pattern));
    }
  }

  @Test
  public void aMetastoreWithSASLKeepsTheUsersOfTheTokens() throws Exception {
    Configuration conf = oauth2Metastore(ConfVars.USE_THRIFT_SASL, "true");
    // The settings are then looked up at the authorization server: a closed port answers at once
    conf.set(ConfVars.MCP_OAUTH2_ISSUER.getVarname(), "https://127.0.0.1:1/realms/hive");

    assertThrows(IOException.class, () -> OAuth2Security.from(conf));
  }

  @Test
  public void theUsersOfTheTokensNeedAClientWithoutAUserOfItsOwn() {
    Map<ConfVars, String> settings = Map.of(ConfVars.METASTORE_CLIENT_AUTH_MODE, "PLAIN",
        ConfVars.METASTORE_CLIENT_THRIFT_TRANSPORT_MODE, "http", ConfVars.EXECUTE_SET_UGI, "false");
    for (Map.Entry<ConfVars, String> setting : settings.entrySet()) {
      IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
          () -> OAuth2Security.from(oauth2Metastore(setting.getKey(), setting.getValue())));

      assertThat(failure.getMessage(), containsString(setting.getKey().getHiveName()));
    }
  }

  /** The settings of OAuth 2.0, and one more setting of the client of the Metastore. */
  private static Configuration oauth2Metastore(ConfVars var, String value) {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_OAUTH2_RESOURCE.getVarname(), RESOURCE);
    conf.set(ConfVars.MCP_OAUTH2_ISSUER.getVarname(), ISSUER);
    conf.set(ConfVars.MCP_OAUTH2_AUDIENCE.getVarname(), "hive-metastore");
    conf.set(var.getHiveName(), value);
    return conf;
  }

  private static void assertMissing(Configuration conf, ConfVars missing) throws Exception {
    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> OAuth2Security.from(conf));

    assertThat(failure.getMessage(), is(missing.getHiveName() + " is not configured"));
  }

  private void start(List<String> scopes) throws Exception {
    start((token, required) -> "alice", scopes);
  }

  private void start(OAuth2Authenticator authenticator, List<String> scopes) throws Exception {
    MetadataMcpServer mcp = TestServer.create(Mockito.mock(IMetaStoreClient.class), new ArrayList<>());
    HttpSecurity security = OAuth2Security.create(authenticator, URI.create(RESOURCE), ISSUER, scopes);
    transport = HttpTransport.start(TestServer.loopback(0, null), mcp, security);
  }

  private HttpResponse<String> get(URI uri) throws Exception {
    return http.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10)).GET().build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private HttpResponse<String> postToolsList(String authorization) throws Exception {
    HttpRequest.Builder builder = HttpRequest.newBuilder(transport.uri())
        .timeout(Duration.ofSeconds(10))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(Map.of(
            "jsonrpc", "2.0", "id", 1, "method", "tools/list", "params", Map.of()))));
    if (authorization != null) {
      builder.header("Authorization", authorization);
    }
    return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
  }

  private static String challenge(HttpResponse<String> response) {
    return response.headers().firstValue("WWW-Authenticate").orElse(null);
  }
}
