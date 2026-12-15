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
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.ClientScopeRepresentation;
import org.keycloak.representations.idm.ProtocolMapperRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.mockito.Mockito;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.DockerImageName;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.when;

/**
 * Tests the OAuth 2.0 security against a Keycloak started in a container. The test is skipped
 * when Docker is not available.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
public class OAuth2KeycloakTest {
  private static final ObjectMapper JSON = new ObjectMapper();
  private static final String REALM = "hive";
  private static final String AUDIENCE = "hive-metastore";
  private static final String RESOURCE_SERVER_ID = "hive-metastore";
  private static final String RESOURCE_SERVER_SECRET = "hive-metastore-secret";
  private static final String CLIENT_ID = "mcp-client";
  private static final String CLIENT_SECRET = "mcp-client-secret";
  private static final String OTHER_CLIENT_ID = "other-client";
  private static final String OTHER_CLIENT_SECRET = "other-client-secret";
  private static final String SCOPE = "mcp";
  private static final String METADATA_PATH = "/.well-known/oauth-protected-resource/mcp";
  private static final String LIST_DATABASES = "{\"catalog\":\"hive\",\"databases\":[\"default\"],\"truncated\":false}";

  private final IMetaStoreClient client = Mockito.mock(IMetaStoreClient.class);
  private final List<String> users = new ArrayList<>();
  private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

  private GenericContainer<?> container;
  private String issuer;
  private String tokenEndpoint;
  private String resource;
  private HttpTransport transport;

  @BeforeAll
  public void startAuthorizationServer() {
    Assumptions.assumeTrue(DockerClientFactory.instance().isDockerAvailable(), "Docker is not available");
    container = new GenericContainer<>(DockerImageName.parse("quay.io/keycloak/keycloak:26.3.4"))
        .withEnv("KEYCLOAK_ADMIN", "admin")
        .withEnv("KEYCLOAK_ADMIN_PASSWORD", "admin")
        .withCommand("start-dev")
        .withExposedPorts(8080)
        .withStartupTimeout(Duration.ofMinutes(5));
    container.start();
    String base = "http://%s:%d".formatted(container.getHost(), container.getMappedPort(8080));
    issuer = base + "/realms/" + REALM;
    tokenEndpoint = issuer + "/protocol/openid-connect/token";
    try (Keycloak admin = Keycloak.getInstance(base, "master", "admin", "admin", "admin-cli")) {
      RealmRepresentation realm = new RealmRepresentation();
      realm.setRealm(REALM);
      realm.setEnabled(true);
      admin.realms().create(realm);
      RealmResource hive = admin.realm(REALM);

      ClientScopeRepresentation scope = new ClientScopeRepresentation();
      scope.setName(SCOPE);
      scope.setProtocol("openid-connect");
      hive.clientScopes().create(scope);

      hive.clients().create(client(RESOURCE_SERVER_ID, RESOURCE_SERVER_SECRET, false));
      hive.clients().create(client(CLIENT_ID, CLIENT_SECRET, true));
      hive.clients().create(client(OTHER_CLIENT_ID, OTHER_CLIENT_SECRET, false));
    }
  }

  @AfterAll
  public void stopAuthorizationServer() {
    stopTransport();
    if (container != null) {
      container.stop();
    }
  }

  @Test
  public void theMetadataPointsAtTheAuthorizationServer() throws Exception {
    startTransport("jwt");

    HttpResponse<String> response = get(transport.uri().resolve(METADATA_PATH));

    assertThat(response.statusCode(), is(200));
    JsonNode metadata = JSON.readTree(response.body());
    assertThat(metadata.get("resource").asText(), is(resource));
    assertThat(metadata.get("authorization_servers").toString(), is("[\"" + issuer + "\"]"));
    assertThat(metadata.get("scopes_supported").toString(), is("[\"" + SCOPE + "\"]"));
  }

  @Test
  public void aRequestWithoutATokenIsChallenged() throws Exception {
    startTransport("jwt");

    HttpResponse<String> response = call("list_databases", null, false);

    assertThat(response.statusCode(), is(401));
    assertThat(challenge(response), is("Bearer resource_metadata=\"" + metadataUri() + "\", scope=\"" + SCOPE + "\""));
  }

  @Test
  public void aTokenOpensTheEndpointForTheUserOfTheToken() throws Exception {
    startTransport("jwt");
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default"));

    HttpResponse<String> response = call("list_databases", token(CLIENT_ID, CLIENT_SECRET, SCOPE), false);

    assertThat(response.statusCode(), is(200));
    assertThat(text(response), is(LIST_DATABASES));
    assertThat(users, is(List.of("alice")));
  }

  @Test
  public void aStatelessRequestWithATokenIsAnswered() throws Exception {
    startTransport("jwt");
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default"));

    HttpResponse<String> response = call("list_databases", token(CLIENT_ID, CLIENT_SECRET, SCOPE), true);

    assertThat(response.statusCode(), is(200));
    assertThat(text(response), is(LIST_DATABASES));
    assertThat(users, is(List.of("alice")));
  }

  @Test
  public void aGarbageTokenIsRejected() throws Exception {
    startTransport("jwt");

    HttpResponse<String> response = call("list_databases", "Bearer not-a-jwt", false);

    assertThat(response.statusCode(), is(401));
    assertThat(challenge(response), is("Bearer error=\"invalid_token\", error_description=\"Invalid access token\", "
        + "resource_metadata=\"" + metadataUri() + "\""));
  }

  @Test
  public void aTokenOfAnotherAudienceIsRejected() throws Exception {
    startTransport("jwt");

    HttpResponse<String> response = call("list_databases", token(OTHER_CLIENT_ID, OTHER_CLIENT_SECRET, SCOPE), false);

    assertThat(response.statusCode(), is(401));
    assertThat(challenge(response), containsString("error=\"invalid_token\""));
  }

  @Test
  public void aTokenWithoutTheScopeIsForbidden() throws Exception {
    startTransport("jwt");

    HttpResponse<String> response = call("list_databases", token(CLIENT_ID, CLIENT_SECRET, null), false);

    assertThat(response.statusCode(), is(403));
    assertThat(challenge(response), is("Bearer error=\"insufficient_scope\", error_description=\"Insufficient scope\", "
        + "scope=\"" + SCOPE + "\", resource_metadata=\"" + metadataUri() + "\""));
  }

  @Test
  public void introspectionValidatesTheTokenAsWell() throws Exception {
    startTransport("introspection");
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default"));

    HttpResponse<String> response = call("list_databases", token(CLIENT_ID, CLIENT_SECRET, SCOPE), false);

    assertThat(response.statusCode(), is(200));
    assertThat(text(response), is(LIST_DATABASES));
    assertThat(users, is(List.of("alice")));
  }

  @Test
  public void theServerStartsForAMetastoreWithSASL() throws Exception {
    // Its users are served with delegation tokens, which need a Metastore with Kerberos that no test has here
    startTransport("jwt", ConfVars.USE_THRIFT_SASL.getVarname(), "true");
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default"));

    HttpResponse<String> response = call("list_databases", token(CLIENT_ID, CLIENT_SECRET, SCOPE), false);

    assertThat(response.statusCode(), is(200));
    assertThat(text(response), is(LIST_DATABASES));
    assertThat(users, is(List.of("alice")));
  }

  private static ClientRepresentation client(String clientId, String secret, boolean forTheAudience) {
    ClientRepresentation client = new ClientRepresentation();
    client.setClientId(clientId);
    client.setSecret(secret);
    client.setEnabled(true);
    client.setProtocol("openid-connect");
    client.setPublicClient(false);
    client.setServiceAccountsEnabled(true);
    client.setOptionalClientScopes(List.of(SCOPE));
    client.setAttributes(Map.of("access.token.header.type.rfc9068", "true"));
    List<ProtocolMapperRepresentation> mappers = new ArrayList<>();
    if (forTheAudience) {
      mappers.add(mapper("audience", "oidc-audience-mapper",
          Map.of("included.custom.audience", AUDIENCE, "access.token.claim", "true")));
      mappers.add(mapper("email", "oidc-hardcoded-claim-mapper",
          Map.of("claim.name", "email", "claim.value", "alice@example.com", "jsonType.label", "String",
              "access.token.claim", "true")));
    }
    client.setProtocolMappers(mappers);
    return client;
  }

  private static ProtocolMapperRepresentation mapper(String name, String type, Map<String, String> config) {
    ProtocolMapperRepresentation mapper = new ProtocolMapperRepresentation();
    mapper.setName(name);
    mapper.setProtocol("openid-connect");
    mapper.setProtocolMapper(type);
    mapper.setConfig(config);
    return mapper;
  }

  private void startTransport(String validationMethod, String... settings) {
    stopTransport();
    users.clear();
    int port = freePort();
    resource = "http://127.0.0.1:" + port + HttpTransport.ENDPOINT;
    Configuration conf = new Configuration();
    conf.set(ConfVars.MCP_OAUTH2_ISSUER.getVarname(), issuer);
    conf.set(ConfVars.MCP_OAUTH2_AUDIENCE.getVarname(), AUDIENCE);
    conf.set(ConfVars.MCP_OAUTH2_VALIDATION_METHOD.getVarname(), validationMethod);
    conf.set(ConfVars.MCP_OAUTH2_CLIENT_ID.getVarname(), RESOURCE_SERVER_ID);
    conf.set(ConfVars.MCP_OAUTH2_CLIENT_SECRET.getVarname(), RESOURCE_SERVER_SECRET);
    conf.set(ConfVars.MCP_OAUTH2_PRINCIPAL_MAPPER_REGEX_FIELD.getVarname(), "email");
    conf.set(ConfVars.MCP_OAUTH2_PRINCIPAL_MAPPER_REGEX_PATTERN.getVarname(), "(.*)@example.com");
    conf.set(ConfVars.MCP_OAUTH2_RESOURCE.getVarname(), resource);
    conf.set(ConfVars.MCP_OAUTH2_SCOPE.getVarname(), SCOPE);
    // The name and the value of each further setting of the configuration
    for (int i = 0; i < settings.length; i += 2) {
      conf.set(settings[i], settings[i + 1]);
    }
    try {
      transport = HttpTransport.start(TestServer.loopback(port, null),
          TestServer.create(client, users), HttpSecurity.oauth2(conf));
    } catch (Exception e) {
      throw new IllegalStateException("Unable to start the transport", e);
    }
  }

  private void stopTransport() {
    if (transport != null) {
      transport.close();
      transport = null;
    }
  }

  private String token(String clientId, String clientSecret, String scope) throws Exception {
    String form = "grant_type=client_credentials"
            + "&client_id=" + URLEncoder.encode(clientId, StandardCharsets.UTF_8)
            + "&client_secret=" + URLEncoder.encode(clientSecret, StandardCharsets.UTF_8)
            + (scope == null ? "" : "&scope=" + URLEncoder.encode(scope, StandardCharsets.UTF_8));
    HttpRequest request = HttpRequest.newBuilder(URI.create(tokenEndpoint))
        .timeout(Duration.ofSeconds(10))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString(form))
        .build();
    JsonNode answer = JSON.readTree(http.send(request, HttpResponse.BodyHandlers.ofString()).body());
    return "Bearer " + answer.get("access_token").asText();
  }

  private HttpResponse<String> call(String tool, String authorization, boolean stateless)
      throws Exception {
    Map<String, Object> params = new LinkedHashMap<>();
    params.put("name", tool);
    params.put("arguments", Map.of());
    HttpRequest.Builder builder = HttpRequest.newBuilder(transport.uri())
        .timeout(Duration.ofSeconds(10))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream");
    if (stateless) {
      params.put("_meta", Map.of(
          MetadataMcpServer.PROTOCOL_VERSION_KEY, "2026-07-28",
          "io.modelcontextprotocol/clientCapabilities", Map.of(),
          "io.modelcontextprotocol/clientInfo", Map.of("name", "test-client", "version", "1.0")));
      builder.header("MCP-Protocol-Version", "2026-07-28");
      builder.header("Mcp-Method", "tools/call");
      builder.header("Mcp-Name", tool);
    }
    if (authorization != null) {
      builder.header("Authorization", authorization);
    }
    return http.send(builder.POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(Map.of(
        "jsonrpc", "2.0", "id", 1, "method", "tools/call", "params", params)))).build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private HttpResponse<String> get(URI uri) throws Exception {
    return http.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10)).GET().build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static String text(HttpResponse<String> response) throws Exception {
    return JSON.readTree(response.body()).get("result").get("content").get(0).get("text").asText();
  }

  private static String challenge(HttpResponse<String> response) {
    return response.headers().firstValue("WWW-Authenticate").orElse(null);
  }

  private String metadataUri() {
    return "http://127.0.0.1:" + transport.port() + METADATA_PATH;
  }

  private static int freePort() {
    try (ServerSocket socket = new ServerSocket(0)) {
      return socket.getLocalPort();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
