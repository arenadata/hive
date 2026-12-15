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
import io.modelcontextprotocol.modern.McpSchema;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.hadoop.hive.metastore.IMetaStoreClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.when;

/**
 * Tests the HTTP transport end to end on a real Jetty, with the requests written out as the
 * clients of each protocol era send them.
 */
public class HttpTransportTest {
  private static final ObjectMapper JSON = new ObjectMapper();
  private static final String MODERN_VERSION = McpSchema.LATEST_PROTOCOL_VERSION;
  private static final Map<String, String> NO_HEADERS = Map.of();

  private final IMetaStoreClient client = Mockito.mock(IMetaStoreClient.class);
  private final List<String> users = new ArrayList<>();
  private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
  private HttpTransport transport;

  @BeforeEach
  public void startTransport() throws Exception {
    transport = HttpTransport.start(TestServer.loopback(0, null),
        TestServer.create(client, users), TestServer.USER_SECURITY);
  }

  @AfterEach
  public void stopTransport() {
    transport.close();
  }

  @Test
  public void initializeDescribesTheServer() throws Exception {
    HttpResponse<String> response = legacy("initialize", Map.of(
        "protocolVersion", "2025-11-25", "capabilities", Map.of(),
        "clientInfo", Map.of("name", "test-client", "version", "1.0")), null);

    assertThat(response.statusCode(), is(200));
    JsonNode result = JSON.readTree(response.body()).get("result");
    assertThat(result.get("protocolVersion").asText(), is("2025-11-25"));
    assertThat(result.get("serverInfo").get("name").asText(), is("hive-metastore"));
    assertThat(result.get("serverInfo").get("version").asText(), is(TestServer.VERSION));
    assertThat(result.get("capabilities").has("tools"), is(true));
  }

  @Test
  public void toolsListNamesTheMetadataTools() throws Exception {
    HttpResponse<String> response = legacy("tools/list", Map.of(), null);

    assertThat(response.statusCode(), is(200));
    assertThat(toolNames(JSON.readTree(response.body()).get("result")), containsInAnyOrder(
        "list_databases", "list_catalogs", "list_tables", "describe_table", "describe_tables", "search_columns",
        "list_partitions", "get_partition_statistics", "get_table_statistics",
        "describe_database", "list_functions", "list_stored_procedures", "get_stored_procedure"));
  }

  @Test
  public void toolsCallAnswersForTheUserOfTheRequest() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default", "sales"));

    HttpResponse<String> response = legacy("tools/call",
        Map.of("name", "list_databases", "arguments", Map.of()), "alice");

    assertThat(response.statusCode(), is(200));
    JsonNode result = JSON.readTree(response.body()).get("result");
    assertThat(result.get("isError").asBoolean(), is(false));
    assertThat(result.get("content").get(0).get("text").asText(),
        is("{\"catalog\":\"hive\",\"databases\":[\"default\",\"sales\"],\"truncated\":false}"));
    assertThat(users, is(List.of("alice")));
  }

  @Test
  public void toolsCallRunsWithoutAUser() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default"));

    HttpResponse<String> response = legacy("tools/call",
        Map.of("name", "list_databases", "arguments", Map.of()), null);

    assertThat(response.statusCode(), is(200));
    assertThat(JSON.readTree(response.body()).get("result").get("isError").asBoolean(), is(false));
    assertThat(users, is(Collections.singletonList(null)));
  }

  @Test
  public void aFailingToolAnswersWithAnErrorResult() throws Exception {
    HttpResponse<String> response = legacy("tools/call", Map.of("name", "describe_table",
        "arguments", Map.of("database", "sales")), null);

    assertThat(response.statusCode(), is(200));
    assertThat(failureText(response), is("Tool (describe_table) input validation failed: "
        + "Validation failed: JSON schema validation errors: [: required property 'table' not found]"));
  }

  @Test
  public void theStatelessToolsCallReportsABadArgumentAsAnErrorResult() throws Exception {
    HttpResponse<String> response = modern(McpSchema.METHOD_TOOLS_CALL, "describe_table",
        Map.of("name", "describe_table", "arguments", Map.of("database", "sales")), null);

    assertThat(response.statusCode(), is(200));
    assertThat(failureText(response), is("Invalid arguments: "
        + "Validation failed: JSON schema validation errors: [: required property 'table' not found]"));
  }

  @Test
  public void serverDiscoverNamesTheServer() throws Exception {
    HttpResponse<String> response = modern(McpSchema.METHOD_SERVER_DISCOVER, null, Map.of(), null);

    assertThat(response.statusCode(), is(200));
    JsonNode result = JSON.readTree(response.body()).get("result");
    assertThat(result.get("supportedVersions").toString(), is("[\"" + MODERN_VERSION + "\"]"));
    assertThat(result.get("capabilities").has("tools"), is(true));
  }

  @Test
  public void theStatelessToolsListNamesTheMetadataTools() throws Exception {
    HttpResponse<String> response = modern(McpSchema.METHOD_TOOLS_LIST, null, Map.of(), null);

    assertThat(response.statusCode(), is(200));
    assertThat(toolNames(JSON.readTree(response.body()).get("result")), containsInAnyOrder(
        "list_databases", "list_catalogs", "list_tables", "describe_table", "describe_tables", "search_columns",
        "list_partitions", "get_partition_statistics", "get_table_statistics",
        "describe_database", "list_functions", "list_stored_procedures", "get_stored_procedure"));
  }

  @Test
  public void theStatelessToolsCallAnswersForTheUserOfTheRequest() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default", "sales"));

    HttpResponse<String> response = modern(McpSchema.METHOD_TOOLS_CALL, "list_databases",
        Map.of("name", "list_databases", "arguments", Map.of()), "bob");

    JsonNode result = JSON.readTree(response.body()).get("result");
    assertThat(result.get("isError").asBoolean(), is(false));
    assertThat(result.get("content").get(0).get("text").asText(),
        is("{\"catalog\":\"hive\",\"databases\":[\"default\",\"sales\"],\"truncated\":false}"));
    assertThat(users, is(List.of("bob")));
  }

  @Test
  public void aStatelessRequestWithAMismatchedHeaderIsRejected() throws Exception {
    Map<String, String> headers = modernHeaders(McpSchema.METHOD_TOOLS_CALL, "list_databases");

    HttpResponse<String> response = post("/mcp", statelessRequest(McpSchema.METHOD_TOOLS_LIST, Map.of()),
        null, headers);

    assertThat(response.statusCode(), is(400));
    assertThat(JSON.readTree(response.body()).get("error").get("message").asText(),
        is("Mcp-Method header does not match request method"));
  }

  @Test
  public void aGetToTheEndpointIsNotAllowed() throws Exception {
    HttpResponse<String> response = http.send(HttpRequest.newBuilder(transport.uri())
        .timeout(Duration.ofSeconds(10)).GET().build(), HttpResponse.BodyHandlers.ofString());

    assertThat(response.statusCode(), is(405));
  }

  @Test
  public void aRequestOutsideTheEndpointIsNotServed() throws Exception {
    assertThat(get(transport.uri().resolve("/other")).statusCode(), is(404));
    assertThat(post("/other", statelessRequest(McpSchema.METHOD_TOOLS_LIST, Map.of()), null,
        modernHeaders(McpSchema.METHOD_TOOLS_LIST, null)).statusCode(), is(405));
  }

  @Test
  public void aRequestOfAWebPageIsRefused() throws Exception {
    // A web page names itself in the Origin header of every request it makes
    assertThat(modernWithOrigin("https://evil.example").statusCode(), is(403));
    assertThat(legacy("tools/list", Map.of(), null, Map.of("Origin", "https://evil.example")).statusCode(), is(403));
    assertThat(legacy("tools/list", Map.of(), null).statusCode(), is(200));
  }

  @Test
  public void aRequestOfAnAllowedOriginIsServed() throws Exception {
    restart(TestServer.loopback(0, null, List.of("https://ui.example.com"), List.of()));

    assertThat(modernWithOrigin("https://ui.example.com").statusCode(), is(200));
    assertThat(modernWithOrigin("https://evil.example").statusCode(), is(403));
    assertThat(legacy("tools/list", Map.of(), null, Map.of("Origin", "https://ui.example.com")).statusCode(), is(200));
    assertThat(legacy("tools/list", Map.of(), null, Map.of("Origin", "https://evil.example")).statusCode(), is(403));
  }

  @Test
  public void aRequestNamingAnotherHostIsRefused() throws Exception {
    restart(TestServer.loopback(0, null, List.of(), List.of("127.0.0.1:*")));

    // The name in the Host header is what a rebound DNS name brings along
    assertThat(rawStatus("evil.example:15000", legacyRequest("tools/list", Map.of()), NO_HEADERS), is("421"));
    assertThat(rawStatus("evil.example:15000", statelessRequest(McpSchema.METHOD_TOOLS_LIST, Map.of()),
        modernHeaders(McpSchema.METHOD_TOOLS_LIST, null)), is("421"));
    assertThat(rawStatus("127.0.0.1:" + transport.port(), legacyRequest("tools/list", Map.of()), NO_HEADERS),
        is("200"));
    assertThat(rawStatus("127.0.0.1:" + transport.port(), statelessRequest(McpSchema.METHOD_TOOLS_LIST, Map.of()),
        modernHeaders(McpSchema.METHOD_TOOLS_LIST, null)), is("200"));
  }

  @Test
  public void aHostWithAnyPortIsAnsweredWithAndWithoutAPort() throws Exception {
    // A request that goes through a reverse proxy on the default port names the host without one
    restart(TestServer.loopback(0, null, List.of(), List.of("localhost:*")));

    assertThat(rawStatus("localhost", legacyRequest("tools/list", Map.of()), NO_HEADERS), is("200"));
    assertThat(rawStatus("localhost:" + transport.port(), legacyRequest("tools/list", Map.of()), NO_HEADERS),
        is("200"));
  }

  @Test
  public void theUriPointsAtTheEndpointOnTheBoundPort() {
    URI uri = transport.uri();

    assertThat(uri.getPath(), is("/mcp"));
    assertThat(uri.getPort(), is(transport.port()));
    assertThat(users, is(List.of()));
  }

  @Test
  public void theListenerServesTlsWhenGivenAKeystore(@TempDir Path dir) throws Exception {
    Path keystore = TestKeystore.create(dir);
    HttpClient tls = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(5))
        .sslContext(TestKeystore.trust(keystore))
        .build();
    restartWithTls(keystore, TestServer.USER_SECURITY);

    assertThat(transport.uri().getScheme(), is("https"));
    assertThrows(IOException.class, () -> http.send(toolsList(), HttpResponse.BodyHandlers.ofString()));
    HttpResponse<String> response = tls.send(toolsList(), HttpResponse.BodyHandlers.ofString());

    assertThat(response.statusCode(), is(200));
    assertThat(toolNames(JSON.readTree(response.body()).get("result")), hasSize(13));
  }

  @Test
  public void theTlsListenerTellsItsServletsTheSchemeAndThePort(@TempDir Path dir) throws Exception {
    Path keystore = TestKeystore.create(dir);
    HttpServlet scheme = new HttpServlet() {
      @Override
      protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().println(request.getScheme() + " " + request.isSecure() + " " + request.getServerPort());
      }
    };
    restartWithTls(keystore, new HttpSecurity(TestServer.USER_SECURITY.filter(), Map.of("/scheme", scheme)));
    HttpClient tls = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(5))
        .sslContext(TestKeystore.trust(keystore))
        .build();

    HttpResponse<String> response = tls.send(HttpRequest.newBuilder(transport.uri().resolve("/scheme"))
        .timeout(Duration.ofSeconds(10)).GET().build(), HttpResponse.BodyHandlers.ofString());

    assertThat(response.body().trim(), is("https true " + transport.port()));
  }

  private void restartWithTls(Path keystore, HttpSecurity security) throws Exception {
    transport.close();
    transport = HttpTransport.start(TestServer.loopback(0,
        new TlsSettings(keystore.toString(), TestKeystore.PASSWORD, TestKeystore.TYPE)),
        TestServer.create(client, users), security);
  }

  private HttpRequest toolsList() throws Exception {
    Map<String, Object> request = new LinkedHashMap<>();
    request.put("jsonrpc", "2.0");
    request.put("id", 1);
    request.put("method", "tools/list");
    request.put("params", Map.of());
    return HttpRequest.newBuilder(transport.uri())
        .timeout(Duration.ofSeconds(10))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(request)))
        .build();
  }

  private static String failureText(HttpResponse<String> response) throws Exception {
    JsonNode result = JSON.readTree(response.body()).get("result");
    assertThat(result.get("isError").asBoolean(), is(true));
    return result.get("content").get(0).get("text").asText();
  }

  private HttpResponse<String> legacy(String method, Map<String, Object> params, String user)
      throws Exception {
    return legacy(method, params, user, NO_HEADERS);
  }

  private HttpResponse<String> legacy(String method, Map<String, Object> params, String user,
      Map<String, String> headers) throws Exception {
    return post("/mcp", legacyRequest(method, params), user, headers);
  }

  private static Map<String, Object> legacyRequest(String method, Map<String, Object> params) {
    Map<String, Object> request = new LinkedHashMap<>();
    request.put("jsonrpc", "2.0");
    request.put("id", 1);
    request.put("method", method);
    request.put("params", params);
    return request;
  }

  private static Map<String, String> withOrigin(Map<String, String> headers, String origin) {
    Map<String, String> with = new LinkedHashMap<>(headers);
    with.put("Origin", origin);
    return with;
  }

  private HttpResponse<String> modernWithOrigin(String origin) throws Exception {
    return post("/mcp", statelessRequest(McpSchema.METHOD_TOOLS_LIST, Map.of()), null,
        withOrigin(modernHeaders(McpSchema.METHOD_TOOLS_LIST, null), origin));
  }

  private void restart(HttpSettings settings) throws Exception {
    transport.close();
    transport = HttpTransport.start(settings, TestServer.create(client, users), TestServer.USER_SECURITY);
  }

  /** Posts a request over a plain socket, with the Host header of the caller's choice. */
  private String rawStatus(String host, Map<String, Object> request, Map<String, String> headers)
      throws Exception {
    byte[] body = JSON.writeValueAsBytes(request);
    StringBuilder head = new StringBuilder("POST /mcp HTTP/1.1\r\nHost: " + host + "\r\n"
        + "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n");
    headers.forEach((name, value) -> head.append(name).append(": ").append(value).append("\r\n"));
    head.append("Content-Length: ").append(body.length).append("\r\nConnection: close\r\n\r\n");
    try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), transport.port())) {
      socket.setSoTimeout(10_000);
      socket.getOutputStream().write(head.toString().getBytes(StandardCharsets.UTF_8));
      socket.getOutputStream().write(body);
      BufferedReader answer = new BufferedReader(
          new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
      // The status line is HTTP/1.1 followed by the three digits of the status
      return answer.readLine().substring("HTTP/1.1 ".length(), "HTTP/1.1 ".length() + 3);
    }
  }

  private HttpResponse<String> modern(String method, String name, Map<String, Object> params,
      String user) throws Exception {
    return post("/mcp", statelessRequest(method, params), user, modernHeaders(method, name));
  }

  private static Map<String, Object> statelessRequest(String method, Map<String, Object> params) {
    Map<String, Object> meta = new LinkedHashMap<>();
    meta.put(MetadataMcpServer.PROTOCOL_VERSION_KEY, MODERN_VERSION);
    meta.put("io.modelcontextprotocol/clientCapabilities", Map.of());
    meta.put("io.modelcontextprotocol/clientInfo", Map.of("name", "test-client", "version", "1.0"));
    Map<String, Object> arguments = new LinkedHashMap<>(params);
    arguments.put("_meta", meta);
    Map<String, Object> request = new LinkedHashMap<>();
    request.put("jsonrpc", "2.0");
    request.put("id", 1);
    request.put("method", method);
    request.put("params", arguments);
    return request;
  }

  private static Map<String, String> modernHeaders(String method, String name) {
    Map<String, String> headers = new LinkedHashMap<>();
    headers.put("MCP-Protocol-Version", MODERN_VERSION);
    headers.put("Mcp-Method", method);
    if (name != null) {
      headers.put("Mcp-Name", name);
    }
    return headers;
  }

  private HttpResponse<String> post(String path, Map<String, Object> request, String user,
      Map<String, String> headers) throws Exception {
    HttpRequest.Builder builder = HttpRequest.newBuilder(transport.uri().resolve(path))
        .timeout(Duration.ofSeconds(10))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(request)));
    headers.forEach(builder::header);
    if (user != null) {
      builder.header("X-Test-User", user);
    }
    return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
  }

  private HttpResponse<String> get(URI uri) throws Exception {
    return http.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10)).GET().build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static List<String> toolNames(JsonNode result) {
    List<String> names = new ArrayList<>();
    for (JsonNode tool : result.get("tools")) {
      names.add(tool.get("name").asText());
    }
    return names;
  }
}
