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
import io.modelcontextprotocol.json.jackson2.JacksonMcpJsonMapper;
import io.modelcontextprotocol.modern.McpSchema;
import io.modelcontextprotocol.server.McpStatelessServerHandler;
import org.apache.hadoop.hive.metastore.IMetaStoreClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import reactor.core.publisher.Mono;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Tests the stdio transport end to end, with the messages written out as the clients of each
 * protocol era send them.
 */
public class StdioTransportTest {
  private static final ObjectMapper JSON = new ObjectMapper();
  private static final String MODERN_VERSION = McpSchema.LATEST_PROTOCOL_VERSION;

  private final IMetaStoreClient client = Mockito.mock(IMetaStoreClient.class);
  private final List<String> users = new CopyOnWriteArrayList<>();
  private final ExecutorService pool = Executors.newFixedThreadPool(2);
  private PipedOutputStream requests;
  private BufferedReader lines;
  private Future<?> served;

  @BeforeEach
  public void startTransport() throws Exception {
    PipedInputStream serverInput = new PipedInputStream();
    requests = new PipedOutputStream(serverInput);
    PipedInputStream answers = new PipedInputStream();
    PipedOutputStream serverOutput = new PipedOutputStream(answers);
    lines = new BufferedReader(new InputStreamReader(answers, StandardCharsets.UTF_8));
    served = pool.submit(new StdioTransport(TestServer.create(client, users), serverInput, serverOutput));
  }

  @AfterEach
  public void stopTransport() throws Exception {
    requests.close();
    served.get(10, TimeUnit.SECONDS);
    pool.shutdownNow();
  }

  @Test
  public void servesAClientWithAnInitializeHandshake() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default"));
    write(request(1, "initialize", Map.of(
        "protocolVersion", "2025-11-25", "capabilities", Map.of(),
        "clientInfo", Map.of("name", "test-client", "version", "1.0"))));
    JsonNode initialized = nextAnswer();

    assertThat(initialized.get("id").asInt(), is(1));
    assertThat(initialized.get("result").get("serverInfo").get("name").asText(), is("hive-metastore"));
    assertThat(initialized.get("result").get("serverInfo").get("version").asText(), is(TestServer.VERSION));

    write(Map.of("jsonrpc", "2.0", "method", "notifications/initialized"));
    write(request(2, "tools/call",
        Map.of("name", "list_databases", "arguments", Map.of())));
    JsonNode called = nextAnswer();

    assertThat(called.get("id").asInt(), is(2));
    assertThat(called.get("result").get("content").get(0).get("text").asText(),
        is("{\"catalog\":\"hive\",\"databases\":[\"default\"],\"truncated\":false}"));
    assertThat(users, is(Collections.singletonList(null)));
  }

  @Test
  public void servesAStatelessClient() throws Exception {
    when(client.getDatabases("hive", ".*")).thenReturn(List.of("default"));
    write(stateless(1, McpSchema.METHOD_TOOLS_LIST, Map.of()));
    List<String> names = new ArrayList<>();
    for (JsonNode tool : nextAnswer().get("result").get("tools")) {
      names.add(tool.get("name").asText());
    }

    assertThat(names, containsInAnyOrder(
        "list_databases", "list_catalogs", "list_tables", "describe_table", "describe_tables", "search_columns",
        "list_partitions", "get_partition_statistics", "get_table_statistics",
        "describe_database", "list_functions", "list_stored_procedures", "get_stored_procedure"));

    write(stateless(2, McpSchema.METHOD_TOOLS_CALL,
        Map.of("name", "list_databases", "arguments", Map.of())));
    JsonNode called = nextAnswer();

    assertThat(called.get("id").asInt(), is(2));
    assertThat(called.get("result").get("isError").asBoolean(), is(false));
    assertThat(called.get("result").get("content").get(0).get("text").asText(),
        is("{\"catalog\":\"hive\",\"databases\":[\"default\"],\"truncated\":false}"));
  }

  @Test
  public void answersAnUnreadableLineWithAParseErrorAndKeepsServing() throws Exception {
    writeLine("not json");
    JsonNode error = nextAnswer();

    assertThat(error.get("id").isNull(), is(true));
    assertThat(error.get("error").get("code").asInt(), is(-32700));

    write(request(1, McpSchema.METHOD_TOOLS_LIST, Map.of()));

    assertThat(nextAnswer().get("result").has("tools"), is(true));
  }

  @Test
  public void answersAJsonThatIsNoRequestWithInvalidRequest() throws Exception {
    for (String line : List.of("42", "\"tools/list\"",
        "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}]", "{\"jsonrpc\":\"2.0\"}")) {
      writeLine(line);

      JsonNode error = nextAnswer();

      assertThat(line, error.get("id").isNull(), is(true));
      assertThat(line, error.get("error").get("code").asInt(), is(-32600));
    }
  }

  @Test
  public void doesNotAnswerANotification() throws Exception {
    Map<String, Object> meta = new LinkedHashMap<>();
    meta.put(MetadataMcpServer.PROTOCOL_VERSION_KEY, MODERN_VERSION);
    meta.put("io.modelcontextprotocol/clientCapabilities", Map.of());
    meta.put("io.modelcontextprotocol/clientInfo", Map.of("name", "test-client", "version", "1.0"));
    write(Map.of("jsonrpc", "2.0", "method", "notifications/initialized", "params", Map.of("_meta", meta)));
    write(Map.of("jsonrpc", "2.0", "method", "notifications/initialized"));
    write(Map.of("jsonrpc", "2.0", "method", "notifications/unknown"));
    write(request(1, McpSchema.METHOD_TOOLS_LIST, Map.of()));

    JsonNode answer = nextAnswer();

    assertThat(answer.get("id").asInt(), is(1));
    assertThat(answer.get("result").has("tools"), is(true));
  }

  @Test
  public void doesNotAnswerANotificationWhoseHandlingFails() throws Exception {
    McpStatelessServerHandler failing = Mockito.mock(McpStatelessServerHandler.class);
    when(failing.handleNotification(any(), any())).thenReturn(Mono.error(new IllegalStateException("lost")));
    when(failing.handleRequest(any(), any())).thenReturn(Mono.error(new IllegalStateException("lost")));
    MetadataMcpServer server = Mockito.mock(MetadataMcpServer.class);
    when(server.jsonMapper()).thenReturn(new JacksonMcpJsonMapper(JSON));
    when(server.legacy()).thenReturn(failing);
    PipedInputStream input = new PipedInputStream();
    PipedInputStream output = new PipedInputStream();
    BufferedReader answers = new BufferedReader(new InputStreamReader(output, StandardCharsets.UTF_8));
    ExecutorService reader = Executors.newSingleThreadExecutor();
    try (PipedOutputStream failingRequests = new PipedOutputStream(input)) {
      Future<?> serving = pool.submit(new StdioTransport(server, input, new PipedOutputStream(output)));
      Future<String> answer = reader.submit(answers::readLine);
      failingRequests.write("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
          .getBytes(StandardCharsets.UTF_8));
      failingRequests.flush();

      assertThrows(TimeoutException.class, () -> answer.get(2, TimeUnit.SECONDS));

      failingRequests.write("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}\n"
          .getBytes(StandardCharsets.UTF_8));
      failingRequests.flush();

      JsonNode error = JSON.readTree(answer.get(10, TimeUnit.SECONDS));
      assertThat(error.get("id").asInt(), is(7));
      assertThat(error.get("error").get("code").asInt(), is(-32603));
      serving.cancel(true);
    } finally {
      reader.shutdownNow();
    }
  }

  private JsonNode nextAnswer() throws Exception {
    Future<String> line = pool.submit(() -> lines.readLine());
    try {
      return JSON.readTree(line.get(10, TimeUnit.SECONDS));
    } finally {
      line.cancel(true);
    }
  }

  private static Map<String, Object> request(int id, String method, Map<String, Object> params) {
    Map<String, Object> request = new LinkedHashMap<>();
    request.put("jsonrpc", "2.0");
    request.put("id", id);
    request.put("method", method);
    request.put("params", params);
    return request;
  }

  private static Map<String, Object> stateless(int id, String method, Map<String, Object> params) {
    Map<String, Object> meta = new LinkedHashMap<>();
    meta.put(MetadataMcpServer.PROTOCOL_VERSION_KEY, MODERN_VERSION);
    meta.put("io.modelcontextprotocol/clientCapabilities", Map.of());
    meta.put("io.modelcontextprotocol/clientInfo", Map.of("name", "test-client", "version", "1.0"));
    Map<String, Object> withMeta = new LinkedHashMap<>(params);
    withMeta.put("_meta", meta);
    return request(id, method, withMeta);
  }

  private void write(Map<String, Object> message) throws Exception {
    writeLine(JSON.writeValueAsString(message));
  }

  private void writeLine(String line) throws Exception {
    requests.write((line + "\n").getBytes(StandardCharsets.UTF_8));
    requests.flush();
  }
}
