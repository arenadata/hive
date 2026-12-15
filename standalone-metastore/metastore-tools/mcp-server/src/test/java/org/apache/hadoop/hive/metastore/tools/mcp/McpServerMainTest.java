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
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.net.ServerSocket;
import java.net.Socket;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Tests the entry point of the server without a Metastore.
 */
public class McpServerMainTest {
  private static final String AUTH = ConfVars.MCP_AUTH.getHiveName();
  private static final ObjectMapper JSON = new ObjectMapper();
  private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
  private final PrintStream stdout = System.out;
  private final InputStream stdin = System.in;

  // The entry point moves the standard output aside for good.
  @AfterEach
  public void restoreStandardStreams() {
    System.setIn(stdin);
    System.setOut(stdout);
  }

  @Test
  public void theHttpTransportServesTheTools(@TempDir Path conf) throws Exception {
    int port = freePort();
    ByteArrayOutputStream err = new ByteArrayOutputStream();
    ExecutorService runner = Executors.newSingleThreadExecutor();
    try {
      Future<Integer> exit = runner.submit(() -> McpServerMain.run(
          new String[] {"--transport", "http", "--port", String.valueOf(port), "--conf",
              writeConf(conf, "hive.metastore.uris", "thrift://127.0.0.1:1")},
          new PrintStream(err, true)));

      awaitPort(port);
      HttpResponse<String> response = post(port, "tools/list", Map.of());
      assertThat(response.statusCode(), is(200));
      assertThat(JSON.readTree(response.body()).get("result").get("tools").size(), is(13));

      exit.cancel(true);
      runner.shutdown();
      assertThat(runner.awaitTermination(20, TimeUnit.SECONDS), is(true));
    } finally {
      runner.shutdownNow();
    }
    assertThat(err.toString(StandardCharsets.UTF_8), is(""));
  }

  @Test
  public void aSignalStopsTheHttpServerWithoutAFailure(@TempDir Path conf) throws Exception {
    int port = freePort();
    // The server runs in a JVM of its own: a shutdown hook stops it, and one cannot run in a test
    Process server = new ProcessBuilder(javaCommand(), "-cp", classPath(), SlowShutdownMain.class.getName(),
        "--transport", "http", "--port", String.valueOf(port), "--conf",
        writeConf(conf, "hive.metastore.uris", "thrift://127.0.0.1:1"))
        .redirectErrorStream(true)
        .redirectOutput(conf.resolve("server.log").toFile())
        .start();
    try {
      awaitPort(port);
      // It sends SIGTERM, the way a service manager stops the server
      server.destroy();
      assertThat(server.waitFor(30, TimeUnit.SECONDS), is(true));
    } finally {
      server.destroyForcibly();
    }
    String output = Files.readString(conf.resolve("server.log"));

    // The failure of the server is reported on the standard error, whatever the logging prints
    assertThat(output, not(containsString("Unable to run the MCP server")));
  }

  private static String javaCommand() {
    return Path.of(System.getProperty("java.home"), "bin", "java").toString();
  }

  private static String classPath() {
    return System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
  }

  @Test
  public void theStdioTransportKeepsTheProtocolAloneOnStandardOutput(@TempDir Path conf) throws Exception {
    PipedInputStream input = new PipedInputStream();
    PipedOutputStream requests = new PipedOutputStream(input);
    ByteArrayOutputStream protocol = new ByteArrayOutputStream();
    System.setIn(input);
    System.setOut(new PrintStream(protocol, true, StandardCharsets.UTF_8));
    requests.write((JSON.writeValueAsString(Map.of(
        "jsonrpc", "2.0", "id", 1, "method", "tools/list", "params", Map.of())) + "\n")
        .getBytes(StandardCharsets.UTF_8));
    requests.close();

    int exit = McpServerMain.run(new String[] {"--conf",
        writeConf(conf, "hive.metastore.uris", "thrift://127.0.0.1:1")}, new PrintStream(new ByteArrayOutputStream()));

    assertThat(exit, is(0));
    List<String> lines = protocol.toString(StandardCharsets.UTF_8).lines().toList();

    assertThat(lines.size(), is(1));
    assertThat(JSON.readTree(lines.get(0)).get("result").get("tools").size(), is(13));
  }

  @Test
  public void badArgumentsEndWithTheUsage() {
    ByteArrayOutputStream err = new ByteArrayOutputStream();

    int exit = McpServerMain.run(new String[] {"--transport", "smtp"}, new PrintStream(err, true));

    assertThat(exit, is(2));
    assertThat(err.toString(StandardCharsets.UTF_8), containsString("usage: mcpserver"));
  }

  @Test
  public void anUnusableSecurityEndsWithTheUsage(@TempDir Path conf) throws Exception {
    ByteArrayOutputStream err = new ByteArrayOutputStream();

    int exit = McpServerMain.run(new String[] {"--transport", "http", "--port", "0", "--conf",
        writeConf(conf, AUTH, "oauth2")}, new PrintStream(err, true));

    assertThat(exit, is(2));
    assertThat(err.toString(StandardCharsets.UTF_8), containsString("usage: mcpserver"));
    assertThat(err.toString(StandardCharsets.UTF_8),
        containsString("hive.metastore.mcp.oauth2.resource is not configured"));
    assertThat(err.toString(StandardCharsets.UTF_8), not(containsString("\tat org.apache.hadoop")));
  }

  @Test
  public void aKeytabWithoutAPrincipalEndsWithTheUsage(@TempDir Path conf) throws Exception {
    System.setIn(new ByteArrayInputStream(new byte[0]));
    ByteArrayOutputStream err = new ByteArrayOutputStream();

    int exit = McpServerMain.run(new String[] {"--conf",
        writeConf(conf, ConfVars.MCP_KERBEROS_KEYTAB_FILE.getHiveName(), "/nowhere/mcp.keytab")},
        new PrintStream(err, true));

    assertThat(exit, is(2));
    assertThat(err.toString(StandardCharsets.UTF_8), containsString("usage: mcpserver"));
    assertThat(err.toString(StandardCharsets.UTF_8),
        containsString("hive.metastore.mcp.kerberos.principal is not configured"));
    assertThat(err.toString(StandardCharsets.UTF_8), not(containsString("\tat org.apache.hadoop")));
  }

  @Test
  public void aMissingConfigurationEndsWithTheUsage(@TempDir Path conf) {
    ByteArrayOutputStream err = new ByteArrayOutputStream();

    int exit = McpServerMain.run(
        new String[] {"--conf", conf.resolve("nowhere.xml").toString()}, new PrintStream(err, true));

    assertThat(exit, is(2));
    assertThat(err.toString(StandardCharsets.UTF_8), containsString("usage: mcpserver"));
    assertThat(err.toString(StandardCharsets.UTF_8),
        containsString("--conf must name an existing file or directory: " + conf.resolve("nowhere.xml")));
  }

  @Test
  public void listenerOptionsForTheStdioTransportEndWithTheUsage() {
    ByteArrayOutputStream err = new ByteArrayOutputStream();

    int exit = McpServerMain.run(new String[] {"--port", "15000"}, new PrintStream(err, true));

    assertThat(exit, is(2));
    assertThat(err.toString(StandardCharsets.UTF_8), containsString("usage: mcpserver"));
    assertThat(err.toString(StandardCharsets.UTF_8), containsString("--port belongs to the http transport"));
  }

  @Test
  public void theUsersOfTheTokensNeedAClientWithoutAUserOfItsOwn(@TempDir Path conf) throws Exception {
    ByteArrayOutputStream err = new ByteArrayOutputStream();

    int exit = McpServerMain.run(new String[] {"--transport", "http", "--port", "0", "--conf",
        writeConf(conf, AUTH, "oauth2",
            ConfVars.MCP_OAUTH2_RESOURCE.getHiveName(), "https://metastore.example.com/mcp",
            ConfVars.MCP_OAUTH2_ISSUER.getHiveName(), "https://sso.example.com/realms/hive",
            ConfVars.MCP_OAUTH2_AUDIENCE.getHiveName(), "hive-metastore",
            ConfVars.METASTORE_CLIENT_AUTH_MODE.getHiveName(), "PLAIN")}, new PrintStream(err, true));

    assertThat(exit, is(2));
    assertThat(err.toString(StandardCharsets.UTF_8), containsString("usage: mcpserver"));
    assertThat(err.toString(StandardCharsets.UTF_8), containsString(ConfVars.METASTORE_CLIENT_AUTH_MODE.getHiveName()));
    assertThat(err.toString(StandardCharsets.UTF_8),
        containsString("users of the tokens cannot reach the Metastore as themselves"));
  }

  @Test
  public void anUnknownAuthenticationModeEndsWithTheUsage(@TempDir Path conf) throws Exception {
    ByteArrayOutputStream err = new ByteArrayOutputStream();

    int exit = McpServerMain.run(new String[] {"--transport", "http", "--port", "0", "--conf",
        writeConf(conf, AUTH, "kerberos")}, new PrintStream(err, true));

    assertThat(exit, is(2));
    assertThat(err.toString(StandardCharsets.UTF_8), containsString("usage: mcpserver"));
    assertThat(err.toString(StandardCharsets.UTF_8), containsString(AUTH));
  }

  @Test
  public void aUserNamedForTheMetastoreClientEndsTheHttpServer(@TempDir Path conf) throws Exception {
    // The client of the Metastore reads the proxy user as a system property too
    System.setProperty("HADOOP_PROXY_USER", "carol");
    ByteArrayOutputStream err = new ByteArrayOutputStream();
    try {
      int exit = McpServerMain.run(new String[] {"--transport", "http", "--port", "0", "--conf",
          writeConf(conf, "hive.metastore.uris", "thrift://127.0.0.1:1")}, new PrintStream(err, true));

      assertThat(exit, is(2));
      assertThat(err.toString(StandardCharsets.UTF_8), containsString("usage: mcpserver"));
      assertThat(err.toString(StandardCharsets.UTF_8), containsString("HADOOP_PROXY_USER"));
    } finally {
      System.clearProperty("HADOOP_PROXY_USER");
    }
  }

  @Test
  public void theStdioTransportRunsWithAUserNamedForTheMetastoreClient(@TempDir Path conf)
      throws Exception {
    // It serves the login alone, which the name selects and nothing else
    System.setProperty("HADOOP_PROXY_USER", "carol");
    PipedInputStream input = new PipedInputStream();
    new PipedOutputStream(input).close();
    System.setIn(input);
    System.setOut(new PrintStream(new ByteArrayOutputStream(), true));
    try {
      int exit = McpServerMain.run(new String[] {"--transport", "stdio", "--conf",
          writeConf(conf, "hive.metastore.uris", "thrift://127.0.0.1:1")}, new PrintStream(new ByteArrayOutputStream()));

      assertThat(exit, is(0));
    } finally {
      System.clearProperty("HADOOP_PROXY_USER");
    }
  }

  private HttpResponse<String> post(int port, String method, Map<String, Object> params)
      throws Exception {
    HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/mcp"))
        .timeout(Duration.ofSeconds(30))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(Map.of(
            "jsonrpc", "2.0", "id", 1, "method", method, "params", params))))
        .build();
    return http.send(request, HttpResponse.BodyHandlers.ofString());
  }

  private static void awaitPort(int port) throws Exception {
    long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
    while (System.nanoTime() < deadline) {
      try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
        return;
      } catch (IOException e) {
        Thread.sleep(50);
      }
    }
    fail("The server did not start listening on port " + port);
  }

  private static String writeConf(Path dir, String... pairs) throws IOException {
    Path file = dir.resolve("mcp-site.xml");
    try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(file))) {
      out.println("<configuration>");
      for (int i = 0; i < pairs.length; i += 2) {
        out.println("<property><name>" + pairs[i] + "</name><value>" + pairs[i + 1] + "</value></property>");
      }
      out.println("</configuration>");
    }
    return file.toString();
  }

  private static int freePort() throws IOException {
    try (ServerSocket socket = new ServerSocket(0)) {
      return socket.getLocalPort();
    }
  }
}
