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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests the command line of the server and what it takes from the configuration.
 */
public class ServerSettingsTest {
  @Test
  public void theServerTalksStdioByDefault() {
    ServerSettings settings = ServerSettings.parse(new String[0]);

    assertThat(settings.transport(new Configuration(false)), is(ServerSettings.Transport.STDIO));
    assertThat(settings.configs(), is(List.of()));
  }

  @Test
  public void theTransportComesFromTheConfiguration() {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_TRANSPORT.getHiveName(), "http");

    assertThat(ServerSettings.parse(new String[0]).transport(conf), is(ServerSettings.Transport.HTTP));
  }

  @Test
  public void theTransportOfTheCommandLineWinsOverTheConfiguration() {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_TRANSPORT.getVarname(), "http");

    assertThat(ServerSettings.parse(new String[] {"--transport", "stdio"}).transport(conf),
        is(ServerSettings.Transport.STDIO));
  }

  @Test
  public void anUnknownTransportIsRejected() {
    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> ServerSettings.parse(new String[] {"--transport", "grpc"}));

    assertThat(failure.getMessage(), is("Unknown transport: grpc"));

    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_TRANSPORT.getVarname(), "grpc");
    failure = assertThrows(IllegalArgumentException.class,
        () -> ServerSettings.parse(new String[0]).transport(conf));

    assertThat(failure.getMessage(), is("Unknown transport: grpc"));
  }

  @Test
  public void theListenerComesFromTheConfigurationResources(@TempDir Path conf) throws Exception {
    Configuration configuration = ServerSettings.parse(new String[] {"--conf", write(conf,
        ConfVars.MCP_HTTP_BIND_HOST.getHiveName(), "0.0.0.0",
        ConfVars.MCP_HTTP_PORT.getHiveName(), "15002",
        ConfVars.MCP_HTTP_THREADPOOL_MAX.getHiveName(), "16")}).configure();

    assertThat(HttpSettings.from(configuration),
        is(new HttpSettings("0.0.0.0", 15002, 8, 16, Duration.ofMinutes(1), null)));
  }

  @Test
  public void theClientTakesNoColumnSchemaOfPartitions(@TempDir Path conf) throws Exception {
    Configuration configuration = ServerSettings.parse(new String[] {"--conf", write(conf,
        ConfVars.METASTORE_CLIENT_FIELD_SCHEMA_FOR_PARTITIONS.getHiveName(), "false")}).configure();

    assertThat(MetastoreConf.getBoolVar(configuration, ConfVars.METASTORE_CLIENT_FIELD_SCHEMA_FOR_PARTITIONS),
        is(true));
  }

  @Test
  public void theClientWaitsHalfAMinuteForTheMetastore() {
    // A search for columns stops within its budget between two calls of the Metastore: a call that
    // hangs must not hold the thread for the ten minutes the client waits by default
    Configuration configuration = ServerSettings.parse(new String[0]).configure();

    assertThat(MetastoreConf.getTimeVar(configuration, ConfVars.CLIENT_SOCKET_TIMEOUT, TimeUnit.SECONDS), is(30L));
  }

  @Test
  public void theTimeoutOfTheMetastoreClientCanBeSet(@TempDir Path conf) throws Exception {
    Configuration configuration = ServerSettings.parse(new String[] {"--conf", write(conf,
        ConfVars.CLIENT_SOCKET_TIMEOUT.getHiveName(), "90s")}).configure();

    assertThat(MetastoreConf.getTimeVar(configuration, ConfVars.CLIENT_SOCKET_TIMEOUT, TimeUnit.SECONDS), is(90L));
  }

  @Test
  public void theListenerOfTheCommandLineWinsOverTheConfiguration(@TempDir Path conf) throws Exception {
    Configuration configuration = ServerSettings.parse(new String[] {"--transport", "http",
        "--conf", write(conf, ConfVars.MCP_HTTP_PORT.getHiveName(), "15002"),
        "--host", "localhost", "--port", "15003"}).configure();

    assertThat(HttpSettings.from(configuration),
        is(new HttpSettings("localhost", 15003, 8, 64, Duration.ofMinutes(1), null)));
  }

  @Test
  public void aListenerSettingNeedsTheHttpTransport() {
    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> ServerSettings.parse(new String[] {"--port", "15000"}).transport(new Configuration(false)));

    assertThat(failure.getMessage(), is("--port belongs to the http transport"));

    Configuration http = new Configuration(false);
    http.set(ConfVars.MCP_TRANSPORT.getVarname(), "http");
    ServerSettings.parse(new String[] {"--port", "15000"}).transport(http);
  }

  @Test
  public void theConfigurationFilesKeepTheirOrder(@TempDir Path conf) throws Exception {
    String first = writeTo(conf, "hive-site.xml", "hive.metastore.uris", "thrift://127.0.0.1:1");
    String second = writeTo(conf, "mcp-site.xml", "hive.metastore.uris", "thrift://127.0.0.1:2");

    ServerSettings settings = ServerSettings.parse(new String[] {"--conf", first, "--conf", second});

    assertThat(settings.configs(), is(List.of(first, second)));
  }

  @Test
  public void anOptionWithoutAValueIsRejected() {
    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> ServerSettings.parse(new String[] {"--conf"}));

    assertThat(failure.getMessage(), is("--conf needs a value"));
  }

  @Test
  public void anUnusablePortIsRejected() {
    for (String port : List.of("-1", "15000m")) {
      IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
          () -> ServerSettings.parse(new String[] {"--port", port}));

      assertThat(failure.getMessage(), is("--port must be a whole number: " + port));
    }

    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> ServerSettings.parse(new String[] {"--port", "70000"}));

    assertThat(failure.getMessage(), is("--port must be between 0 and 65535: 70000"));
  }

  @Test
  public void aConfigurationDirectoryStandsForItsXmlFiles(@TempDir Path conf) throws Exception {
    Path hive = Files.createDirectory(conf.resolve("hive"));
    writeTo(hive, "hive-site.xml", ConfVars.MCP_HTTP_PORT.getHiveName(), "15002",
        ConfVars.MCP_HTTP_THREADPOOL_MAX.getHiveName(), "16");
    writeTo(hive, "mcp-site.xml", ConfVars.MCP_HTTP_PORT.getHiveName(), "15003");
    Files.writeString(hive.resolve("hive-site.xml.template"), "<configuration/>");

    Configuration configuration = ServerSettings.parse(new String[] {"--conf", hive.toString()}).configure();

    assertThat(HttpSettings.from(configuration),
        is(new HttpSettings("localhost", 15003, 8, 16, Duration.ofMinutes(1), null)));
  }

  @Test
  public void aMissingConfigurationIsRejected(@TempDir Path conf) {
    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class, () -> ServerSettings.parse(
        new String[] {"--conf", conf.resolve("nowhere.xml").toString()}));

    assertThat(failure.getMessage(), is("--conf must name an existing file or directory: "
        + conf.resolve("nowhere.xml")));
  }

  @Test
  public void aConfigurationDirectoryWithoutXmlFilesIsRejected(@TempDir Path conf) throws Exception {
    Path empty = Files.createDirectory(conf.resolve("conf"));

    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> ServerSettings.parse(new String[] {"--conf", empty.toString()}));

    assertThat(failure.getMessage(), is("--conf names no XML file: " + empty));
  }

  private static String writeTo(Path dir, String name, String... pairs) throws IOException {
    Path file = dir.resolve(name);
    try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(file))) {
      out.println("<configuration>");
      for (int i = 0; i < pairs.length; i += 2) {
        out.println("<property><name>" + pairs[i] + "</name><value>" + pairs[i + 1] + "</value></property>");
      }
      out.println("</configuration>");
    }
    return file.toString();
  }

  private static String write(Path dir, String... pairs) throws IOException {
    return writeTo(dir, "mcp-site.xml", pairs);
  }
}
