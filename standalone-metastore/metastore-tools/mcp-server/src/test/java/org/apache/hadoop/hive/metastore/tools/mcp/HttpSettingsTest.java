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
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests the settings the HTTP listener takes from the configuration.
 */
public class HttpSettingsTest {
  @Test
  public void theListenerBindsToTheLocalHostOnItsOwnPortByDefault() throws Exception {
    assertThat(HttpSettings.from(new Configuration(false)),
        is(new HttpSettings("localhost", 15000, 8, 64, Duration.ofMinutes(1), null)));
  }

  @Test
  public void theListenerIsReadFromTheConfigurationUnderEitherName() throws Exception {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_HTTP_BIND_HOST.getHiveName(), "0.0.0.0");
    conf.set(ConfVars.MCP_HTTP_PORT.getVarname(), "15001");
    conf.set(ConfVars.MCP_HTTP_THREADPOOL_MIN.getHiveName(), "4");
    conf.set(ConfVars.MCP_HTTP_THREADPOOL_MAX.getHiveName(), "16");
    conf.set(ConfVars.MCP_HTTP_THREADPOOL_IDLE.getHiveName(), "10000");

    assertThat(HttpSettings.from(conf),
        is(new HttpSettings("0.0.0.0", 15001, 4, 16, Duration.ofSeconds(10), null)));
  }

  @Test
  public void anEmptyBindHostBindsEveryAddress() throws Exception {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_HTTP_BIND_HOST.getVarname(), "");

    assertThat(HttpSettings.from(conf).host(), is(nullValue()));
    assertThat(new HttpSettings("", 15000, 8, 64, Duration.ofMinutes(1), null).host(), is(nullValue()));
  }

  @Test
  public void noWebPageIsAnsweredAndAnyHostGoesByDefault() throws Exception {
    assertThat(HttpSettings.from(new Configuration(false)).allowedOrigins(), is(List.of()));
    assertThat(HttpSettings.from(new Configuration(false)).allowedHosts(), is(List.of()));
  }

  @Test
  public void theAllowedOriginsAndHostsAreRead() throws Exception {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_HTTP_ALLOWED_ORIGINS.getHiveName(),
        " https://ui.example.com , https://tools.example.com:8443 ");
    conf.set(ConfVars.MCP_HTTP_ALLOWED_HOSTS.getVarname(), "metastore.example.com:15000, localhost:*");

    assertThat(HttpSettings.from(conf).allowedOrigins(),
        is(List.of("https://ui.example.com", "https://tools.example.com:8443")));
    assertThat(HttpSettings.from(conf).allowedHosts(),
        is(List.of("metastore.example.com:15000", "localhost:*")));
  }

  @Test
  public void emptyEntriesOfTheOriginsAndHostsAreDropped() throws Exception {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_HTTP_ALLOWED_ORIGINS.getHiveName(), " , ,");
    conf.set(ConfVars.MCP_HTTP_ALLOWED_HOSTS.getHiveName(), ",");

    assertThat(HttpSettings.from(conf).allowedOrigins(), is(List.of()));
    assertThat(HttpSettings.from(conf).allowedHosts(), is(List.of()));
  }

  @Test
  public void aBlankValueOfAConfigurationFileBindsEveryAddress(@TempDir Path dir) throws Exception {
    assertThat(HttpSettings.from(configured(dir, " ")).host(), is(nullValue()));
  }

  @Test
  public void anEmptyElementOfAConfigurationFileBindsTheLocalHost(@TempDir Path dir) throws Exception {
    // Hadoop ignores a property whose value element is empty
    assertThat(HttpSettings.from(configured(dir, "")).host(), is("localhost"));
  }

  private static Configuration configured(Path dir, String value) throws IOException {
    Path file = dir.resolve("mcp-site.xml");
    Files.writeString(file, "<configuration><property><name>" + ConfVars.MCP_HTTP_BIND_HOST.getHiveName()
        + "</name><value>" + value + "</value></property></configuration>");
    Configuration conf = new Configuration(false);
    conf.addResource(new org.apache.hadoop.fs.Path(file.toUri()));
    return conf;
  }

  @Test
  public void tlsNeedsAKeystore() {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_USE_SSL.getHiveName(), "true");

    IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
        () -> HttpSettings.from(conf));

    assertThat(failure.getMessage(), is("hive.metastore.mcp.keystore.path is not configured"));
  }

  @Test
  public void theKeystoreOfTlsIsRead() throws Exception {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_USE_SSL.getHiveName(), "true");
    conf.set(ConfVars.MCP_KEYSTORE_PATH.getVarname(), " /etc/hive/mcp.p12 ");
    conf.set(ConfVars.MCP_KEYSTORE_PASSWORD.getHiveName(), "mcp-keystore-secret");
    conf.set(ConfVars.MCP_KEYSTORE_TYPE.getHiveName(), "PKCS12");

    assertThat(HttpSettings.from(conf).tls(),
        is(new TlsSettings("/etc/hive/mcp.p12", "mcp-keystore-secret", "PKCS12")));
  }

  @Test
  public void theKeystoreTypeIsLeftToTheJvmWhenUnset() throws Exception {
    Configuration conf = new Configuration(false);
    conf.set(ConfVars.MCP_USE_SSL.getVarname(), "true");
    conf.set(ConfVars.MCP_KEYSTORE_PATH.getVarname(), "/etc/hive/mcp.p12");

    assertThat(HttpSettings.from(conf).tls(), is(new TlsSettings("/etc/hive/mcp.p12", "", "")));
  }
}
