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

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.concurrent.TimeUnit;

/**
 * A keystore with a key pair for the loopback address, made by keytool.
 */
final class TestKeystore {
  static final String TYPE = "PKCS12";
  static final String PASSWORD = "mcp-test-keystore";

  private TestKeystore() {
  }

  static Path create(Path dir) throws Exception {
    Path keystore = dir.resolve("mcp.p12");
    Process keytool = new ProcessBuilder(
        Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
        "-genkeypair", "-alias", "mcp",
        "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA", "-validity", "1",
        "-dname", "CN=localhost",
        "-ext", "SAN=dns:localhost,ip:127.0.0.1",
        "-storetype", TYPE,
        "-keystore", keystore.toString(),
        "-storepass", PASSWORD, "-keypass", PASSWORD,
        "-noprompt")
        .redirectErrorStream(true)
        .start();
    String output = new String(keytool.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    if (!keytool.waitFor(60, TimeUnit.SECONDS) || keytool.exitValue() != 0) {
      throw new IllegalStateException("keytool could not make the keystore: " + output);
    }
    return keystore;
  }

  /** A context that trusts the certificate of the keystore and nothing else. */
  static SSLContext trust(Path keystore) throws Exception {
    KeyStore trusted = KeyStore.getInstance(TYPE);
    try (InputStream in = Files.newInputStream(keystore)) {
      trusted.load(in, PASSWORD.toCharArray());
    }
    TrustManagerFactory managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    managers.init(trusted);
    SSLContext ssl = SSLContext.getInstance("TLS");
    ssl.init(null, managers.getTrustManagers(), null);
    return ssl;
  }
}
