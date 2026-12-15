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
import org.apache.hadoop.fs.Path;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * The command line of the server. Whatever the command line leaves out comes from the
 * configuration: the transport, the HTTP listener, the Metastore, the authentication and the
 * OAuth 2.0 settings.
 *
 * @param transport the transport to serve on, null leaves it to {@code hive.metastore.mcp.transport}
 * @param host the address the HTTP listener binds to, null leaves it to the configuration
 * @param port the port the HTTP listener binds to, 0 picks a free one, null leaves it to the
 *        configuration
 * @param configs the configuration files added after the ones of the classpath; a directory given on
 *        the command line stands for its XML files
 */
public record ServerSettings(Transport transport, String host, Integer port, List<String> configs) {
  /** How the clients reach the server. */
  public enum Transport {
    STDIO, HTTP
  }

  /** The command line, printed with {@code --help} and when the arguments cannot be read. */
  public static final String USAGE = "usage: mcpserver [--transport stdio|http] [--host <address>]"
      + " [--port <port>] [--conf <file or directory>] ... [--help]";

  /**
   * Reads the command line.
   *
   * @param args the arguments
   * @return the settings
   * @throws IllegalArgumentException if an option is unknown or its value is unusable
   */
  public static ServerSettings parse(String[] args) {
    Transport transport = null;
    String host = null;
    Integer port = null;
    List<String> configs = new ArrayList<>();
    for (int i = 0; i < args.length; i++) {
      String option = args[i];
      if (i + 1 >= args.length) {
        throw new IllegalArgumentException(option + " needs a value");
      }
      String value = args[++i];
      switch (option) {
        case "--transport" -> transport = transport(value);
        case "--host" -> host = value;
        case "--port" -> port = port(value);
        case "--conf" -> configs.addAll(resources(value));
        default -> throw new IllegalArgumentException("Unknown option: " + option);
      }
    }
    return new ServerSettings(transport, host, port, List.copyOf(configs));
  }

  /**
   * Returns the transport to serve on: the one of the command line, else
   * {@code hive.metastore.mcp.transport}.
   *
   * @param conf the configuration
   * @return the transport
   * @throws IllegalArgumentException if the configured transport is unknown, or is stdio while the
   *         command line names the listener
   */
  public Transport transport(Configuration conf) {
    Transport kind = transport != null ? transport
        : transport(MetastoreConf.getVar(conf, ConfVars.MCP_TRANSPORT));
    if (kind == Transport.STDIO) {
      if (host != null) {
        throw new IllegalArgumentException("--host belongs to the http transport");
      }
      if (port != null) {
        throw new IllegalArgumentException("--port belongs to the http transport");
      }
    }
    return kind;
  }

  /**
   * Returns the configuration of the server: the resources of the classpath, then the given ones,
   * then the listener settings of the command line.
   *
   * @return the configuration
   */
  public Configuration configure() {
    Configuration conf = MetastoreConf.newMetastoreConf();
    configs.forEach(config -> conf.addResource(new Path(config)));
    if (host != null) {
      conf.set(ConfVars.MCP_HTTP_BIND_HOST.getVarname(), host);
    }
    if (port != null) {
      conf.set(ConfVars.MCP_HTTP_PORT.getVarname(), port.toString());
    }
    // The tools read no storage of a partition, and the columns of every partition repeat the ones of the table
    MetastoreConf.setBoolVar(conf, ConfVars.METASTORE_CLIENT_FIELD_SCHEMA_FOR_PARTITIONS, true);
    // A search for columns stops within its budget between two calls of the Metastore: a call that hangs
    // must not hold the thread for the ten minutes the client waits by default
    if (conf.get(ConfVars.CLIENT_SOCKET_TIMEOUT.getVarname()) == null
        && conf.get(ConfVars.CLIENT_SOCKET_TIMEOUT.getHiveName()) == null) {
      MetastoreConf.setTimeVar(conf, ConfVars.CLIENT_SOCKET_TIMEOUT, 30, TimeUnit.SECONDS);
    }
    return conf;
  }

  // Hadoop reads one file at a time; a directory stands for its XML files, the ones named last winning.
  private static List<String> resources(String config) {
    var path = Paths.get(config);
    if (Files.notExists(path)) {
      throw new IllegalArgumentException("--conf must name an existing file or directory: " + config);
    }
    if (!Files.isDirectory(path)) {
      return List.of(config);
    }
    List<String> files;
    try (var entries = Files.list(path)) {
      files = entries.filter(file -> file.toString().endsWith(".xml")).map(java.nio.file.Path::toString).sorted().toList();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    if (files.isEmpty()) {
      throw new IllegalArgumentException("--conf names no XML file: " + config);
    }
    return files;
  }

  private static Transport transport(String name) {
    try {
      return Transport.valueOf(name.trim().toUpperCase(Locale.ROOT));
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException("Unknown transport: " + name);
    }
  }

  private static int port(String value) {
    int port;
    try {
      port = Integer.parseInt(value);
    } catch (NumberFormatException e) {
      throw new IllegalArgumentException("--port must be a whole number: " + value);
    }
    if (port < 0) {
      throw new IllegalArgumentException("--port must be a whole number: " + value);
    }
    if (port > 65535) {
      throw new IllegalArgumentException("--port must be between 0 and 65535: " + value);
    }
    return port;
  }
}
