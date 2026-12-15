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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.PrintStream;

/**
 * The entry point of the Metastore MCP server.
 */
public final class McpServerMain {
  private McpServerMain() {
  }

  public static void main(String[] args) {
    for (String arg : args) {
      if (arg.equals("--help") || arg.equals("-h")) {
        System.out.println(ServerSettings.USAGE);
        return;
      }
    }
    System.exit(run(args, System.err));
  }

  /**
   * Builds the server from the command line and the configuration, and serves until the transport
   * ends.
   *
   * @param args the command line
   * @param err where the failures are reported
   * @return the exit code: 0 when the server stopped, 1 when it could not run, 2 for a command
   *         line, a setting or an environment it cannot use
   */
  static int run(String[] args, PrintStream err) {
    ServerSettings settings;
    try {
      settings = ServerSettings.parse(args);
    } catch (IllegalArgumentException e) {
      return rejected(err, e);
    }
    // Over stdio the standard output carries the protocol alone. It is put aside before anything
    // else runs, so that whatever the libraries print or log, the console appenders included,
    // goes to standard error. The http transport does not write to it either.
    PrintStream protocol = System.out;
    System.setOut(System.err);
    // Kept out of a static field: a logger would start the logging backend before the line above.
    Logger log = LoggerFactory.getLogger(McpServerMain.class);
    Configuration conf;
    HttpSettings listener;
    HttpSecurity security;
    try {
      conf = settings.configure();
      ImpersonatingMetastoreAccess.requireWholeKeytab(conf);
      if (settings.transport(conf) == ServerSettings.Transport.STDIO) {
        // Over stdio the login is the only user, and an environment may name it as well as the OS does
        listener = null;
        security = null;
      } else {
        ImpersonatingMetastoreAccess.requireNoUserInEnvironment();
        listener = HttpSettings.from(conf);
        security = HttpSecurity.from(conf);
      }
    } catch (IllegalArgumentException e) {
      return rejected(err, e);
    } catch (IOException e) {
      return failed(err, log, e);
    }
    try {
      serve(conf, listener, security, protocol);
      return 0;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return 0;
    } catch (Exception e) {
      return failed(err, log, e);
    }
  }

  private static int rejected(PrintStream err, IllegalArgumentException e) {
    err.println(ServerSettings.USAGE);
    err.println(e.getMessage());
    return 2;
  }

  private static int failed(PrintStream err, Logger log, Exception e) {
    log.error("Unable to run the MCP server", e);
    err.println("Unable to run the MCP server: " + e.getMessage());
    return 1;
  }

  /**
   * Serves until the transport ends.
   *
   * @param conf the configuration, which names the Metastore
   * @param listener the settings of the HTTP listener; null serves over stdio
   * @param security the security of the endpoint
   * @param protocol where the stdio transport writes the protocol
   */
  private static void serve(Configuration conf, HttpSettings listener, HttpSecurity security,
      PrintStream protocol) throws Exception {
    try (ImpersonatingMetastoreAccess access = ImpersonatingMetastoreAccess.create(conf)) {
      MetadataMcpServer server =
          new MetadataMcpServer(version(), access, MetastoreDefaults.of(conf));
      if (listener == null) {
        new StdioTransport(server, System.in, protocol).run();
      } else {
        serveHttp(listener, server, security);
      }
    }
  }

  private static void serveHttp(HttpSettings settings, MetadataMcpServer server, HttpSecurity security)
      throws Exception {
    HttpTransport transport = HttpTransport.start(settings, server, security);
    try {
      transport.await();
    } catch (InterruptedException e) {
      // The JVM is not shutting down, so nothing else stops the listener
      transport.close();
      throw e;
    }
  }

  private static String version() {
    String version = McpServerMain.class.getPackage().getImplementationVersion();
    return version == null ? "dev" : version;
  }
}
