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

import io.modelcontextprotocol.server.transport.DefaultServerTransportSecurityValidator;
import io.modelcontextprotocol.server.transport.ServerHttpHeaderValidator;
import jakarta.servlet.DispatcherType;
import org.eclipse.jetty.ee11.servlet.FilterHolder;
import org.eclipse.jetty.ee11.servlet.ServletContextHandler;
import org.eclipse.jetty.ee11.servlet.ServletHolder;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.SecureRequestCustomizer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.component.LifeCycle;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import org.eclipse.jetty.util.thread.QueuedThreadPool;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.security.KeyStore;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Publishes the MCP server over Streamable HTTP on an embedded Jetty.
 */
public final class HttpTransport implements AutoCloseable {
  /** Path of the MCP endpoint below the context root. */
  public static final String ENDPOINT = "/mcp";

  // A tool call may run for minutes before the first byte of its answer is written.
  private static final long CONNECTION_IDLE_TIMEOUT = TimeUnit.MINUTES.toMillis(5);

  private static final Logger LOG = LoggerFactory.getLogger(HttpTransport.class);

  private final Server server;
  private final ServerConnector connector;
  private final String host;
  private final boolean tls;
  private final CountDownLatch stopped = new CountDownLatch(1);

  private HttpTransport(Server server, ServerConnector connector, String host, boolean tls) {
    this.server = server;
    this.connector = connector;
    this.host = host;
    this.tls = tls;
  }

  /**
   * Starts the listener.
   *
   * @param settings the listener settings
   * @param mcp the server to publish
   * @param security the security of the endpoint
   * @return the started transport
   * @throws Exception if the listener cannot be started
   */
  public static HttpTransport start(
      HttpSettings settings, MetadataMcpServer mcp, HttpSecurity security) throws Exception {
    QueuedThreadPool threads = new QueuedThreadPool(settings.maxThreads(), settings.minThreads(),
        toInt(settings.idleTimeout().toMillis()));
    threads.setName("hive-mcp-http");
    Server server = new Server(threads);
    HttpConfiguration http = new HttpConfiguration();
    // Do not leak information
    http.setSendServerVersion(false);
    http.setSendXPoweredBy(false);
    SslContextFactory.Server tls = settings.tls() == null ? null : sslContextFactory(settings.tls());
    if (tls != null) {
      http.setSecureScheme("https");
      http.addCustomizer(new SecureRequestCustomizer());
    }
    ServerConnector connector = tls == null
        ? new ServerConnector(server, new HttpConnectionFactory(http))
        : new ServerConnector(server, tls, new HttpConnectionFactory(http));
    connector.setHost(settings.host());
    connector.setPort(settings.port());
    connector.setReuseAddress(true);
    connector.setIdleTimeout(CONNECTION_IDLE_TIMEOUT);
    server.addConnector(connector);

    ServletContextHandler context = new ServletContextHandler(ServletContextHandler.NO_SESSIONS);
    context.setContextPath("/");
    ServletHolder servlet = new ServletHolder(DualEraServlet.of(mcp, ENDPOINT,
        headerValidator(settings.allowedOrigins(), settings.allowedHosts())));
    servlet.setAsyncSupported(true);
    context.addServlet(servlet, ENDPOINT);
    FilterHolder filter = new FilterHolder(security.filter());
    filter.setAsyncSupported(true);
    context.addFilter(filter, ENDPOINT, EnumSet.of(DispatcherType.REQUEST));
    security.servlets().forEach((path, published) -> context.addServlet(new ServletHolder(published), path));
    server.setHandler(context);
    HttpTransport transport = new HttpTransport(server, connector, settings.host(), tls != null);
    server.addEventListener(new LifeCycle.Listener() {
      @Override
      public void lifeCycleStopped(LifeCycle event) {
        transport.stopped.countDown();
      }
    });
    // A shutdown stops the listener, which also ends await
    server.setStopAtShutdown(true);
    server.start();
    if (tls != null) {
      http.setSecurePort(connector.getLocalPort());
    }
    LOG.info("MCP endpoint published on {}, bound to {}",
        endpointUri(settings.host(), connector.getLocalPort(), tls != null),
        settings.host() == null ? "every address" : settings.host());
    return transport;
  }

  /**
   * Waits until the listener is stopped.
   *
   * @throws InterruptedException if the waiting thread is interrupted
   */
  public void await() throws InterruptedException {
    stopped.await();
  }

  /**
   * Returns the URI of the MCP endpoint.
   *
   * @return the URI
   */
  public URI uri() {
    return endpointUri(host, port(), tls);
  }

  /**
   * Returns the port the listener is bound to.
   *
   * @return the port
   */
  public int port() {
    return connector.getLocalPort();
  }

  @Override
  public void close() {
    try {
      server.stop();
    } catch (Exception e) {
      throw new IllegalStateException("Unable to stop the HTTP listener", e);
    }
    server.destroy();
  }

  // The validator of the SDK refuses the Origin of a web page and the Host of a rebound name
  private static ServerHttpHeaderValidator headerValidator(List<String> origins, List<String> hosts) {
    return DefaultServerTransportSecurityValidator.builder().allowedOrigins(origins).allowedHosts(hosts).build();
  }

  private static SslContextFactory.Server sslContextFactory(TlsSettings tls) {
    SslContextFactory.Server ssl = new SslContextFactory.Server();
    ssl.setKeyStorePath(tls.keystorePath());
    ssl.setKeyStorePassword(tls.keystorePassword());
    ssl.setKeyStoreType(tls.keystoreType().isEmpty() ? KeyStore.getDefaultType() : tls.keystoreType());
    return ssl;
  }

  private static int toInt(long value) {
    return (int) Math.min(value, Integer.MAX_VALUE);
  }

  private static URI endpointUri(String host, int port, boolean tls) {
    boolean anyAddress = host == null || "0.0.0.0".equals(host);
    String name = anyAddress ? "localhost" : host;
    if (name.contains(":") && !name.startsWith("[")) {
      name = "[" + name + "]";
    }
    return URI.create((tls ? "https" : "http") + "://" + name + ":" + port + ENDPOINT);
  }
}
