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

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.RemovalCause;
import com.github.benmanes.caffeine.cache.Ticker;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.hive.metastore.IMetaStoreClient;
import org.apache.hadoop.hive.metastore.api.MetaException;
import org.apache.hadoop.hive.metastore.client.builder.HiveMetaStoreClientBuilder;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;
import org.apache.hadoop.security.SecurityUtil;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.thrift.transport.TTransportException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.lang.reflect.UndeclaredThrowableException;
import java.security.PrivilegedExceptionAction;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;

/**
 * Runs every operation as the user of the request: a proxy user of the login of this process when
 * the request names one, the login itself otherwise. The Metastore decides whether the login may
 * act for the user.
 *
 * Every user has a pool of Metastore clients, each opened as that user. A client goes back to its
 * pool after the call, and is closed once it has been idle for the configured time or once the
 * user is away for that long.
 */
final class ImpersonatingMetastoreAccess implements MetastoreAccess, AutoCloseable {
  @FunctionalInterface
  interface Clients extends AutoCloseable {
    /** Opens a client; called with the user of the request as the current user. */
    IMetaStoreClient open() throws MetaException;

    /** Closes a client of {@link #open()}; a client may hold more than its connection. */
    default void close(IMetaStoreClient client) {
      client.close();
    }

    /**
     * Whether a kept client may lose its right to connect again while the Metastore stays
     * reachable. A call lost with such a client runs once more on a new one.
     */
    default boolean reopensOnFailure() {
      return false;
    }

    /**
     * Closes what the clients share, once the access stopped serving. A client may still be in a
     * call; it is closed when the call ends.
     */
    @Override
    default void close() {
    }
  }

  private static final Logger LOG = LoggerFactory.getLogger(ImpersonatingMetastoreAccess.class);

  /** Idle clients kept for one user; the rest of a burst is closed as its calls end. */
  static final int IDLE_CLIENTS = 4;

  private static final String USER_NAME = "HADOOP_USER_NAME";
  private static final String PROXY_USER = "HADOOP_PROXY_USER";

  private final UserGroupInformation login;
  private final Clients clients;
  /** Null keeps no client: every call opens its own. */
  private final Cache<Identity, Pool> pools;
  /** The pools the cache evicted, whose idle clients wait here to be closed. */
  private final Queue<Pool> evicted = new ConcurrentLinkedQueue<>();
  private final long expiryNanos;
  private final Ticker clock;
  private volatile boolean closed;

  ImpersonatingMetastoreAccess(UserGroupInformation login, Clients clients) {
    this(login, clients, Duration.ZERO, 0, Ticker.systemTicker());
  }

  /**
   * Keeps the clients of the users in pools.
   *
   * @param login the user the process runs as
   * @param clients opens a client
   * @param expiry how long an idle client is kept; zero or less keeps none
   * @param users how many users keep clients; the one away the longest loses the clients first
   * @param clock the nanosecond clock the expiry is measured with
   */
  ImpersonatingMetastoreAccess(UserGroupInformation login, Clients clients, Duration expiry, long users,
      Ticker clock) {
    this.login = login;
    this.clients = clients;
    this.expiryNanos = expiry.toNanos();
    this.clock = clock;
    this.pools = expiry.isZero() || expiry.isNegative() ? null : Caffeine.newBuilder()
        .maximumSize(users)
        .expireAfterAccess(expiryNanos, TimeUnit.NANOSECONDS)
        .ticker(clock)
        // A direct executor hands an evicted pool over where the eviction happens
        .executor(Runnable::run)
        .removalListener((Identity identity, Pool pool, RemovalCause cause) -> evicted.add(pool))
        .build();
  }

  /**
   * Creates the access to the Metastore of the configuration. With Hadoop security on, it logs
   * in from the keytab when {@code hive.metastore.mcp.kerberos.principal} and
   * {@code hive.metastore.mcp.kerberos.keytab.file} are both set, and keeps the login of the
   * process otherwise, which Hadoop takes from the ticket cache if there is one. The clients of
   * a user are kept for {@code hive.metastore.mcp.client.cache.expiry} and the users keeping
   * them are at most {@code hive.metastore.mcp.client.cache.num}.
   *
   * @param conf the configuration
   * @return the access
   * @throws IOException if the login fails
   * @throws IllegalArgumentException if only one of the two settings of the keytab is set
   */
  static ImpersonatingMetastoreAccess create(Configuration conf) throws IOException {
    requireWholeKeytab(conf);
    UserGroupInformation.setConfiguration(conf);
    loginFromKeytab(conf);
    UserGroupInformation login = UserGroupInformation.getLoginUser();
    return new ImpersonatingMetastoreAccess(login, clientsOf(login, conf),
        Duration.ofMillis(MetastoreConf.getTimeVar(conf, ConfVars.MCP_CLIENT_CACHE_EXPIRY, TimeUnit.MILLISECONDS)),
        MetastoreConf.getLongVar(conf, ConfVars.MCP_CLIENT_CACHE_SIZE), Ticker.systemTicker());
  }

  /**
   * The clients for the users the access serves. With SASL every user but the login connects
   * with a delegation token of the login.
   */
  static Clients clientsOf(UserGroupInformation login, Configuration conf) {
    if (MetastoreConf.getBoolVar(conf, ConfVars.USE_THRIFT_SASL)) {
      return new SaslClients(login, conf);
    }
    return () -> new HiveMetaStoreClientBuilder(conf, false).withRetry(null).threadSafe().build();
  }

  // The server often runs on another host than the Metastore, where the keytab of the Metastore is not at hand
  private static void loginFromKeytab(Configuration conf) throws IOException {
    String principal = MetastoreConf.getVar(conf, ConfVars.MCP_KERBEROS_PRINCIPAL).trim();
    String keytab = MetastoreConf.getVar(conf, ConfVars.MCP_KERBEROS_KEYTAB_FILE).trim();
    if (!UserGroupInformation.isSecurityEnabled() || principal.isEmpty()) {
      return;
    }
    String service = SecurityUtil.getServerPrincipal(principal, "0.0.0.0");
    try {
      UserGroupInformation.loginUserFromKeytab(service, keytab);
    } catch (IOException e) {
      throw new IOException("Unable to log in as " + service + " from the keytab of "
          + ConfVars.MCP_KERBEROS_KEYTAB_FILE.getHiveName() + ", " + keytab + ": " + e.getMessage(), e);
    }
  }

  /**
   * Checks that the principal and the keytab file of the server are set together.
   *
   * @param conf the configuration
   * @throws IllegalArgumentException if only one of them is set
   */
  static void requireWholeKeytab(Configuration conf) {
    boolean principalSet = !MetastoreConf.getVar(conf, ConfVars.MCP_KERBEROS_PRINCIPAL).trim().isEmpty();
    boolean keytabSet = !MetastoreConf.getVar(conf, ConfVars.MCP_KERBEROS_KEYTAB_FILE).trim().isEmpty();
    if (principalSet == keytabSet) {
      return;
    }
    ConfVars missing = principalSet ? ConfVars.MCP_KERBEROS_KEYTAB_FILE : ConfVars.MCP_KERBEROS_PRINCIPAL;
    throw new IllegalArgumentException(missing.getHiveName() + " is not configured: the keytab login takes "
        + ConfVars.MCP_KERBEROS_PRINCIPAL.getHiveName() + " and " + ConfVars.MCP_KERBEROS_KEYTAB_FILE.getHiveName()
        + " together");
  }

  /**
   * Checks that the environment names no user for the Metastore client: HADOOP_USER_NAME and
   * HADOOP_PROXY_USER make every client connect as one user, whoever of the users of the server
   * opened it.
   *
   * @throws IllegalArgumentException if the environment names the user
   */
  static void requireNoUserInEnvironment() {
    String proxyUser = System.getenv(PROXY_USER);
    if (proxyUser == null) {
      proxyUser = System.getProperty(PROXY_USER);
    }
    String variable = userNamingVariable(System.getenv(USER_NAME), proxyUser);
    if (variable != null) {
      throw new IllegalArgumentException(variable
          + " is set: every user would reach the Metastore as the user it names. Unset it.");
    }
  }

  /**
   * Returns the setting that gives the Metastore client a user of its own, or null when the
   * client acts as the user it was opened for. A client with a user of its own cannot serve the
   * users of a shared server: it fails for them, or connects as that one user for all of them.
   * A Metastore with SASL is no such case: its users are served with delegation tokens.
   *
   * @param conf the configuration
   */
  static String ownUserSetting(Configuration conf) {
    // With SASL the client sends no set_ugi at all: it has the token of the user instead
    if (!MetastoreConf.getBoolVar(conf, ConfVars.USE_THRIFT_SASL)
        && !MetastoreConf.getBoolVar(conf, ConfVars.EXECUTE_SET_UGI)) {
      return ConfVars.EXECUTE_SET_UGI.getHiveName();
    }
    if ("PLAIN".equalsIgnoreCase(MetastoreConf.getVar(conf, ConfVars.METASTORE_CLIENT_AUTH_MODE))) {
      return ConfVars.METASTORE_CLIENT_AUTH_MODE.getHiveName();
    }
    String transportMode = MetastoreConf.getVar(conf, ConfVars.METASTORE_CLIENT_THRIFT_TRANSPORT_MODE);
    return "http".equalsIgnoreCase(transportMode) ? ConfVars.METASTORE_CLIENT_THRIFT_TRANSPORT_MODE.getHiveName()
        : null;
  }

  /**
   * Returns the variable that makes the client of the Metastore connect as one user, or null.
   *
   * @param userName the value of HADOOP_USER_NAME, which the client reads only when not empty
   * @param proxyUser the value of HADOOP_PROXY_USER
   * @return the name of the variable, or null
   */
  static String userNamingVariable(String userName, String proxyUser) {
    if (userName != null && !userName.isEmpty()) {
      return USER_NAME;
    }
    return proxyUser == null ? null : PROXY_USER;
  }

  @Override
  public Map<String, Object> read(String user, MetastoreOperation operation) throws Exception {
    if (closed) {
      throw new IllegalStateException("The Metastore access is closed");
    }
    UserGroupInformation ugi = user == null ? login : UserGroupInformation.createProxyUser(user, login);
    try {
      return ugi.doAs((PrivilegedExceptionAction<Map<String, Object>>) () -> {
        if (pools == null) {
          IMetaStoreClient client = clients.open();
          try {
            return operation.run(client);
          } finally {
            closeAll(clients, List.of(client));
          }
        }
        Pool pool = pools.get(new Identity(user), identity -> new Pool(clients));
        drainEvicted();
        IMetaStoreClient client = pool.lease(expiryNanos, clock.read());
        if (client == null) {
          return run(clients.open(), operation, pool);
        }
        try {
          return run(client, operation, pool);
        } catch (TTransportException e) {
          if (!clients.reopensOnFailure()) {
            throw e;
          }
          // The kept client does not connect again by itself: a new one brings a token of its own
          return run(clients.open(), operation, pool);
        }
      });
    } catch (UndeclaredThrowableException e) {
      // doAs wraps every checked exception of the operation but IOException and InterruptedException
      Throwable cause = e.getCause();
      if (cause instanceof Exception exception) {
        throw exception;
      }
      throw (Error) cause;
    }
  }

  /** Runs the call on the client and puts the client back, unless it lost the Metastore. */
  private Map<String, Object> run(IMetaStoreClient client, MetastoreOperation operation, Pool pool)
      throws Exception {
    boolean connected = true;
    try {
      return operation.run(client);
    } catch (TTransportException e) {
      // The client did not reach the Metastore, not even by reconnecting
      connected = false;
      throw e;
    } finally {
      if (connected) {
        pool.keep(client, clock.read());
      } else {
        closeAll(clients, List.of(client));
      }
      pools.cleanUp();
      // Closing a client can be a call to the Metastore, which must not run under the lock of the cache
      drainEvicted();
    }
  }

  /**
   * Closes the clients one by one: one that fails to close neither fails the call it served
   * nor keeps the others open.
   */
  private static void closeAll(Clients clients, List<IMetaStoreClient> toClose) {
    for (IMetaStoreClient client : toClose) {
      try {
        clients.close(client);
      } catch (Exception e) {
        LOG.warn("Unable to close a Metastore client: {}", MetadataTools.firstLine(e.toString()));
      }
    }
  }

  /** Closes the idle clients of the pools the cache evicted. */
  private void drainEvicted() {
    Pool pool;
    while ((pool = evicted.poll()) != null) {
      pool.drain();
    }
  }

  @Override
  public void close() {
    closed = true;
    if (pools != null) {
      pools.asMap().values().forEach(Pool::drain);
      pools.invalidateAll();
      drainEvicted();
    }
    clients.close();
  }

  /**
   * The idle clients of one user. Closing a client can be a call to the Metastore, so none runs
   * under the monitor of the pool.
   */
  private static final class Pool {
    private final Clients clients;
    private final Deque<Idle> idle = new ArrayDeque<>();
    private boolean drained;

    private Pool(Clients clients) {
      this.clients = clients;
    }

    /** Takes the client idle the shortest, after closing the ones idle for the expiry. */
    IMetaStoreClient lease(long expiryNanos, long now) {
      IMetaStoreClient client = null;
      List<IMetaStoreClient> expired = new ArrayList<>();
      synchronized (this) {
        for (Idle next = idle.pollFirst(); next != null; next = idle.pollFirst()) {
          if (now - next.idleSinceNanos() < expiryNanos) {
            client = next.client();
            break;
          }
          expired.add(next.client());
        }
      }
      closeAll(clients, expired);
      return client;
    }

    /** Puts a client back for the next call, unless the pool is drained or full. */
    void keep(IMetaStoreClient client, long now) {
      IMetaStoreClient toClose = null;
      synchronized (this) {
        if (drained || idle.size() == IDLE_CLIENTS) {
          toClose = client;
        } else {
          idle.addFirst(new Idle(client, now));
        }
      }
      if (toClose != null) {
        closeAll(clients, List.of(toClose));
      }
    }

    /**
     * Closes the idle clients outside the monitor, so that a slow close holds no call of this
     * pool; those in a call are closed when they come back.
     */
    void drain() {
      List<IMetaStoreClient> toClose;
      synchronized (this) {
        drained = true;
        toClose = idle.stream().map(Idle::client).toList();
        idle.clear();
      }
      closeAll(clients, toClose);
    }
  }

  private record Idle(IMetaStoreClient client, long idleSinceNanos) {
  }

  /** The user the clients belong to; a null user is the login itself. */
  private record Identity(String user) {
  }
}
