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

import java.io.IOException;
import java.lang.reflect.UndeclaredThrowableException;
import java.security.PrivilegedExceptionAction;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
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
  /** Opens a client; called with the user of the request as the current user. */
  @FunctionalInterface
  interface Clients {
    IMetaStoreClient open() throws MetaException;
  }

  /** Idle clients kept for one user; the rest of a burst is closed as its calls end. */
  static final int IDLE_CLIENTS = 4;

  private static final String USER_NAME = "HADOOP_USER_NAME";
  private static final String PROXY_USER = "HADOOP_PROXY_USER";

  private final UserGroupInformation login;
  private final Clients clients;
  /** Null keeps no client: every call opens its own. */
  private final Cache<Identity, Pool> pools;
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
        // A direct executor drains an evicted pool where the eviction happens
        .executor(Runnable::run)
        .removalListener((Identity identity, Pool pool, RemovalCause cause) -> pool.drain())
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
    return new ImpersonatingMetastoreAccess(UserGroupInformation.getLoginUser(),
        () -> new HiveMetaStoreClientBuilder(conf, false).withRetry(null).threadSafe().build(),
        Duration.ofMillis(MetastoreConf.getTimeVar(conf, ConfVars.MCP_CLIENT_CACHE_EXPIRY, TimeUnit.MILLISECONDS)),
        MetastoreConf.getLongVar(conf, ConfVars.MCP_CLIENT_CACHE_SIZE), Ticker.systemTicker());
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
   *
   * @param conf the configuration
   */
  static String ownUserSetting(Configuration conf) {
    if (!MetastoreConf.getBoolVar(conf, ConfVars.EXECUTE_SET_UGI)) {
      return ConfVars.EXECUTE_SET_UGI.getHiveName();
    }
    if ("PLAIN".equalsIgnoreCase(MetastoreConf.getVar(conf, ConfVars.METASTORE_CLIENT_AUTH_MODE))) {
      return ConfVars.METASTORE_CLIENT_AUTH_MODE.getHiveName();
    }
    if (MetastoreConf.getBoolVar(conf, ConfVars.USE_THRIFT_SASL)) {
      return ConfVars.USE_THRIFT_SASL.getHiveName();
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
          try (IMetaStoreClient client = clients.open()) {
            return operation.run(client);
          }
        }
        Pool pool = pools.get(new Identity(user), identity -> new Pool());
        IMetaStoreClient client = pool.lease(expiryNanos, clock.read());
        if (client == null) {
          client = clients.open();
        }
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
            client.close();
          }
          pools.cleanUp();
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

  @Override
  public void close() {
    closed = true;
    if (pools != null) {
      pools.asMap().values().forEach(Pool::drain);
      pools.invalidateAll();
    }
  }

  /** The idle clients of one user. */
  private static final class Pool {
    private final Deque<Idle> idle = new ArrayDeque<>();
    private boolean drained;

    /** Takes the client idle the shortest, after closing the ones idle for the expiry. */
    synchronized IMetaStoreClient lease(long expiryNanos, long now) {
      for (Idle next = idle.pollFirst(); next != null; next = idle.pollFirst()) {
        if (now - next.idleSinceNanos() < expiryNanos) {
          return next.client();
        }
        next.client().close();
      }
      return null;
    }

    /** Puts a client back for the next call, unless the pool is drained or full. */
    synchronized void keep(IMetaStoreClient client, long now) {
      if (drained || idle.size() == IDLE_CLIENTS) {
        client.close();
      } else {
        idle.addFirst(new Idle(client, now));
      }
    }

    /** Closes the idle clients; those in a call are closed when they come back. */
    synchronized void drain() {
      drained = true;
      for (Idle next : idle) {
        next.client().close();
      }
      idle.clear();
    }
  }

  private record Idle(IMetaStoreClient client, long idleSinceNanos) {
  }

  /** The user the clients belong to; a null user is the login itself. */
  private record Identity(String user) {
  }
}
