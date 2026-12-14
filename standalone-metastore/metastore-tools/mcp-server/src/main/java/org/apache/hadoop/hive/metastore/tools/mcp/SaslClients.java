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
import org.apache.hadoop.hive.metastore.IMetaStoreClient;
import org.apache.hadoop.hive.metastore.api.MetaException;
import org.apache.hadoop.hive.metastore.client.builder.HiveMetaStoreClientBuilder;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;
import org.apache.hadoop.hive.metastore.utils.SecurityUtils;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.thrift.TException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.lang.reflect.UndeclaredThrowableException;
import java.security.PrivilegedExceptionAction;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * The clients of a Metastore with SASL. The login connects with its Kerberos credentials and asks
 * the Metastore for a delegation token for every other user. The Metastore then runs the calls of
 * that client as the user, the way it does for HiveServer2 with
 * {@code hive.server2.enable.doAs}. Every client of a user has a token of its own, which is
 * cancelled when the client closes.
 */
final class SaslClients implements ImpersonatingMetastoreAccess.Clients {
  /** The name under which the client of a user finds its token among the tokens of the user. */
  static final String TOKEN_SERVICE = "DelegationTokenForMcpServer";

  private static final Logger LOG = LoggerFactory.getLogger(SaslClients.class);

  /**
   * How long one attempt of the connection of the login waits for the Metastore at most: it only
   * gets and cancels tokens.
   */
  private static final long TOKEN_TIMEOUT_MILLIS = TimeUnit.SECONDS.toMillis(30);

  /** How long no token is asked for or cancelled after the Metastore failed such a call slowly. */
  private static final long PAUSE_NANOS = TimeUnit.MINUTES.toNanos(1);

  /** A call the Metastore takes this long to fail hangs or drops the packets. */
  private static final long SLOW_CALL_NANOS = TimeUnit.SECONDS.toNanos(5);

  /** Opens a client; called with the user of the client as the current user. */
  @FunctionalInterface
  interface Opener {
    IMetaStoreClient open(Configuration conf) throws MetaException;
  }

  private interface Action<T> {
    T run() throws TException, IOException;
  }

  private interface IssuerCall<T> {
    T run(IMetaStoreClient issuer) throws TException, IOException;
  }

  private final UserGroupInformation login;
  private final Configuration conf;
  /** The configuration of the connection of the login, which gets and cancels the tokens. */
  private final Configuration issuerConf;
  /** The configuration of the clients of the users; it names their token. */
  private final Configuration tokenConf;
  private final Opener loginOpener;
  private final Opener userOpener;
  /** The token of every open client of a user, by client. */
  private final Map<IMetaStoreClient, String> tokens = new ConcurrentHashMap<>();
  /** The tokens of the clients that are still being opened. */
  private final Set<String> unopened = ConcurrentHashMap.newKeySet();
  /**
   * Guards the connection that issues the tokens, whose calls run one at a time,
   * {@link #issuer} and the two collections of the tokens.
   */
  private final Object lock = new Object();
  /** The clock of the pause. */
  private final LongSupplier clock;
  private IMetaStoreClient issuer;
  private volatile boolean closed;
  /** Until when no call is made on the issuer after it failed slowly, and how it failed. */
  private volatile long pauseUntilNanos;
  private volatile TException pauseCause;

  SaslClients(UserGroupInformation login, Configuration conf) {
    this(login, conf,
        with -> new HiveMetaStoreClientBuilder(with, false).withRetry(null).threadSafe().build(),
        with -> new HiveMetaStoreClientBuilder(with, false).threadSafe().build());
  }

  SaslClients(UserGroupInformation login, Configuration conf, Opener loginOpener, Opener userOpener) {
    this(login, conf, loginOpener, userOpener, System::nanoTime);
  }

  SaslClients(UserGroupInformation login, Configuration conf, Opener loginOpener, Opener userOpener,
      LongSupplier clock) {
    this.login = login;
    this.conf = conf;
    this.loginOpener = loginOpener;
    this.userOpener = userOpener;
    this.clock = clock;
    issuerConf = new Configuration(conf);
    capTimeout(issuerConf, conf, ConfVars.CLIENT_SOCKET_TIMEOUT);
    capTimeout(issuerConf, conf, ConfVars.CLIENT_CONNECTION_TIMEOUT);
    // One lost call costs one attempt to connect again, not three rounds of them
    MetastoreConf.setLongVar(issuerConf, ConfVars.THRIFT_CONNECTION_RETRIES, 1);
    MetastoreConf.setLongVar(issuerConf, ConfVars.THRIFT_FAILURE_RETRIES, 1);
    MetastoreConf.setTimeVar(issuerConf, ConfVars.CLIENT_CONNECT_RETRY_DELAY, 0, TimeUnit.SECONDS);
    tokenConf = new Configuration(conf);
    MetastoreConf.setVar(tokenConf, ConfVars.TOKEN_SIGNATURE, TOKEN_SERVICE);
  }

  @Override
  public IMetaStoreClient open() throws MetaException {
    if (closed) {
      throw new IllegalStateException("The clients are closed");
    }
    UserGroupInformation user = currentUser();
    if (user.getRealUser() == null) {
      // The login reaches the Metastore with its own credentials
      try {
        return openAs(user, conf, loginOpener);
      } catch (IOException e) {
        throw cannotAct(user, e);
      }
    }
    String token = tokenFor(user.getUserName());
    UserGroupInformation withToken = UserGroupInformation.createProxyUser(user.getUserName(), login);
    IMetaStoreClient client;
    try {
      SecurityUtils.setTokenStr(withToken, token, TOKEN_SERVICE);
      client = openAs(withToken, tokenConf, userOpener);
    } catch (IOException e) {
      cancelTheTokenStillUnopened(token);
      throw cannotAct(withToken, e);
    } catch (MetaException | RuntimeException | Error e) {
      cancelTheTokenStillUnopened(token);
      throw e;
    }
    synchronized (lock) {
      tokens.put(client, token);
      unopened.remove(token);
    }
    return client;
  }

  @Override
  public void close(IMetaStoreClient client) {
    synchronized (lock) {
      // Taken and cancelled together, so that close() cannot miss the token in between
      String token = tokens.remove(client);
      if (token != null && !closed) {
        cancelHolding(token);
      }
    }
    client.close();
  }

  @Override
  public boolean reopensOnFailure() {
    return true;
  }

  @Override
  public void close() {
    synchronized (lock) {
      closed = true;
      // The clients still in a call close after this, when no connection is left to cancel with
      List<String> left = new ArrayList<>(tokens.values());
      left.addAll(unopened);
      for (String token : left) {
        if (isPaused()) {
          break;
        }
        cancelHolding(token);
      }
      tokens.clear();
      unopened.clear();
      if (issuer != null) {
        // The connection relogs in before it closes, which fails as soon as the keytab is gone
        try {
          issuer.close();
        } catch (Exception e) {
          LOG.warn("Unable to close the connection of the login to the Metastore: {}",
              MetadataTools.firstLine(e.toString()));
        }
        issuer = null;
      }
    }
  }

  private static UserGroupInformation currentUser() throws MetaException {
    try {
      return UserGroupInformation.getCurrentUser();
    } catch (IOException e) {
      MetaException failure = new MetaException("The current user is unknown: " + e);
      failure.initCause(e);
      throw failure;
    }
  }

  private static IMetaStoreClient openAs(UserGroupInformation user, Configuration with, Opener opener)
      throws MetaException, IOException {
    try {
      return as(user, () -> opener.open(with));
    } catch (TException e) {
      // The opener throws nothing but MetaException
      throw (MetaException) e;
    }
  }

  /** Asks the Metastore for a token that lets the login act as the user. */
  private String tokenFor(String user) throws MetaException {
    try {
      synchronized (lock) {
        if (closed) {
          throw new IllegalStateException("The clients are closed");
        }
        if (isPaused()) {
          throw paused();
        }
        return withTheIssuer(issuer -> {
          String token = issuer.getDelegationToken(user, login.getUserName());
          // From here on close() cancels the token, whichever way the opening of the client ends
          unopened.add(token);
          return token;
        });
      }
    } catch (TException e) {
      throw cannotGetToken(user, e);
    } catch (IOException e) {
      throw cannotAct(login, e);
    }
  }

  private MetaException cannotGetToken(String user, TException e) {
    String answer = MetadataTools.firstLine(e.getMessage());
    String message = "Unable to get a delegation token for " + user + " as " + login.getUserName() + ": " + answer;
    // The Metastore refuses the token itself only when the login may not act for the user
    if (answer.contains("not allowed to impersonate") || answer.contains("super-user")) {
      String proxy = "hadoop.proxyuser." + login.getShortUserName();
      message += ". The Metastore issues such a token when " + proxy + ".groups and " + proxy
          + ".hosts let the login act for other users";
    }
    MetaException failure = new MetaException(message + ".");
    failure.initCause(e);
    LOG.warn("{}", failure.getMessage());
    return failure;
  }

  private void cancelTheTokenStillUnopened(String token) {
    synchronized (lock) {
      if (!closed) {
        cancelHolding(token);
      }
    }
  }

  /** Cancels the token unless the Metastore failed slowly a moment ago; the caller holds {@link #lock}. */
  private void cancelHolding(String token) {
    unopened.remove(token);
    if (isPaused()) {
      return;
    }
    try {
      withTheIssuer(issuer -> {
        issuer.cancelDelegationToken(token);
        return null;
      });
    } catch (Exception e) {
      LOG.warn("Unable to cancel a delegation token of the Metastore: {}", MetadataTools.firstLine(e.toString()));
    }
  }

  /** Fails a get while the Metastore failed slowly a moment ago; the caller holds {@link #lock}. */
  private MetaException paused() {
    MetaException failure = new MetaException("the Metastore took too long to fail an earlier call for a token, "
        + "none is asked for a minute");
    failure.initCause(pauseCause);
    return failure;
  }

  // The clock may count from below zero, where no pause was ever set
  private boolean isPaused() {
    return pauseCause != null && clock.getAsLong() < pauseUntilNanos;
  }

  private static void capTimeout(Configuration to, Configuration from, ConfVars setting) {
    long timeout = MetastoreConf.getTimeVar(from, setting, TimeUnit.MILLISECONDS);
    // No timeout at all lets a Metastore that hangs hold every call for a token forever
    MetastoreConf.setTimeVar(to, setting, timeout <= 0 ? TOKEN_TIMEOUT_MILLIS : Math.min(timeout, TOKEN_TIMEOUT_MILLIS),
        TimeUnit.MILLISECONDS);
  }

  /**
   * Runs a call on the connection of the login that issues the tokens; the first call opens it.
   * The caller holds {@link #lock}. The calls carry no retry annotation, so the retrying client
   * connects again by itself after a lost connection.
   */
  private <T> T withTheIssuer(IssuerCall<T> call) throws TException, IOException {
    long start = clock.getAsLong();
    try {
      if (issuer == null) {
        issuer = as(login, () -> loginOpener.open(issuerConf));
      }
      return as(login, () -> call.run(issuer));
    } catch (TException | IOException | RuntimeException e) {
      if (clock.getAsLong() - start >= SLOW_CALL_NANOS) {
        pauseWith(e, clock.getAsLong() - start);
      }
      throw e;
    }
  }

  private void pauseWith(Exception failure, long takenNanos) {
    // A Metastore that hangs would take as long for every token, one call holding all the others
    pauseCause = failure instanceof TException answer ? answer : cannotAct(login, failure);
    pauseUntilNanos = clock.getAsLong() + PAUSE_NANOS;
    LOG.warn("The Metastore took {} s to fail a call for a delegation token; no token is asked for or "
        + "cancelled for a minute: {}", TimeUnit.NANOSECONDS.toSeconds(takenNanos),
        MetadataTools.firstLine(failure.toString()));
  }

  /**
   * Runs the action as the user: the client of the Metastore takes its user and its tokens from
   * the current one.
   */
  private static <T> T as(UserGroupInformation user, Action<T> action) throws TException, IOException {
    try {
      return user.doAs((PrivilegedExceptionAction<T>) action::run);
    } catch (UndeclaredThrowableException e) {
      // doAs wraps every checked exception of the action but IOException
      Throwable cause = e.getCause();
      if (cause instanceof TException failure) {
        throw failure;
      }
      throw new IOException(cause);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IOException("Interrupted while acting as " + user.getUserName(), e);
    }
  }

  private static MetaException cannotAct(UserGroupInformation user, Exception e) {
    MetaException failure = new MetaException("Unable to act as " + user.getUserName() + ": " + e);
    failure.initCause(e);
    return failure;
  }
}
