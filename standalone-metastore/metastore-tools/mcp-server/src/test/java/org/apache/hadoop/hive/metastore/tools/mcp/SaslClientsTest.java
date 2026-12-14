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
import org.apache.hadoop.hive.metastore.conf.MetastoreConf;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;
import org.apache.hadoop.hive.metastore.security.DelegationTokenIdentifier;
import org.apache.hadoop.hive.metastore.utils.SecurityUtils;
import org.apache.hadoop.io.Text;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.hadoop.security.token.Token;
import org.apache.thrift.TException;
import org.apache.thrift.transport.TTransportException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.IOException;
import java.lang.reflect.UndeclaredThrowableException;
import java.nio.charset.StandardCharsets;
import java.security.PrivilegedExceptionAction;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;

/**
 * Tests with which credential the clients of a Metastore with SASL connect.
 */
public class SaslClientsTest {
  private static final String SIGNATURE = ConfVars.TOKEN_SIGNATURE.getVarname();
  private static final long HALF_A_MINUTE = TimeUnit.SECONDS.toMillis(30);
  /** How long the Metastore takes to fail a call when it hangs. */
  private static final long A_SLOW_FAILURE = Duration.ofSeconds(61).toNanos();

  private final UserGroupInformation login = UserGroupInformation.getLoginUser();
  /** The connection of the login, which issues the tokens. */
  private final IMetaStoreClient issuer = Mockito.mock(IMetaStoreClient.class);
  /** The tokens the Metastore issued, in their order. */
  private final List<String> issued = new CopyOnWriteArrayList<>();
  /** The clients of the users, as the opener returned them. */
  private final List<IMetaStoreClient> userClients = new CopyOnWriteArrayList<>();
  /** The user each client was opened as. */
  private final List<UserGroupInformation> openedAs = new CopyOnWriteArrayList<>();
  /** The configuration each client was opened with. */
  private final List<Configuration> openedWith = new CopyOnWriteArrayList<>();
  /** The token each client of a user found among the tokens of its user. */
  private final List<String> found = new CopyOnWriteArrayList<>();
  private final List<UserGroupInformation> askedAs = new CopyOnWriteArrayList<>();
  private final List<String> cancelled = new CopyOnWriteArrayList<>();
  private final List<UserGroupInformation> cancelledAs = new CopyOnWriteArrayList<>();
  /** The clock of the pause, advanced by hand. */
  private final AtomicLong nanoTime = new AtomicLong();
  /** Tells the tokens of one user apart. */
  private final AtomicInteger sequence = new AtomicInteger();
  private final Configuration conf = new Configuration(false);
  private MetaException openingFailure;
  private RuntimeException unexpectedOpeningFailure;
  private Error openingError;
  private RuntimeException closingFailure;
  /** Makes the opener of the users wait until it is opened. */
  private CountDownLatch openingWaits;
  private CountDownLatch openingStarted;
  private SaslClients clients;

  public SaslClientsTest() throws IOException {
  }

  @BeforeEach
  public void openClients() throws Exception {
    Mockito.doAnswer(call -> {
      askedAs.add(UserGroupInformation.getCurrentUser());
      return issue(call.getArgument(0));
    }).when(issuer).getDelegationToken(anyString(), anyString());
    Mockito.doAnswer(call -> {
      cancelledAs.add(UserGroupInformation.getCurrentUser());
      cancelled.add(call.getArgument(0));
      return null;
    }).when(issuer).cancelDelegationToken(anyString());
    clients = new SaslClients(login, conf, this::open, this::open, nanoTime::get);
  }

  @AfterEach
  public void closeClients() {
    clients.close();
  }

  @Test
  public void theClientOfAUserIsOpenedWithADelegationTokenOfTheLogin() throws Exception {
    as(proxy("alice"), clients::open);

    assertThat(askedAs, contains(login));
    Mockito.verify(issuer).getDelegationToken("alice", login.getUserName());
    // The login opened its connection first, then the user its client
    assertThat(openedAs, hasSize(2));
    assertThat(openedAs.get(0), is(login));
    UserGroupInformation withToken = openedAs.get(1);
    assertThat(withToken.getUserName(), is("alice"));
    assertThat(withToken.getRealUser().getUserName(), is(login.getUserName()));
    assertThat(tokensOf(withToken), is(List.of(served(issued.get(0)))));
    // The Metastore client finds the token by the signature of its configuration
    assertThat(found, is(List.of(served(issued.get(0)))));
    assertThat(MetastoreConf.getVar(openedWith.get(1), ConfVars.TOKEN_SIGNATURE), is(SaslClients.TOKEN_SERVICE));
    // The configuration of the server itself names no token
    assertThat(MetastoreConf.getVar(conf, ConfVars.TOKEN_SIGNATURE), is(""));
  }

  @Test
  public void theConnectionOfTheLoginWaitsForHalfAMinuteAtMostAndConnectsOnceMore() throws Exception {
    as(proxy("alice"), clients::open);
    Configuration issuerConf = openedWith.get(0);

    // It only gets and cancels tokens, and a Metastore that hangs must not hold a client closing
    assertThat(MetastoreConf.getTimeVar(issuerConf, ConfVars.CLIENT_SOCKET_TIMEOUT, TimeUnit.MILLISECONDS),
        is(HALF_A_MINUTE));
    assertThat(MetastoreConf.getTimeVar(issuerConf, ConfVars.CLIENT_CONNECTION_TIMEOUT, TimeUnit.MILLISECONDS),
        is(HALF_A_MINUTE));
    // A lost call costs one attempt to connect again, with no rounds and no pauses around it
    assertThat(MetastoreConf.getIntVar(issuerConf, ConfVars.THRIFT_CONNECTION_RETRIES), is(1));
    assertThat(MetastoreConf.getIntVar(issuerConf, ConfVars.THRIFT_FAILURE_RETRIES), is(1));
    assertThat(MetastoreConf.getTimeVar(issuerConf, ConfVars.CLIENT_CONNECT_RETRY_DELAY, TimeUnit.SECONDS), is(0L));
    // The clients of the users keep the settings of the configuration
    assertThat(MetastoreConf.getTimeVar(openedWith.get(1), ConfVars.CLIENT_SOCKET_TIMEOUT, TimeUnit.SECONDS),
        is(600L));
    assertThat(MetastoreConf.getIntVar(openedWith.get(1), ConfVars.THRIFT_CONNECTION_RETRIES), is(3));
    assertThat(MetastoreConf.getTimeVar(openedWith.get(1), ConfVars.CLIENT_CONNECT_RETRY_DELAY, TimeUnit.SECONDS),
        is(1L));
  }

  @Test
  public void aShorterTimeoutOfTheConfigurationHoldsForTheConnectionOfTheLogin() throws Exception {
    conf.set(ConfVars.CLIENT_SOCKET_TIMEOUT.getVarname(), "5");
    conf.set(ConfVars.CLIENT_CONNECTION_TIMEOUT.getVarname(), "2");
    clients = new SaslClients(login, conf, this::open, this::open, nanoTime::get);

    as(proxy("alice"), clients::open);

    assertThat(MetastoreConf.getTimeVar(openedWith.get(0), ConfVars.CLIENT_SOCKET_TIMEOUT, TimeUnit.MILLISECONDS),
        is(5_000L));
    assertThat(
        MetastoreConf.getTimeVar(openedWith.get(0), ConfVars.CLIENT_CONNECTION_TIMEOUT, TimeUnit.MILLISECONDS),
        is(2_000L));
  }

  @Test
  public void aConnectionWithoutATimeoutStillWaitsForHalfAMinuteAtMost() throws Exception {
    conf.set(ConfVars.CLIENT_SOCKET_TIMEOUT.getVarname(), "0");
    conf.set(ConfVars.CLIENT_CONNECTION_TIMEOUT.getVarname(), "0");
    clients = new SaslClients(login, conf, this::open, this::open, nanoTime::get);

    as(proxy("alice"), clients::open);

    assertThat(MetastoreConf.getTimeVar(openedWith.get(0), ConfVars.CLIENT_SOCKET_TIMEOUT, TimeUnit.MILLISECONDS),
        is(HALF_A_MINUTE));
    assertThat(
        MetastoreConf.getTimeVar(openedWith.get(0), ConfVars.CLIENT_CONNECTION_TIMEOUT, TimeUnit.MILLISECONDS),
        is(HALF_A_MINUTE));
  }

  @Test
  public void theLoginOpensItsClientWithoutAToken() throws Exception {
    IMetaStoreClient client = as(login, clients::open);

    assertThat(client, is(sameInstance(issuer)));
    Mockito.verify(issuer, never()).getDelegationToken(anyString(), anyString());
    assertThat(openedAs, contains(login));
    assertThat(openedWith.get(0), is(sameInstance(conf)));
    assertThat(found, is(empty()));
  }

  @Test
  public void theLoginOpensItsConnectionOnce() throws Exception {
    as(proxy("alice"), clients::open);
    as(proxy("bob"), clients::open);

    assertThat(openedAs.stream().filter(login::equals).count(), is(1L));
    Mockito.verify(issuer).getDelegationToken("alice", login.getUserName());
    Mockito.verify(issuer).getDelegationToken("bob", login.getUserName());
  }

  @Test
  public void theLoginOpensItsConnectionOnceHoweverManyUsersConnectTogether() throws Exception {
    CountDownLatch opening = new CountDownLatch(1);
    CountDownLatch goOn = new CountDownLatch(1);
    AtomicInteger openings = new AtomicInteger();
    try (SaslClients together = new SaslClients(login, conf, with -> {
      if (with.get(SIGNATURE) == null) {
        openings.incrementAndGet();
        opening.countDown();
        await(goOn);
      }
      return open(with);
    }, this::open, nanoTime::get)) {
      ExecutorService threads = Executors.newFixedThreadPool(8);
      try {
        List<Future<IMetaStoreClient>> results = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
          results.add(threads.submit(() -> as(proxy("alice"), together::open)));
        }
        assertTrue(opening.await(30, TimeUnit.SECONDS));
        // Whoever comes next waits for the connection of the login
        Thread.sleep(200);
        assertThat(openings.get(), is(1));
        goOn.countDown();
        for (Future<IMetaStoreClient> result : results) {
          result.get(30, TimeUnit.SECONDS);
        }
      } finally {
        threads.shutdownNow();
      }
    }

    assertThat(openings.get(), is(1));
    assertThat(userClients, hasSize(8));
    Mockito.verify(issuer, times(8)).getDelegationToken("alice", login.getUserName());
  }

  @Test
  public void closingTheClientOfAUserCancelsItsTokenAsTheLogin() throws Exception {
    IMetaStoreClient client = as(proxy("alice"), clients::open);

    // The closing comes from wherever the client was used: the login cancels the token
    as(proxy("carol"), () -> {
      clients.close(client);
      return null;
    });

    Mockito.verify(userClients.get(0)).close();
    assertThat(cancelled, is(List.of(issued.get(0))));
    assertThat(cancelledAs, contains(login));
  }

  @Test
  public void closingTheClientOfTheLoginCancelsNoToken() throws Exception {
    IMetaStoreClient client = as(login, clients::open);

    clients.close(client);

    Mockito.verify(issuer).close();
    Mockito.verify(issuer, never()).cancelDelegationToken(anyString());
  }

  @Test
  public void aClientThatFailsToCloseStillHasItsTokenCancelled() throws Exception {
    closingFailure = new IllegalStateException("The transport is closed already");
    IMetaStoreClient client = as(proxy("alice"), clients::open);

    assertThrows(IllegalStateException.class, () -> clients.close(client));

    assertThat(cancelled, is(List.of(issued.get(0))));
  }

  @Test
  public void aClientClosedTwiceCancelsItsTokenOnce() throws Exception {
    IMetaStoreClient client = as(proxy("alice"), clients::open);

    clients.close(client);
    clients.close(client);

    Mockito.verify(client, times(2)).close();
    assertThat(cancelled, is(List.of(issued.get(0))));
  }

  @Test
  public void aRefusedTokenNamesTheUserTheLoginAndTheProxySettings() throws Exception {
    String refusal = "User: " + login.getShortUserName() + " (renewer) is not allowed to impersonate alice";
    Mockito.when(issuer.getDelegationToken("alice", login.getUserName())).thenThrow(new MetaException(refusal));

    MetaException failure = assertThrows(MetaException.class, () -> as(proxy("alice"), clients::open));

    assertThat(failure.getMessage(), containsString("delegation token for alice"));
    assertThat(failure.getMessage(), containsString(login.getUserName()));
    assertThat(failure.getMessage(), containsString("hadoop.proxyuser." + login.getShortUserName() + ".groups"));
    assertThat(failure.getMessage(), containsString("hadoop.proxyuser." + login.getShortUserName() + ".hosts"));
    // The first line of the answer of the Metastore tells what went wrong
    assertThat(failure.getMessage(), containsString("is not allowed to impersonate alice"));
    assertThat(failure.getCause().getMessage(), is(refusal));
    assertThat(userClients, is(empty()));
    assertThat(cancelled, is(empty()));
  }

  @Test
  public void aMetastoreThatIsAwayIsNotTakenForARefusedLogin() throws Exception {
    String away = "Could not connect to meta store using any of the URIs provided. Most recent failure: "
        + "org.apache.thrift.transport.TTransportException: java.net.ConnectException: Connection refused";
    Mockito.when(issuer.getDelegationToken("alice", login.getUserName())).thenThrow(new MetaException(away));

    MetaException failure = assertThrows(MetaException.class, () -> as(proxy("alice"), clients::open));

    assertThat(failure.getMessage(), containsString(away));
    assertThat(failure.getMessage(), not(containsString("hadoop.proxyuser")));
  }

  @Test
  public void aClientThatCouldNotBeOpenedCancelsItsToken() throws Exception {
    openingFailure = new MetaException("SASL negotiation failure");

    MetaException failure = assertThrows(MetaException.class, () -> as(proxy("alice"), clients::open));

    assertThat(failure, is(sameInstance(openingFailure)));
    assertThat(cancelled, is(List.of(issued.get(0))));
  }

  @Test
  public void anOpenerThatFailsUnexpectedlyCancelsTheToken() throws Exception {
    unexpectedOpeningFailure = new IllegalStateException("No such SASL mechanism");

    assertThrows(IllegalStateException.class, () -> as(proxy("alice"), clients::open));

    assertThat(cancelled, is(List.of(issued.get(0))));
  }

  @Test
  public void anErrorFromTheOpenerCancelsTheToken() throws Exception {
    openingError = new NoClassDefFoundError("org/apache/thrift/transport/TSaslClientTransport");

    assertThrows(NoClassDefFoundError.class, () -> as(proxy("alice"), clients::open));

    assertThat(cancelled, is(List.of(issued.get(0))));
  }

  @Test
  public void aSlowFailurePausesTheCancels() throws Exception {
    IMetaStoreClient alices = as(proxy("alice"), clients::open);
    IMetaStoreClient bobs = as(proxy("bob"), clients::open);
    Mockito.doAnswer(call -> {
      cancelled.add(call.getArgument(0));
      nanoTime.addAndGet(A_SLOW_FAILURE);
      throw new TException("Read timed out");
    }).when(issuer).cancelDelegationToken(anyString());

    clients.close(alices);
    clients.close(bobs);

    // The second cancel would only wait for the Metastore as the first did
    assertThat(cancelled, is(List.of(issued.get(0))));

    nanoTime.addAndGet(Duration.ofMinutes(2).toNanos());
    clients.close(as(proxy("carol"), clients::open));

    // The cancel that was skipped is not made up for: the client that held the token is gone
    assertThat(cancelled, is(List.of(issued.get(0), issued.get(2))));
  }

  @Test
  public void aFailedCancelDoesNotFailTheClose() throws Exception {
    Mockito.doThrow(new TException("Connection refused")).when(issuer).cancelDelegationToken(anyString());
    IMetaStoreClient client = as(proxy("alice"), clients::open);

    clients.close(client);
    // A Metastore that fails at once gets the cancel of the next client all the same
    clients.close(as(proxy("bob"), clients::open));

    Mockito.verify(userClients.get(0)).close();
    Mockito.verify(issuer, times(2)).cancelDelegationToken(anyString());
  }

  @Test
  public void aSlowFailureMakesTheNextTokensFailAtOnce() throws Exception {
    Mockito.when(issuer.getDelegationToken("alice", login.getUserName())).thenAnswer(call -> {
      nanoTime.addAndGet(A_SLOW_FAILURE);
      throw new MetaException("Read timed out");
    });
    MetaException slow = assertThrows(MetaException.class, () -> as(proxy("alice"), clients::open));
    assertThat(slow.getMessage(), containsString("Read timed out"));

    // The users that come next would only queue behind the same slow failure
    MetaException failure = assertThrows(MetaException.class, () -> as(proxy("bob"), clients::open));

    assertThat(failure.getMessage(), containsString("delegation token for bob"));
    assertThat(failure.getMessage(), containsString("took too long"));
    Mockito.verify(issuer, never()).getDelegationToken("bob", login.getUserName());
    assertThat(userClients, is(empty()));

    nanoTime.addAndGet(Duration.ofMinutes(2).toNanos());
    as(proxy("bob"), clients::open);

    assertThat(userClients, hasSize(1));
  }

  @Test
  public void aMetastoreThatFailsAtOnceIsAskedAgainForTheNextUser() throws Exception {
    Mockito.when(issuer.getDelegationToken("alice", login.getUserName()))
        .thenThrow(new MetaException("Connection refused"));

    assertThrows(MetaException.class, () -> as(proxy("alice"), clients::open));
    as(proxy("bob"), clients::open);

    Mockito.verify(issuer).getDelegationToken("bob", login.getUserName());
    assertThat(userClients, hasSize(1));
  }

  @Test
  public void aSlowAnswerPausesNothing() throws Exception {
    Mockito.when(issuer.getDelegationToken("alice", login.getUserName())).thenAnswer(call -> {
      nanoTime.addAndGet(A_SLOW_FAILURE);
      return issue("alice");
    });

    as(proxy("alice"), clients::open);
    as(proxy("bob"), clients::open);

    Mockito.verify(issuer).getDelegationToken("bob", login.getUserName());
    assertThat(userClients, hasSize(2));
  }

  @Test
  public void aSlowFailedGetPausesTheCancelsToo() throws Exception {
    IMetaStoreClient client = as(proxy("alice"), clients::open);
    Mockito.when(issuer.getDelegationToken("bob", login.getUserName())).thenAnswer(call -> {
      nanoTime.addAndGet(A_SLOW_FAILURE);
      throw new MetaException("Read timed out");
    });
    assertThrows(MetaException.class, () -> as(proxy("bob"), clients::open));

    clients.close(client);

    Mockito.verify(issuer, never()).cancelDelegationToken(anyString());
  }

  @Test
  public void aGetInsideThePauseNamesThePauseAndNotTheFailureOfAnotherUser() throws Exception {
    Mockito.when(issuer.getDelegationToken("alice", login.getUserName())).thenAnswer(call -> {
      nanoTime.addAndGet(A_SLOW_FAILURE);
      throw new MetaException("User: " + login.getShortUserName() + " (renewer) is not allowed to impersonate alice");
    });
    assertThrows(MetaException.class, () -> as(proxy("alice"), clients::open));

    MetaException failure = assertThrows(MetaException.class, () -> as(proxy("bob"), clients::open));

    assertThat(failure.getMessage(), containsString("delegation token for bob"));
    assertThat(failure.getMessage(), containsString("took too long"));
    assertThat(failure.getMessage(), not(containsString("impersonate")));
    assertThat(failure.getMessage(), not(containsString("hadoop.proxyuser")));
    // The failure that started the pause stays reachable for the log
    assertThat(failure.getCause().getCause().getMessage(), containsString("is not allowed to impersonate alice"));
  }

  @Test
  public void aClockBelowZeroPausesNothing() throws Exception {
    nanoTime.set(-TimeUnit.DAYS.toNanos(1));
    clients = new SaslClients(login, conf, this::open, this::open, nanoTime::get);

    as(proxy("alice"), clients::open);

    assertThat(userClients, hasSize(1));
  }

  @Test
  public void closingInsideThePauseCancelsNothing() throws Exception {
    IMetaStoreClient client = as(proxy("alice"), clients::open);
    as(proxy("bob"), clients::open);
    Mockito.doAnswer(call -> {
      nanoTime.addAndGet(A_SLOW_FAILURE);
      throw new TException("Read timed out");
    }).when(issuer).cancelDelegationToken(anyString());
    clients.close(client);

    clients.close();

    // No connection answers, so the token of the client still open is left to the Metastore to expire
    Mockito.verify(issuer, times(1)).cancelDelegationToken(anyString());
    Mockito.verify(issuer).close();
  }

  @Test
  public void closingTheClientsCancelsTheTokensOfTheClientsStillInACall() throws Exception {
    IMetaStoreClient client = as(proxy("alice"), clients::open);

    clients.close();

    // Such a client is closed by the call that uses it
    Mockito.verify(client, never()).close();
    assertThat(cancelled, is(List.of(issued.get(0))));
    Mockito.verify(issuer).close();
  }

  @Test
  public void closingTheClientsCancelsTheTokenOfAClientStillBeingOpened() throws Exception {
    openingWaits = new CountDownLatch(1);
    openingStarted = new CountDownLatch(1);
    ExecutorService threads = Executors.newSingleThreadExecutor();
    try {
      Future<IMetaStoreClient> opening = threads.submit(() -> as(proxy("alice"), clients::open));
      assertTrue(openingStarted.await(30, TimeUnit.SECONDS));

      clients.close();

      assertThat(cancelled, is(List.of(issued.get(0))));
      openingWaits.countDown();
      IMetaStoreClient client = opening.get(30, TimeUnit.SECONDS);
      clients.close(client);

      // The token is cancelled once, by the stop
      assertThat(cancelled, is(List.of(issued.get(0))));
      Mockito.verify(client).close();
    } finally {
      threads.shutdownNow();
    }
  }

  @Test
  public void closingTheClientsClosesTheConnectionOfTheLoginAndRefusesNewClients() throws Exception {
    as(proxy("alice"), clients::open);

    clients.close();

    Mockito.verify(issuer).close();
    assertThrows(IllegalStateException.class, () -> as(proxy("bob"), clients::open));
    assertThrows(IllegalStateException.class, () -> as(login, clients::open));
  }

  @Test
  public void thePoolOfAUserKeepsOneClientAndItsTokenUntilTheClientIsLost() throws Exception {
    ImpersonatingMetastoreAccess access =
        new ImpersonatingMetastoreAccess(login, clients, Duration.ofMinutes(5), 1000, nanoTime::get);
    MetastoreOperation whoIsThere = metastore -> Map.of("client", metastore);
    access.read("alice", whoIsThere);
    access.read("alice", whoIsThere);
    Mockito.verify(issuer, times(1)).getDelegationToken("alice", login.getUserName());
    assertThat(userClients, hasSize(1));
    MetastoreOperation lostWithTheKeptClient = metastore -> {
      // The kept client lost the connection it was opened with
      if (metastore == userClients.get(0)) {
        throw new TTransportException("SASL negotiation failure");
      }
      return Map.of("run again", true);
    };

    assertThat(access.read("alice", lostWithTheKeptClient), is(Map.of("run again", true)));

    Mockito.verify(issuer, times(2)).getDelegationToken("alice", login.getUserName());
    // The token of the lost client is cancelled at once, the other when the access stops
    assertThat(cancelled, is(List.of(issued.get(0))));
    access.close();
    assertThat(cancelled, is(List.of(issued.get(0), issued.get(1))));
  }

  /** The opener of the tests: the login gets the mocked issuer, a user a client of its own. */
  private IMetaStoreClient open(Configuration with) throws MetaException {
    try {
      openedAs.add(UserGroupInformation.getCurrentUser());
    } catch (IOException e) {
      MetaException failure = new MetaException("The current user is unknown");
      failure.initCause(e);
      throw failure;
    }
    openedWith.add(with);
    if (with.get(SIGNATURE) == null) {
      return issuer;
    }
    try {
      found.add(SecurityUtils.getTokenStrForm(SaslClients.TOKEN_SERVICE));
    } catch (IOException e) {
      MetaException failure = new MetaException("The current user is unknown");
      failure.initCause(e);
      throw failure;
    }
    if (openingWaits != null) {
      openingStarted.countDown();
      await(openingWaits);
    }
    if (openingFailure != null) {
      throw openingFailure;
    }
    if (unexpectedOpeningFailure != null) {
      throw unexpectedOpeningFailure;
    }
    if (openingError != null) {
      throw openingError;
    }
    IMetaStoreClient client = Mockito.mock(IMetaStoreClient.class);
    if (closingFailure != null) {
      Mockito.doThrow(closingFailure).when(client).close();
    }
    userClients.add(client);
    return client;
  }

  private static void await(CountDownLatch latch) throws MetaException {
    try {
      latch.await(30, TimeUnit.SECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      MetaException failure = new MetaException("Interrupted while opening a client");
      failure.initCause(e);
      throw failure;
    }
  }

  private UserGroupInformation proxy(String user) {
    return UserGroupInformation.createProxyUser(user, login);
  }

  private static <T> T as(UserGroupInformation user, Callable<T> call) throws Exception {
    try {
      return user.doAs((PrivilegedExceptionAction<T>) call::call);
    } catch (UndeclaredThrowableException e) {
      throw (Exception) e.getCause();
    }
  }

  /** The tokens of a user, as the Metastore hands them out. */
  private static List<String> tokensOf(UserGroupInformation user) throws IOException {
    List<String> tokens = new ArrayList<>();
    for (Token<?> token : user.getTokens()) {
      tokens.add(token.encodeToUrlString());
    }
    return tokens;
  }

  /** The Metastore issues a token for the user. */
  private String issue(String owner) throws IOException {
    String token = token(owner);
    issued.add(token);
    return token;
  }

  /** A token as the Metastore hands it out, with the user as its owner; no two are alike. */
  private String token(String owner) throws IOException {
    return token(owner, new Text());
  }

  /** The same token among the tokens of a user, which names the service it is for. */
  private static String served(String token) throws IOException {
    Token<DelegationTokenIdentifier> served = new Token<>();
    served.decodeFromUrlString(token);
    served.setService(new Text(SaslClients.TOKEN_SERVICE));
    return served.encodeToUrlString();
  }

  private String token(String owner, Text service) throws IOException {
    DelegationTokenIdentifier identifier =
        new DelegationTokenIdentifier(new Text(owner), new Text("hive"), new Text("hive"));
    identifier.setSequenceNumber(sequence.incrementAndGet());
    return new Token<>(identifier.getBytes(), "secret".getBytes(StandardCharsets.UTF_8), identifier.getKind(), service)
        .encodeToUrlString();
  }
}
