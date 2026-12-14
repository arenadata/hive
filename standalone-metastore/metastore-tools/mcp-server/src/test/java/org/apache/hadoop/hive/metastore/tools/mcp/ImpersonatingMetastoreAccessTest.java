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
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.thrift.TException;
import org.apache.thrift.transport.TTransportException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * Tests which user an operation runs as and what happens to the clients of the users.
 */
public class ImpersonatingMetastoreAccessTest {
  private static final Duration EXPIRY = Duration.ofMinutes(5);
  private static final Duration BEFORE_THE_EXPIRY = EXPIRY.minusMillis(1);
  private static final Duration AFTER_THE_EXPIRY = EXPIRY.plusMillis(1);
  private static final long ANY_USERS = 1000;

  private final UserGroupInformation login = UserGroupInformation.getLoginUser();
  private final List<IMetaStoreClient> opened = new CopyOnWriteArrayList<>();
  private final List<String> openedFor = new CopyOnWriteArrayList<>();
  private final AtomicInteger closed = new AtomicInteger();
  /** The clock of the idle expiry, advanced by hand. */
  private final AtomicLong nanoTime = new AtomicLong();
  private final AtomicReference<UserGroupInformation> current = new AtomicReference<>();
  /** A client per call, as long as the test does not ask for a pool. */
  private final ImpersonatingMetastoreAccess access =
      new ImpersonatingMetastoreAccess(login, this::open);
  private final List<ImpersonatingMetastoreAccess> pooled = new ArrayList<>();
  /** What a test closed, in order: a client of the Metastore, or the clients as a whole. */
  private final List<String> closings = new CopyOnWriteArrayList<>();
  /** The clients of a Metastore with SASL: a kept client that got lost is replaced. */
  private final ImpersonatingMetastoreAccess.Clients replaced = new ImpersonatingMetastoreAccess.Clients() {
    @Override
    public IMetaStoreClient open() throws MetaException {
      return ImpersonatingMetastoreAccessTest.this.open();
    }

    @Override
    public void close(IMetaStoreClient client) {
      closings.add("client");
      client.close();
    }

    @Override
    public boolean reopensOnFailure() {
      return true;
    }

    @Override
    public void close() {
      closings.add("clients");
    }
  };
  private final MetastoreOperation whoAmI = metastore -> {
    current.set(UserGroupInformation.getCurrentUser());
    return Map.of();
  };

  public ImpersonatingMetastoreAccessTest() throws Exception {
  }

  /** Whether the test gave the configuration of UserGroupInformation to the keytab login. */
  private boolean configured;

  @AfterEach
  public void close() {
    access.close();
    pooled.forEach(ImpersonatingMetastoreAccess::close);
    // The JVM keeps that configuration, and the other tests expect Hadoop security off
    if (configured) {
      UserGroupInformation.setConfiguration(new Configuration());
    }
  }

  @Test
  public void theServerLogsInFromItsOwnKeytab() {
    Configuration conf = secured();
    conf.set("hive.metastore.mcp.kerberos.principal", "mcp/server.example.com@EXAMPLE.COM");
    conf.set("hive.metastore.mcp.kerberos.keytab.file", "/nowhere/mcp.keytab");

    IOException failure = assertThrows(IOException.class, () -> create(conf));

    assertThat(failure.getMessage(), containsString("Unable to log in as mcp/server.example.com@EXAMPLE.COM "
        + "from the keytab of hive.metastore.mcp.kerberos.keytab.file, /nowhere/mcp.keytab"));
  }

  @Test
  public void theKeytabOfTheMetastoreIsNotUsedForTheLogin() throws Exception {
    // It belongs to the host of the Metastore, and the server may run on another one
    Configuration conf = secured();
    conf.set("hive.metastore.kerberos.principal", "hive/_HOST@EXAMPLE.COM");
    conf.set("metastore.kerberos.principal", "hive/_HOST@EXAMPLE.COM");
    conf.set("hive.metastore.kerberos.keytab.file", "/nowhere/hive.service.keytab");
    conf.set("metastore.kerberos.keytab.file", "/nowhere/hive.service.keytab");

    try (ImpersonatingMetastoreAccess created = create(conf)) {
      assertThat(created, is(notNullValue()));
    }
  }

  @Test
  public void theServerKeepsTheLoginOfItsUserWithoutAKeytab() throws Exception {
    try (ImpersonatingMetastoreAccess created = create(secured())) {
      assertThat(created, is(notNullValue()));
    }
  }

  @Test
  public void theKeytabIsIgnoredWithoutHadoopSecurity() throws Exception {
    Configuration conf = new Configuration(false);
    conf.set("hive.metastore.mcp.kerberos.principal", "mcp/_HOST@EXAMPLE.COM");
    conf.set("hive.metastore.mcp.kerberos.keytab.file", "/nowhere/mcp.keytab");

    try (ImpersonatingMetastoreAccess created = create(conf)) {
      assertThat(created, is(notNullValue()));
    }
  }

  @Test
  public void aPrincipalWithoutAKeytabIsRefused() {
    Configuration conf = secured();
    conf.set("hive.metastore.mcp.kerberos.principal", "mcp/_HOST@EXAMPLE.COM");

    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class, () -> create(conf));

    assertThat(refused.getMessage(), containsString("hive.metastore.mcp.kerberos.keytab.file is not configured"));
    assertThat(refused.getMessage(), containsString("hive.metastore.mcp.kerberos.principal"));
  }

  @Test
  public void aKeytabWithoutAPrincipalIsRefused() {
    Configuration conf = secured();
    conf.set("hive.metastore.mcp.kerberos.keytab.file", "/nowhere/mcp.keytab");

    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class, () -> create(conf));

    assertThat(refused.getMessage(), containsString("hive.metastore.mcp.kerberos.principal is not configured"));
    assertThat(refused.getMessage(), containsString("hive.metastore.mcp.kerberos.keytab.file"));
  }

  private ImpersonatingMetastoreAccess create(Configuration conf) throws IOException {
    configured = true;
    return ImpersonatingMetastoreAccess.create(conf);
  }

  private static Configuration secured() {
    Configuration conf = new Configuration(false);
    conf.set("hadoop.security.authentication", "kerberos");
    return conf;
  }

  @Test
  public void anOperationForAUserRunsAsAProxyUserOfTheLogin() throws Exception {
    access.read("alice", whoAmI);

    assertThat(current.get().getUserName(), is("alice"));
    assertThat(current.get().getRealUser(), is(login));
    verify(opened.get(0)).close();
  }

  @Test
  public void anOperationWithoutAUserRunsAsTheLogin() throws Exception {
    access.read(null, whoAmI);

    assertThat(current.get(), is(login));
    verify(opened.get(0)).close();
  }

  @Test
  public void theEnvironmentNamesNoUserOfTheClientsByDefault() {
    assertThat(ImpersonatingMetastoreAccess.userNamingVariable(null, null), is(nullValue()));
    assertThat(ImpersonatingMetastoreAccess.userNamingVariable("", null), is(nullValue()));
  }

  @Test
  public void theVariableNamingTheUserOfEveryClientIsReported() {
    assertThat(ImpersonatingMetastoreAccess.userNamingVariable("hive", null), is("HADOOP_USER_NAME"));
    assertThat(ImpersonatingMetastoreAccess.userNamingVariable(null, "hive"), is("HADOOP_PROXY_USER"));
    // The client reads an empty proxy user as a name, unlike an empty user name
    assertThat(ImpersonatingMetastoreAccess.userNamingVariable(null, ""), is("HADOOP_PROXY_USER"));
  }

  @Test
  public void theClientHasNoUserOfItsOwnByDefault() {
    assertThat(ImpersonatingMetastoreAccess.ownUserSetting(new Configuration(false)), is(nullValue()));
  }

  @Test
  public void theSettingGivingTheClientAUserOfItsOwnIsReported() {
    assertThat(ImpersonatingMetastoreAccess.ownUserSetting(setting(ConfVars.METASTORE_CLIENT_AUTH_MODE, "PLAIN")),
        is(ConfVars.METASTORE_CLIENT_AUTH_MODE.getHiveName()));
    assertThat(ImpersonatingMetastoreAccess.ownUserSetting(
        setting(ConfVars.METASTORE_CLIENT_THRIFT_TRANSPORT_MODE, "http")),
        is(ConfVars.METASTORE_CLIENT_THRIFT_TRANSPORT_MODE.getHiveName()));
    // Without it the client never names the user to the Metastore
    assertThat(ImpersonatingMetastoreAccess.ownUserSetting(setting(ConfVars.EXECUTE_SET_UGI, "false")),
        is(ConfVars.EXECUTE_SET_UGI.getHiveName()));
  }

  @Test
  public void aClientNamingTheUserItWasOpenedForNeedsNoUserOfItsOwn() {
    assertThat(ImpersonatingMetastoreAccess.ownUserSetting(setting(ConfVars.METASTORE_CLIENT_AUTH_MODE, "NOSASL")),
        is(nullValue()));
    assertThat(ImpersonatingMetastoreAccess.ownUserSetting(setting(ConfVars.METASTORE_CLIENT_AUTH_MODE, "kerberos")),
        is(nullValue()));
    assertThat(ImpersonatingMetastoreAccess.ownUserSetting(
        setting(ConfVars.METASTORE_CLIENT_THRIFT_TRANSPORT_MODE, "binary")), is(nullValue()));
    // The users of a Metastore with SASL are served with delegation tokens instead of set_ugi
    Configuration sasl = setting(ConfVars.USE_THRIFT_SASL, "true");
    assertThat(ImpersonatingMetastoreAccess.ownUserSetting(sasl), is(nullValue()));
    sasl.set(ConfVars.EXECUTE_SET_UGI.getHiveName(), "false");
    assertThat(ImpersonatingMetastoreAccess.ownUserSetting(sasl), is(nullValue()));
  }

  @Test
  public void theClientsOfAMetastoreWithSASLConnectWithDelegationToken() {
    assertThat(ImpersonatingMetastoreAccess.clientsOf(login, new Configuration(false)),
        is(not(instanceOf(SaslClients.class))));
    assertThat(ImpersonatingMetastoreAccess.clientsOf(login, setting(ConfVars.USE_THRIFT_SASL, "true")),
        is(instanceOf(SaslClients.class)));
  }

  private static Configuration setting(ConfVars var, String value) {
    Configuration conf = new Configuration(false);
    conf.set(var.getHiveName(), value);
    return conf;
  }

  @Test
  public void aFailingOperationStillClosesTheClient() throws Exception {
    TException failure = assertThrows(TException.class, () -> access.read("alice", failingCall()));

    assertThat(failure.getMessage(), is("table is gone"));
    verify(opened.get(0)).close();
  }

  @Test
  public void theAnswerOfTheOperationIsReturned() throws Exception {
    List<String> databases = List.of("default", "sales");

    assertThat(access.read("alice", metastore -> Map.of("databases", databases)),
        is(Map.of("databases", databases)));
  }

  @Test
  public void aClientIsKeptForTheNextCallOfItsUser() throws Exception {
    ImpersonatingMetastoreAccess pool = pool();
    List<IMetaStoreClient> used = new ArrayList<>();

    pool.read("alice", recording(used));
    nanoTime.set(BEFORE_THE_EXPIRY.toNanos());
    pool.read("alice", recording(used));

    assertThat(opened, hasSize(1));
    assertThat(used, everyItem(sameInstance(opened.get(0))));
    verify(opened.get(0), never()).close();
  }

  @Test
  public void everyUserHasAClientOfTheirOwnOpenedAsThatUser() throws Exception {
    ImpersonatingMetastoreAccess pool = pool();
    List<IMetaStoreClient> used = new ArrayList<>();

    pool.read("alice", recording(used));
    pool.read("bob", recording(used));
    pool.read("alice", recording(used));

    assertThat(opened, hasSize(2));
    assertThat(openedFor, is(List.of("alice", "bob")));
    assertThat(used, is(List.of(opened.get(0), opened.get(1), opened.get(0))));
  }

  @Test
  public void theLoginItselfDoesNotShareAClientWithAUserOfItsName() throws Exception {
    ImpersonatingMetastoreAccess pool = pool();

    pool.read(null, metastore -> Map.of());
    pool.read(login.getUserName(), metastore -> Map.of());

    assertThat(opened, hasSize(2));
  }

  @Test
  public void callsOfAUserRunningTogetherGetAClientEach() throws Exception {
    ImpersonatingMetastoreAccess pool = pool();
    List<IMetaStoreClient> used = new CopyOnWriteArrayList<>();
    CyclicBarrier together = new CyclicBarrier(2);

    runTogether(2, () -> pool.read("alice", together(together, used)));
    pool.read("alice", recording(used));

    assertThat(used.get(0), is(not(sameInstance(used.get(1)))));
    assertThat(used.subList(0, 2), hasItem(sameInstance(used.get(2))));
    assertThat(opened, hasSize(2));
  }

  @Test
  public void onlyAFewIdleClientsAreKeptForAUser() throws Exception {
    ImpersonatingMetastoreAccess pool = pool();
    int callers = ImpersonatingMetastoreAccess.IDLE_CLIENTS + 2;

    CyclicBarrier together = new CyclicBarrier(callers);
    runTogether(callers, () -> pool.read("alice", together(together, new CopyOnWriteArrayList<>())));
    pool.read("alice", metastore -> Map.of());

    assertThat(opened, hasSize(callers));
    assertThat(closed.get(), is(callers - ImpersonatingMetastoreAccess.IDLE_CLIENTS));
  }

  @Test
  public void aClientIsClosedOnceItHasBeenIdleForTheExpiry() throws Exception {
    ImpersonatingMetastoreAccess pool = pool();
    List<IMetaStoreClient> used = new ArrayList<>();
    pool.read("alice", recording(used));

    nanoTime.set(AFTER_THE_EXPIRY.toNanos());
    pool.read("alice", recording(used));

    assertThat(used, is(List.of(opened.get(0), opened.get(1))));
    assertThat(closed.get(), is(1));
  }

  @Test
  public void aUserAwayForTheExpiryLosesTheClient() throws Exception {
    ImpersonatingMetastoreAccess pool = pool();
    pool.read("bob", metastore -> Map.of());

    nanoTime.set(AFTER_THE_EXPIRY.toNanos());
    pool.read("alice", metastore -> Map.of());

    assertThat(opened, hasSize(2));
    assertThat(closed.get(), is(1));
  }

  @Test
  public void theUsersKeepingAClientAreLimitedToTheConfiguredNumber() throws Exception {
    ImpersonatingMetastoreAccess pool = pool(EXPIRY, 2);
    pool.read("alice", metastore -> Map.of());
    pool.read("bob", metastore -> Map.of());
    pool.read("carol", metastore -> Map.of());
    pool.read("bob", metastore -> Map.of());

    assertThat(opened, hasSize(3));
    assertThat(closed.get(), is(1));
  }

  @Test
  public void noClientIsKeptWhenTheExpiryIsZero() throws Exception {
    ImpersonatingMetastoreAccess pool = pool(Duration.ZERO, ANY_USERS);

    pool.read("alice", metastore -> Map.of());
    pool.read("alice", metastore -> Map.of());

    assertThat(opened, hasSize(2));
    assertThat(closed.get(), is(2));
  }

  @Test
  public void aClientThatCouldNotReachTheMetastoreIsClosed() throws Exception {
    ImpersonatingMetastoreAccess pool = pool();
    MetastoreOperation unreachable = metastore -> {
      throw new TTransportException("Connection refused");
    };
    assertThrows(TTransportException.class, () -> pool.read("alice", unreachable));

    pool.read("alice", metastore -> Map.of());

    assertThat(opened, hasSize(2));
    assertThat(closed.get(), is(1));
  }

  @Test
  public void aClientSurvivesAFailingOperation() throws Exception {
    ImpersonatingMetastoreAccess pool = pool();
    TException failure = assertThrows(TException.class, () -> pool.read("alice", failingCall()));

    pool.read("alice", metastore -> Map.of());

    assertThat(failure.getMessage(), is("table is gone"));
    assertThat(opened, hasSize(1));
    assertThat(closed.get(), is(0));
  }

  @Test
  public void stoppingTheAccessClosesTheKeptClients() throws Exception {
    ImpersonatingMetastoreAccess pool = pool();
    pool.read("alice", metastore -> Map.of());
    pool.read("bob", metastore -> Map.of());

    pool.close();

    assertThat(closed.get(), is(2));
    assertThrows(IllegalStateException.class, () -> pool.read("alice", metastore -> Map.of()));
  }

  @Test
  public void aCallLostWithAKeptClientRunsOnceMoreOnANewClientWhenClientsGetReplaced() throws Exception {
    ImpersonatingMetastoreAccess pool = pool(replaced);
    pool.read("alice", metastore -> Map.of());
    MetastoreOperation lostWithTheKeptClient = metastore -> {
      // The kept client lost the token it was opened with, a new client gets a fresh one
      if (metastore == opened.get(0)) {
        throw new TTransportException("SASL negotiation failure");
      }
      return Map.of("run again", true);
    };

    assertThat(pool.read("alice", lostWithTheKeptClient), is(Map.of("run again", true)));

    assertThat(opened, hasSize(2));
    assertThat(closings, is(List.of("client")));
  }

  @Test
  public void aCallLostWithANewClientIsNotRunAgain() throws Exception {
    ImpersonatingMetastoreAccess pool = pool(replaced);

    assertThrows(TTransportException.class, () -> pool.read("alice", metastore -> {
      throw new TTransportException("Connection refused");
    }));

    assertThat(opened, hasSize(1));
    assertThat(closings, is(List.of("client")));
  }

  @Test
  public void aCallLostOnBothClientsFailsWithTheSecondFailure() throws Exception {
    ImpersonatingMetastoreAccess pool = pool(replaced);
    pool.read("alice", metastore -> Map.of());

    TTransportException failure = assertThrows(TTransportException.class, () -> pool.read("alice", metastore -> {
      throw new TTransportException(metastore == opened.get(0) ? "SASL negotiation failure" : "Connection refused");
    }));

    assertThat(failure.getMessage(), is("Connection refused"));
    assertThat(opened, hasSize(2));
    assertThat(closings, is(List.of("client", "client")));
  }

  @Test
  public void aCallLostWithAKeptClientFailsWhenTheClientsDoNotReopen() throws Exception {
    ImpersonatingMetastoreAccess pool = pool();
    pool.read("alice", metastore -> Map.of());

    assertThrows(TTransportException.class, () -> pool.read("alice", metastore -> {
      throw new TTransportException("Connection refused");
    }));

    assertThat(opened, hasSize(1));
    assertThat(closed.get(), is(1));
  }

  @Test
  public void stoppingTheAccessClosesTheClientsAfterTheirClients() throws Exception {
    ImpersonatingMetastoreAccess pool = pool(replaced);
    pool.read("alice", metastore -> Map.of());

    pool.close();

    assertThat(closings, is(List.of("client", "clients")));
  }

  @Test
  public void aSlowCloseOfAnEvictedUserHoldsNoCall() throws Exception {
    HeldClose slow = new HeldClose();
    // One user keeps clients, so bob evicts alice
    ImpersonatingMetastoreAccess pool = pool(slow, EXPIRY, 1);
    pool.read("alice", metastore -> Map.of());
    CountDownLatch inFlight = new CountDownLatch(1);
    CountDownLatch finish = new CountDownLatch(1);
    ExecutorService threads = Executors.newFixedThreadPool(4);
    try {
      // One call of alice takes the idle client and stays in flight, another leaves a client of its own idle
      Future<?> alices = threads.submit(() -> pool.read("alice", inFlightUntil(inFlight, finish)));
      assertTrue(inFlight.await(30, TimeUnit.SECONDS));
      pool.read("alice", metastore -> Map.of());
      Future<?> evicting = threads.submit(() -> pool.read("bob", metastore -> Map.of()));
      assertTrue(slow.closing.await(30, TimeUnit.SECONDS));

      // Neither the call of alice still in flight nor a later call waits for the closing
      finish.countDown();
      alices.get(10, TimeUnit.SECONDS);
      threads.submit(() -> pool.read("bob", metastore -> Map.of())).get(10, TimeUnit.SECONDS);

      slow.goOn.countDown();
      evicting.get(30, TimeUnit.SECONDS);
    } finally {
      threads.shutdownNow();
    }

    assertThat(closed.get(), is(2));
  }

  @Test
  public void aSlowCloseOfAClientPutBackHoldsNoOtherCallOfTheUser() throws Exception {
    HeldClose slow = new HeldClose();
    ImpersonatingMetastoreAccess pool = pool(slow, EXPIRY, 1);
    CountDownLatch firstInFlight = new CountDownLatch(1);
    CountDownLatch secondInFlight = new CountDownLatch(1);
    CountDownLatch firstMayFinish = new CountDownLatch(1);
    CountDownLatch secondMayFinish = new CountDownLatch(1);
    ExecutorService threads = Executors.newFixedThreadPool(3);
    try {
      Future<?> first = threads.submit(() -> pool.read("alice", inFlightUntil(firstInFlight, firstMayFinish)));
      assertTrue(firstInFlight.await(30, TimeUnit.SECONDS));
      Future<?> second = threads.submit(() -> pool.read("alice", inFlightUntil(secondInFlight, secondMayFinish)));
      assertTrue(secondInFlight.await(30, TimeUnit.SECONDS));
      // bob evicts the pool of alice while both calls of alice are in flight
      pool.read("bob", metastore -> Map.of());
      firstMayFinish.countDown();
      assertTrue(slow.closing.await(30, TimeUnit.SECONDS));

      // The other call of alice puts its client back without waiting for that closing
      secondMayFinish.countDown();
      second.get(10, TimeUnit.SECONDS);

      slow.goOn.countDown();
      first.get(30, TimeUnit.SECONDS);
    } finally {
      threads.shutdownNow();
    }

    assertThat(closed.get(), is(2));
  }

  @Test
  public void aSlowCloseOfAnExpiredClientHoldsNoOtherCallOfTheUser() throws Exception {
    HeldClose slow = new HeldClose();
    ImpersonatingMetastoreAccess pool = pool(slow, EXPIRY, ANY_USERS);
    CountDownLatch firstInFlight = new CountDownLatch(1);
    CountDownLatch secondInFlight = new CountDownLatch(1);
    CountDownLatch firstMayFinish = new CountDownLatch(1);
    CountDownLatch secondMayFinish = new CountDownLatch(1);
    CountDownLatch thirdInFlight = new CountDownLatch(1);
    CountDownLatch thirdMayFinish = new CountDownLatch(1);
    ExecutorService threads = Executors.newFixedThreadPool(4);
    try {
      // A burst of alice leaves an old client idle next to a fresh one, in a pool that stays
      Future<?> first = threads.submit(() -> pool.read("alice", inFlightUntil(firstInFlight, firstMayFinish)));
      assertTrue(firstInFlight.await(30, TimeUnit.SECONDS));
      Future<?> second = threads.submit(() -> pool.read("alice", inFlightUntil(secondInFlight, secondMayFinish)));
      assertTrue(secondInFlight.await(30, TimeUnit.SECONDS));
      firstMayFinish.countDown();
      first.get(30, TimeUnit.SECONDS);
      nanoTime.set(Duration.ofMinutes(1).toNanos());
      secondMayFinish.countDown();
      second.get(30, TimeUnit.SECONDS);
      nanoTime.set(Duration.ofMinutes(2).toNanos());
      pool.read("alice", metastore -> Map.of());
      nanoTime.set(EXPIRY.plusMillis(1).toNanos());

      // A call of alice takes the fresh client, the next one has to close the expired one first
      Future<?> third = threads.submit(() -> pool.read("alice", inFlightUntil(thirdInFlight, thirdMayFinish)));
      assertTrue(thirdInFlight.await(30, TimeUnit.SECONDS));
      Future<?> expiring = threads.submit(() -> pool.read("alice", metastore -> Map.of()));
      assertTrue(slow.closing.await(30, TimeUnit.SECONDS));

      // The call of alice that is in flight puts its client back without waiting for that closing
      thirdMayFinish.countDown();
      third.get(10, TimeUnit.SECONDS);

      slow.goOn.countDown();
      expiring.get(30, TimeUnit.SECONDS);
    } finally {
      threads.shutdownNow();
    }
  }

  @Test
  public void aClientThatFailsToCloseDoesNotFailTheCall() throws Exception {
    ImpersonatingMetastoreAccess access =
        new ImpersonatingMetastoreAccess(login, failingFirstClose(), Duration.ZERO, 0, nanoTime::get);
    pooled.add(access);

    assertThat(access.read("alice", metastore -> Map.of("answer", 1)), is(Map.of("answer", 1)));
  }

  @Test
  public void aClientThatFailsToCloseDoesNotKeepTheOthersOpen() throws Exception {
    // One user keeps clients, so bob evicts alice
    ImpersonatingMetastoreAccess pool = pool(failingFirstClose(), EXPIRY, 1);
    CyclicBarrier burst = new CyclicBarrier(3);
    runTogether(3, () -> pool.read("alice", together(burst, new ArrayList<>())));

    pool.read("bob", metastore -> Map.of());

    // Three clients were idle, the closing of one of them failed
    assertThat(closed.get(), is(2));
  }

  /** Clients whose first closing fails; every other closing closes the client. */
  private ImpersonatingMetastoreAccess.Clients failingFirstClose() {
    AtomicInteger toFail = new AtomicInteger(1);
    return new ImpersonatingMetastoreAccess.Clients() {
      @Override
      public IMetaStoreClient open() throws MetaException {
        return ImpersonatingMetastoreAccessTest.this.open();
      }

      @Override
      public void close(IMetaStoreClient client) {
        if (toFail.getAndDecrement() > 0) {
          throw new IllegalStateException("The transport is closed already");
        }
        client.close();
      }
    };
  }

  /** Clients whose first closing waits until the test opens {@link #goOn}. */
  private final class HeldClose implements ImpersonatingMetastoreAccess.Clients {
    private final CountDownLatch closing = new CountDownLatch(1);
    private final CountDownLatch goOn = new CountDownLatch(1);
    private final AtomicInteger held = new AtomicInteger();

    @Override
    public IMetaStoreClient open() throws MetaException {
      return ImpersonatingMetastoreAccessTest.this.open();
    }

    @Override
    public void close(IMetaStoreClient client) {
      if (held.getAndIncrement() == 0) {
        closing.countDown();
        try {
          goOn.await(30, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
        }
      }
      client.close();
    }
  }

  private ImpersonatingMetastoreAccess pool() {
    return pool(this::open);
  }

  private ImpersonatingMetastoreAccess pool(Duration expiry, long users) {
    return pool(this::open, expiry, users);
  }

  private ImpersonatingMetastoreAccess pool(ImpersonatingMetastoreAccess.Clients clients) {
    return pool(clients, EXPIRY, ANY_USERS);
  }

  private ImpersonatingMetastoreAccess pool(ImpersonatingMetastoreAccess.Clients clients, Duration expiry, long users) {
    ImpersonatingMetastoreAccess pool = new ImpersonatingMetastoreAccess(login, clients, expiry, users, nanoTime::get);
    pooled.add(pool);
    return pool;
  }

  private IMetaStoreClient open() throws MetaException {
    IMetaStoreClient client = Mockito.mock(IMetaStoreClient.class);
    Mockito.doAnswer(call -> {
      closed.incrementAndGet();
      return null;
    }).when(client).close();
    opened.add(client);
    try {
      openedFor.add(UserGroupInformation.getCurrentUser().getUserName());
    } catch (IOException e) {
      MetaException failure = new MetaException("The current user is unknown");
      failure.initCause(e);
      throw failure;
    }
    return client;
  }

  private static MetastoreOperation failingCall() {
    return metastore -> {
      throw new TException("table is gone");
    };
  }

  private static MetastoreOperation recording(List<IMetaStoreClient> used) {
    return metastore -> {
      used.add(metastore);
      return Map.of();
    };
  }

  /** A call that tells it is in flight and returns once it may. */
  private static MetastoreOperation inFlightUntil(CountDownLatch inFlight, CountDownLatch mayFinish) {
    return metastore -> {
      inFlight.countDown();
      mayFinish.await(30, TimeUnit.SECONDS);
      return Map.of();
    };
  }

  /** Waits until every call is in flight, so that the calls certainly run together. */
  private static MetastoreOperation together(CyclicBarrier barrier, List<IMetaStoreClient> used) {
    return metastore -> {
      used.add(metastore);
      barrier.await(30, TimeUnit.SECONDS);
      return Map.of();
    };
  }

  private static void runTogether(int callers, Callable<?> call) throws Exception {
    ExecutorService threads = Executors.newFixedThreadPool(callers);
    try {
      List<Future<?>> results = new ArrayList<>();
      for (int i = 0; i < callers; i++) {
        results.add(threads.submit(call));
      }
      for (Future<?> result : results) {
        result.get(30, TimeUnit.SECONDS);
      }
    } finally {
      threads.shutdownNow();
    }
  }
}
