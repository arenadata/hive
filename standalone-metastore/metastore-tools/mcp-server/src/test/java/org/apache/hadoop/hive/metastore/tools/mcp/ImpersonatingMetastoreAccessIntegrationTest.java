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
import org.apache.hadoop.hive.metastore.TUGIBasedProcessor;
import org.apache.hadoop.hive.metastore.api.ThriftHiveMetastore.Iface;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;
import org.apache.hadoop.hive.metastore.security.TUGIContainingTransport;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.thrift.TApplicationException;
import org.apache.thrift.protocol.TBinaryProtocol;
import org.apache.thrift.server.TThreadPoolServer;
import org.apache.thrift.transport.TServerSocket;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.ServerSocket;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

/**
 * Runs the access the server builds from a configuration against a Thrift endpoint of this JVM,
 * with the real Metastore client. The endpoint has the Thrift layer of the Metastore and answers
 * every call with the user the call reaches it as.
 */
public class ImpersonatingMetastoreAccessIntegrationTest {
  /** Connections the clients opened: every one of them starts with set_ugi. */
  private static final AtomicInteger connections = new AtomicInteger();

  private static ExecutorService workers;
  private static TThreadPoolServer metastore;
  private static int port;

  @BeforeAll
  public static void startMetastore() throws Exception {
    workers = Executors.newCachedThreadPool(runnable -> {
      Thread thread = new Thread(runnable, "metastore-of-the-access-test");
      thread.setDaemon(true);
      return thread;
    });
    ServerSocket socket = new ServerSocket(0);
    port = socket.getLocalPort();
    long maxMessageSize = MetastoreConf.getSizeVar(MetastoreConf.newMetastoreConf(),
        ConfVars.THRIFT_METASTORE_CLIENT_MAX_MESSAGE_SIZE);
    metastore = new TThreadPoolServer(new TThreadPoolServer.Args(new TServerSocket(socket))
        .processor(new TUGIBasedProcessor<>(answeringWithTheUser()))
        .transportFactory(new TUGIContainingTransport.Factory())
        .protocolFactory(new TBinaryProtocol.Factory())
        .inputProtocolFactory(new TBinaryProtocol.Factory(true, true, (int) maxMessageSize, maxMessageSize))
        .executorService(workers));
    Thread serving = new Thread(metastore::serve, "metastore-of-the-access-test");
    serving.setDaemon(true);
    serving.start();
  }

  @AfterAll
  public static void stopMetastore() {
    metastore.stop();
    workers.shutdownNow();
  }

  @Test
  public void theLoginReadsAsItself() throws Exception {
    try (ImpersonatingMetastoreAccess access = ImpersonatingMetastoreAccess.create(client())) {
      assertThat(usersOf(access, null), is(List.of(UserGroupInformation.getLoginUser().getShortUserName())));
    }
  }

  @Test
  public void aUserReadsAsAProxyUserOfTheLogin() throws Exception {
    try (ImpersonatingMetastoreAccess access = ImpersonatingMetastoreAccess.create(client())) {
      assertThat(usersOf(access, "alice"), is(List.of("alice")));
      assertThat(usersOf(access, null), is(List.of(UserGroupInformation.getLoginUser().getShortUserName())));
    }
  }

  @Test
  public void theCallsOfAUserShareOneClient() throws Exception {
    int before = connections.get();
    try (ImpersonatingMetastoreAccess access = ImpersonatingMetastoreAccess.create(client())) {
      usersOf(access, "alice");
      usersOf(access, "alice");
      usersOf(access, "bob");
    }

    assertThat(connections.get() - before, is(2));
  }

  /**
   * Stands in for the handler of the Metastore: names the user every call runs as, which is what
   * the Thrift layer of the Metastore decides on its own.
   */
  @SuppressWarnings("unchecked")
  private static Iface answeringWithTheUser() {
    return (Iface) Proxy.newProxyInstance(Iface.class.getClassLoader(), new Class<?>[] {Iface.class},
        new InvocationHandler() {
          @Override
          public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            if (method.getName().equals("set_ugi")) {
              // The processor keeps the last of the principals as the user of the connection
              connections.incrementAndGet();
              List<String> principals = (List<String>) args[1];
              principals.add((String) args[0]);
              return principals;
            }
            if (method.getName().equals("get_databases")) {
              return List.of(UserGroupInformation.getCurrentUser().getShortUserName());
            }
            throw new TApplicationException(TApplicationException.UNKNOWN_METHOD,
                "The Metastore of the test does not serve " + method.getName());
          }
        });
  }

  @SuppressWarnings("unchecked")
  private static List<String> usersOf(ImpersonatingMetastoreAccess access, String user) throws Exception {
    return (List<String>) access.read(user, metastore -> Map.of("databases", metastore.getAllDatabases()))
        .get("databases");
  }

  private static Configuration client() {
    Configuration conf = MetastoreConf.newMetastoreConf();
    MetastoreConf.setVar(conf, ConfVars.THRIFT_URIS, "thrift://localhost:" + port);
    MetastoreConf.setTimeVar(conf, ConfVars.CLIENT_SOCKET_TIMEOUT, 30, TimeUnit.SECONDS);
    return conf;
  }
}
