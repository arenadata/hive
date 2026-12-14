<!--
{% comment %}
Licensed to the Apache Software Foundation (ASF) under one or more
contributor license agreements. See the NOTICE file distributed with
this work for additional information regarding copyright ownership.
The ASF licenses this file to You under the Apache License, Version 2.0
(the "License"); you may not use this file except in compliance with
the License.  You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
{% endcomment %}
-->
## Hive Metastore MCP server

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server over the metadata
of a Hive Metastore: databases, tables, partitions and column statistics. An MCP client can look
at the schema before it writes HiveQL for it.

### Tools

| Tool | Arguments | Answer |
| --- | --- | --- |
| `list_databases` | `pattern` (regular expression, default `.*`) | database names |
| `list_tables` | `database`, `pattern`, `table_types` | table names and types |
| `describe_table` | `database`, `table` | columns, partition columns, bucketing, properties, view text |
| `list_partitions` | `database`, `table`, `limit` (default 1000, at most 10000) | partition names |
| `get_table_statistics` | `database`, `table` | row count and column statistics |

The tools only read; nothing in the Metastore changes. Long answers are cut and marked
`truncated`.

### Running

The server ships as `lib/hive-metastore-mcp-server-*.jar`, with a launcher in both distributions:

    bin/mcpserver [--transport stdio|http] [--host <address>] [--port <port>]
        [--conf <file or directory>] ...          # Metastore distribution

    bin/hive --service mcpserver [the same options]  # Hive distribution

`--help` prints the options. The configuration is read the way the Metastore reads it:
`hive-site.xml`, `hivemetastore-site.xml`, `metastore-site.xml` and `core-site.xml` from the
classpath, then the resources of `--conf`: a file, or a directory that stands for its XML files
in name order. A later resource wins over an earlier one. The Metastore is the one of
`hive.metastore.uris`. The server has its settings under `hive.metastore.mcp.*`; `--transport`,
`--host` and `--port` override the first three of them:

| Setting | Default | Meaning |
| --- | --- | --- |
| `hive.metastore.mcp.transport` | `stdio` | `stdio` or `http` |
| `hive.metastore.mcp.http.bind.host` | `localhost` | address the HTTP listener binds to; `0.0.0.0` or a blank value binds every address |
| `hive.metastore.mcp.http.port` | `15000` | port of the HTTP listener, 0 picks a free one |
| `hive.metastore.mcp.http.threadpool.min`, `.max`, `.idle` | `8`, `64`, `60000ms` | the thread pool of the HTTP listener |
| `hive.metastore.mcp.http.allowed.origins` | empty | the origins a request may name in its `Origin` header; a request of another origin gets `403`. The listener sends no CORS headers, so a page reaches the endpoint only from its own origin |
| `hive.metastore.mcp.http.allowed.hosts` | empty | the hosts a request may name in its `Host` header, `metastore.example.com:15000` or `metastore.example.com:*` for any port; a request naming another host gets `421`. Any host when empty |
| `hive.metastore.mcp.use.ssl` | `false` | serve the HTTP listener over TLS |
| `hive.metastore.mcp.keystore.path`, `.password`, `.type` | empty | the keystore of the listener; an empty type is the default type of the JVM |
| `hive.metastore.mcp.auth` | `none` | `none` or `oauth2`, see below |
| `hive.metastore.mcp.client.cache.expiry` | `300s` | how long an unused Metastore client is kept; `0` opens one for every call |
| `hive.metastore.mcp.client.cache.num` | `1000` | how many users keep Metastore clients |
| `hive.metastore.mcp.kerberos.principal`, `.keytab.file` | empty | the principal and the keytab the server logs in from with Hadoop security on |

#### stdio

The default transport, for MCP clients that start the server themselves. The protocol is the only
thing on the standard output of the server; the logs go to the standard error, following
`mcp-log4j2.properties` from the jar, at the level of the `hive.log.level` system property and at
`INFO` without it. A client configuration looks like this:

    {
      "command": "/opt/hive-metastore/bin/mcpserver",
      "args": ["--conf", "/etc/hive-mcp/conf"]
    }

Run it through the launcher. The jar needs the `lib` directory of the distribution on the class
path, and the launcher keeps its own output away from the standard output as well. To start the
server another way, put that directory and the jar on the class path and name
`org.apache.hadoop.hive.metastore.tools.mcp.McpServerMain` as the main class.

#### Streamable HTTP

    <property><name>hive.metastore.mcp.transport</name><value>http</value></property>

The endpoint is `http://<host>:<port>/mcp`. It serves the protocol versions from 2025-03-26 to
2025-11-25, which start with an initialize handshake, and the stateless 2026-07-28. The HTTP+SSE
transport of 2024-11-05 is not served. The listener binds to the local host until
`hive.metastore.mcp.http.bind.host` or `--host` says otherwise. `0.0.0.0` binds every address,
and so does a blank value such as `--host ""`: in a configuration file write a space, since
Hadoop ignores a property with an empty `value` element.

A call waits for the Metastore up to `hive.metastore.client.socket.timeout`, 10 minutes by
default, while the listener closes a connection that stays idle for 5 minutes. Lower the timeout
when the clients of the server give up sooner. Each attempt of a call for a delegation
token waits for the Metastore for 30 seconds at most; a lost connection costs one more attempt.

A request that carries an `Origin` header gets `403` by default, as the MCP specification asks,
which keeps a page from reaching a local server through DNS rebinding. Under the `oauth2`
authentication a request without a valid token gets `401` first. Name the origins not to refuse in
`hive.metastore.mcp.http.allowed.origins`. The listener sends no CORS headers, so a page can call
the endpoint only from its own origin: serve the page and `/mcp` from one origin, behind one
reverse proxy, and name that origin. Name the hosts of the listener in
`hive.metastore.mcp.http.allowed.hosts`, each with its port or with `*` for any port, and the
requests that name another host get `421`.

To serve TLS, put the key and the certificate of the listener in a keystore and set
`hive.metastore.mcp.keystore.path`, `.password` and `.type`, then
`hive.metastore.mcp.use.ssl` to `true`; the endpoint is `https://<host>:<port>/mcp`. The listener
proves its identity to the clients and asks nothing from them, like the HTTP listener of the
Metastore.

### Identity

Every tool call runs as one user, on a Metastore client opened as that user:

* over stdio, or over HTTP with the `none` authentication: the login of the process. With Hadoop
  security on, the server logs in from the keytab of `hive.metastore.mcp.kerberos.keytab.file`
  as the principal of `hive.metastore.mcp.kerberos.principal`, where `_HOST` is the host of the
  server. Set both or neither: with one of them alone the server does not start, whatever
  `hadoop.security.authentication` says. Without Hadoop security the two have no effect. Without
  a keytab login the server keeps the login of its user, which Hadoop takes from the ticket cache
  if there is one. The login reads neither `hive.metastore.kerberos.principal` nor
  `hive.metastore.kerberos.keytab.file`: on the host of the Metastore, name that same keytab in
  the two settings of the server. The client of the Metastore still needs
  `hive.metastore.sasl.enabled` and `hive.metastore.kerberos.principal`.
* over HTTP with the `oauth2` authentication: the user of the bearer token. Without SASL, the
  client names the user to the Metastore the way Hive clients do without Hadoop security, and the
  Metastore takes the name: the token is the only proof of it.
* over HTTP with the `oauth2` authentication and a Metastore with SASL: the user of the bearer
  token, on a delegation token. The server logs in from its keytab, asks the Metastore for a
  delegation token for the user and opens the client of the user with it, the way HiveServer2 does
  with `hive.server2.enable.doAs`. The Metastore runs the calls of that client as the user and
  audits them under the name of the user. Set the two keytab settings here: a login from a ticket
  cache cannot log in again, so the server issues no token once that ticket has run out and the
  connection is lost. Every client of a user has a token of its own, which is cancelled when the
  client closes; with no kept clients (`hive.metastore.mcp.client.cache.expiry` of `0`) that is a
  token per call. When the call on a kept client fails with a transport error, the client is
  closed and the call runs once more on a new one, with a new token. The Metastore issues the
  tokens while `hadoop.proxyuser.<login>.groups` and `hadoop.proxyuser.<login>.hosts` in its
  `core-site.xml` let the login act for other users, where `<login>` is the short name of the
  principal. The server asks for no token in advance: a Metastore that refuses to let the login
  act for the user names the two settings in the first tool call of that user. The Metastores of
  `hive.metastore.uris` must share their token store
  (`hive.cluster.delegation.token.store.class`). A token the server could not cancel stays with
  the Metastore until it expires, at `hive.cluster.delegation.token.max-lifetime`, 7 days by
  default: after a stop without a close, or when the Metastore was away while clients closed.
  After a Metastore that fails slowly, no token is asked for or cancelled for a minute.

The users of the tokens need a Metastore client that carries no identity of its own. With
`oauth2` the server does not start while `hive.metastore.client.auth.mode` is `PLAIN`,
`hive.metastore.client.thrift.transport.mode` is `http`, or the Metastore is without SASL and
`hive.metastore.execute.setugi` is off: such a client connects as one user of its own for
everybody, or fails for every user but the login.

The HTTP transport also does not start while `HADOOP_USER_NAME` or `HADOOP_PROXY_USER` is set in
the environment: the client of the Metastore would connect as that user for every request. Over
stdio the login is the only user, so there the variables do no harm.

The clients of a user are kept for the next calls of that user, for as long as
`hive.metastore.mcp.client.cache.expiry`. A client whose call fails with a transport error is
closed instead.

### Authentication over HTTP

`hive.metastore.mcp.auth` selects the authentication:

* `none`, the default: every request is served for the login. Bind such a listener to a trusted
  network only.
* `oauth2`: the requests carry a bearer access token.

The tokens are validated with the settings of the server's own prefix,
`hive.metastore.mcp.oauth2.*`. They take the same values as the
`hive.metastore.catalog.servlet.auth.oauth2.*` of the catalog servlet and are configured apart:
the `issuer` and the `audience`, the `validation.method` (`jwt`, the default, or `introspection`
with `client.id` and `client.secret` for the introspection endpoint) and the principal mapper,
`principal.mapper.regex.username.field` with `principal.mapper.regex.pattern`, which name the claim
holding the user and the pattern that extracts it; the pattern has to capture the user in exactly
one group. Two settings belong to this server alone:

* `hive.metastore.mcp.oauth2.resource`: the URL by which the clients reach the endpoint, for
  example `https://metastore.example.com:15000/mcp`.
* `hive.metastore.mcp.oauth2.scope`: the scopes the tokens must carry, space separated.

An access token has to carry a `scope` claim, also when no scope is required. With
`introspection`, the answers of the introspection endpoint are kept for
`hive.metastore.mcp.oauth2.introspection.cache.expiry` (`60s`, `0` keeps none), up to
`hive.metastore.mcp.oauth2.introspection.cache.num` of them (`1000`).

The server publishes the protected resource metadata of RFC 9728 at
`/.well-known/oauth-protected-resource` and below it for the endpoint. A request without a valid
token gets `401` with a `WWW-Authenticate` challenge that names the metadata; a token without the
scopes gets `403`.

A client of a Keycloak realm gets a token with the audience of the server when the realm has a
client for the server and a protocol mapper that adds its id to the audience of the access token.
With the `jwt` method the access token must have the type `at+jwt`: set the client attribute
`access.token.header.type.rfc9068` to `true`. For example:

| Setting | Value |
| --- | --- |
| `hive.metastore.mcp.auth` | `oauth2` |
| `hive.metastore.mcp.oauth2.issuer` | `https://sso.example.com/realms/hive` |
| `hive.metastore.mcp.oauth2.audience` | `hive-metastore` |
| `hive.metastore.mcp.oauth2.principal.mapper.regex.username.field` | `preferred_username` |
| `hive.metastore.mcp.oauth2.resource` | `https://metastore.example.com:15000/mcp` |

### Tests

    mvn test

`OAuth2KeycloakTest` starts Keycloak in a container; it is skipped when Docker is not available.
