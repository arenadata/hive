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
of a Hive Metastore: catalogs, databases, tables with their constraints, partitions and column
statistics, and the functions and the stored procedures. An MCP client can look at the schema
before it writes HiveQL for it.

### Tools

Every tool takes `catalog`, the catalog of the Metastore that holds the metadata. Without it the
default catalog of the server is read, `hive` unless its `metastore.catalog.default` says
otherwise; `list_catalogs` names the catalogs and marks the default one. A catalog is passed to the
Metastore in lower case, as the Metastore keeps its name. A catalog, a database, a table or a
stored procedure is named the way the Metastore keeps names by default: 1 to 128 letters, digits
and underscores. Every answer that names a database starts with its `catalog`.

| Tool | Arguments | Answer |
| --- | --- | --- |
| `list_catalogs` | | the catalogs with their locations |
| `list_databases` | `catalog`, `pattern` | database names |
| `describe_database` | `catalog`, `database` | description, location, owner, type, connector of a remote database, properties |
| `list_tables` | `catalog`, `database`, `pattern`, `table_types` | table names and types |
| `describe_table` | `catalog`, `database`, `table` | columns, partition columns, bucketing, properties, view text, constraints |
| `describe_tables` | `catalog`, `database`, `tables` (at most 20) | the same columns and partition columns of several tables at once |
| `search_columns` | `catalog`, `database`, `column`, `pattern`, `table_types`, `after` | the columns whose names match, with their tables |
| `list_partitions` | `catalog`, `database`, `table`, `filter`, `limit` | partition names |
| `get_partition_statistics` | `catalog`, `database`, `table`, `partitions` or `filter`, `columns`, `limit` | the statistics of partitions |
| `get_table_statistics` | `catalog`, `database`, `table` | row count and column statistics |
| `list_functions` | `catalog`, `database`, `pattern` | functions with their class, owner and resources |
| `list_stored_procedures` | `catalog`, `database`, `pattern` | stored procedures with their owner, dialect and kind |
| `get_stored_procedure` | `catalog`, `database`, `name` | the source of one stored procedure |

The tools only read; nothing in the Metastore changes. A catalog, a database or a table that does
not exist is an error: `list_databases`, `list_tables`, `search_columns`, `list_functions`,
`list_stored_procedures` and `describe_database` say it in their own words, the other tools with
the words of the Metastore, except `get_stored_procedure`, which says only that the procedure was
not found, whatever is missing. The Metastore lists a database or a catalog that does not exist
like an empty one, so these list tools ask for it before they answer with nothing. `list_functions`
and `list_stored_procedures` do not when their walk ran out of time: the answer then says so with
`truncated`.

The `constraints` of `describe_table` are there only when the table has any: primary and unique
keys, the columns that are not null, the foreign keys with the tables they reference, the check
expressions and the default values of columns. The answer costs a second call, which the Metastore
answers with six small queries.

`describe_tables` keeps the tables in the order they were named, lists the ones that do not exist
as `missing` and the ones that did not fit in the answer as `not_described`, and carries the text
of a view as `view_text`.

`describe_database` keeps the properties of a database as `describe_table` keeps the ones of a
table: the well known ones with their values, the other ones by their keys only, since a remote
database can keep the options of its connector among them.

`list_functions` and `list_stored_procedures` read one database, or the whole catalog without
`database`. HPL/SQL keeps its functions and its procedures in the Metastore as stored procedures,
with names in upper case, and Impala keeps its T-SQL and LPSQL procedures there too, with names in
lower case. So `dialect` of a stored procedure names the engine its source is written for, `tsql`,
`lpsql`, `hplsql` or `unknown`, and `kind` is `procedure`, `function` or `unknown`.
`get_stored_procedure` finds one whatever the case of its name is.

`search_columns` matches the regular expression against any part of a column name, without regard
to case, in the tables of a database in the order of their names. The answer says how many tables
it looked through as `scanned_tables`. A table never spans two answers, unless it alone has more
matching columns than one answer carries. Partition columns are searched too and marked as
`partition_column`. When the search stopped before the last table, `truncated` is set and
`last_table` names the last table of the answer: `after` starts a search past that table. A first
table that cannot be looked through within the 20 seconds makes the search an error that names it,
so that the next call can start past it; when fetching the tables alone takes the 20 seconds, the
error says so instead. The time is looked at between the calls to the Metastore, so one call that
takes long, as under a heavy load, stretches a search past the 20 seconds.

`pattern` is a regular expression matched against the whole name, without regard to case, for
example `fact_.*` or `dim_.*|stg_.*`; a lone `*` names everything. It is matched in the server and
never sent to the Metastore, which reads a pattern in its own way: as `LIKE` on some databases and
as a regular expression without any limit under CachedStore. It takes the same checks as the
expression of `search_columns`.

A `filter` is a condition on the partition columns in the syntax of the Metastore: comparisons
with quoted strings or numbers, `(column) IN (...)`, `BETWEEN ... AND ...`, `LIKE` with `%` and
`_`, joined by `AND` and `OR` and grouped in parentheses, for example
`dt>='2024-05-01' AND dt<'2024-06-01' AND (country) IN ('RU', 'KZ')`. Without a filter the
partitions are taken from the first. The partitions of
`get_partition_statistics` are named, or selected by a filter, or taken from the first; the answer
carries the row count, the size of the data and the number of files of every partition, and the
column statistics of the columns named in `columns` when it is given.

#### Limits

Every tool bounds what one call asks of the Metastore and what one answer carries. An answer that
carries less than there is says so with `truncated`.

| Tool | Limit |
| --- | --- |
| `list_catalogs` | 100 catalogs |
| `list_databases` | 10,000 names |
| `list_tables` | 5,000 tables |
| `describe_tables` | 20 tables with 2,000 columns together, forty characters of the text of a view counting as one; the tables that do not fit are named in `not_described` |
| `search_columns` | 1,000 tables within 20 seconds and 2,000 columns in the answer; the expression is at most 256 characters long, has no control character in it, has no part that can match no characters in more than one way, repeats nothing that can match no character 2 or more times, and turns on no `COMMENTS` flag |
| `list_partitions` | `limit`, 1,000 by default: 10,000 names without a filter and 1,000 with one |
| `get_partition_statistics` | `limit`, 100 by default and 1,000 at most; with `columns`, 1,000 values of column statistics in one call: a call that names partitions and columns and asks for more is refused, and with a filter, or without partitions, `limit` comes down to as many partitions as fit |
| `list_functions` | 500 functions; with `pattern` matched within 20 seconds, and of a whole catalog read database by database within them |
| `list_stored_procedures` | 200 stored procedures; read within 20 seconds, of a whole catalog database by database within them |
| `get_stored_procedure` | 64,000 characters of the source; `source_truncated` says whether it was cut |

`pattern` is at most 1,000 characters long, `filter` at most 2,000 with at most 50 parentheses
nested in one another. `limit` applies to the partitions taken from the first or selected by a
filter; of the partitions that are named at most 1,000 can be given, and they are all returned,
within the limit of the values of `get_partition_statistics`.

#### What a call costs the Metastore

`search_columns` and `describe_tables` read whole tables, because the Metastore has no call for
columns alone: a search through a thousand wide tables takes it seconds, which is why a search
reads the first 5 tables first, sizes the next batches by their pace, looks at the clock before
every column name, stops within 20 seconds and goes on from `last_table`. A table that cannot fit
in the answer by its width alone ends the page without being read. `describe_table` reads the
constraints of the table with a second call.

The list tools match `pattern` in the server, against every name the Metastore listed, and look at
the clock before every name: the costliest expression the checks allow takes tens of milliseconds
for one long name. So a call with `pattern` costs the Metastore what the same call without one
does. `list_functions` reads the whole catalog `hive` in one call, which brings every function
of it; of a database, and of another catalog, every database is asked with one call of its own.
`list_stored_procedures` asks first whether the catalog has a single stored procedure, then for
the names database by database, because the Metastore lists a whole catalog without the database
of each name, and reads every procedure that fits in the answer with a call of its own. Neither
walks a catalog for more than 20 seconds: what was left out is said with `truncated`. A `pattern`
is matched within 20 seconds when one database is named too; when the listing call has used them
up, the answer is empty with `truncated`. A pattern that cannot be matched against the first
database in time, with the time the call had left, is an error that says so.

`search_columns` asks for the names of the tables alone when `table_types` is not given, which the
Metastore answers with one plain query; with `table_types` it has no such call and reads a comment
for every table as well.

With a filter `list_partitions`, and always `get_partition_statistics`, read whole partitions: the
Metastore has no call for the names alone, and `limit + 1` partitions are read to tell whether
there are more. They come without their column lists, which repeat the columns of the table in
every partition: the server sets `hive.metastore.client.skip.columns.for.partitions` for its
clients. Without a filter `list_partitions` asks for the table when the Metastore answers with
no partition, since it does that for a table or a database that does not exist as well.

The Metastore has a limit of its own for the partitions one request lists,
`hive.metastore.limit.partition.request`. A call waits for the Metastore up to
`hive.metastore.client.socket.timeout`, which the server sets to 30 seconds where the
configuration leaves it out.

#### What else to know

* The column statistics are the ones Hive collected: the Metastore keeps them by engine, and the
  tools ask for `hive`.
* `list_partitions` with a filter and `get_partition_statistics` build the names of partitions
  themselves, the way the Metastore does it: `hive.exec.default.partition.name` and
  `metastore.catalog.default` of the server have to be those of the Metastore.
* `describe_tables` and `search_columns` read tables with a call that fires no pre-read event in
  the Metastore. A Metastore that authorizes reads with pre-event listeners, as SQL standard
  authorization does, does not see these two tools the way it sees `describe_table`.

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

A call waits for the Metastore up to `hive.metastore.client.socket.timeout`, 30 seconds unless the
configuration sets it, while the listener closes a connection that stays idle for 5 minutes. Lower
or raise the timeout where the clients of the server give up at another time. Each attempt of a call for a delegation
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
