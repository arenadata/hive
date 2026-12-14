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

import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.modern.JsonRpc;
import io.modelcontextprotocol.modern.server.McpTransportResponse;
import io.modelcontextprotocol.spec.McpSchema;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Serves the MCP server over its standard streams with newline-delimited JSON-RPC messages, one
 * message at a time, for both protocol eras. The caller runs {@link #run()} on its own thread.
 */
public final class StdioTransport implements Runnable {
  private static final Logger LOG = LoggerFactory.getLogger(StdioTransport.class);

  private final MetadataMcpServer server;
  private final McpJsonMapper jsonMapper;
  private final BufferedReader reader;
  private final BufferedWriter writer;

  /**
   * Creates the transport.
   *
   * @param server the server to serve
   * @param in the stream of the requests
   * @param out the stream of the answers
   */
  public StdioTransport(MetadataMcpServer server, InputStream in, OutputStream out) {
    this.server = server;
    this.jsonMapper = server.jsonMapper();
    this.reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
    this.writer = new BufferedWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8));
  }

  /**
   * Answers the requests until the input stream ends.
   */
  @Override
  public void run() {
    try {
      String line;
      while ((line = reader.readLine()) != null) {
        if (!line.isBlank()) {
          serve(line);
        }
      }
    } catch (IOException e) {
      LOG.debug("Unable to read the requests", e);
    }
  }

  private void serve(String line) {
    Object message;
    try {
      message = jsonMapper.readValue(line, Object.class);
    } catch (IOException e) {
      LOG.warn("Unable to read a request", e);
      write(error(null, -32700, "Parse error"));
      return;
    }
    Map<?, ?> request = message instanceof Map<?, ?> object && object.get("method") instanceof String
        ? object : null;
    Object id = request == null ? null : request.get("id");
    // JSON-RPC gets no answer for a notification, whatever becomes of it
    boolean notification = request != null && id == null;
    try {
      if (request == null) {
        write(error(null, -32600, "Invalid Request"));
      } else if (isModern(message)) {
        serveModern(line);
      } else {
        serveLegacy(line);
      }
    } catch (IOException e) {
      LOG.warn("Unable to read a request", e);
      answer(id, notification, -32600, "Invalid Request");
    } catch (RuntimeException e) {
      LOG.warn("Unable to answer a request", e);
      answer(id, notification, -32603, "Internal error");
    }
  }

  private void answer(Object id, boolean notification, int code, String message) {
    if (!notification) {
      write(error(id, code, message));
    }
  }

  // Only the protocol versions without an initialize handshake carry their version in every request.
  private static boolean isModern(Object message) {
    return message instanceof Map<?, ?> request
        && request.get("params") instanceof Map<?, ?> params
        && params.get("_meta") instanceof Map<?, ?> meta
        && meta.containsKey(MetadataMcpServer.PROTOCOL_VERSION_KEY);
  }

  private void serveModern(String line) throws IOException {
    JsonRpc.JSONRPCMessage message = JsonRpc.deserializeMessage(jsonMapper, line);
    if (message instanceof JsonRpc.JSONRPCRequest request) {
      McpTransportResponse response = server.modern().handle(McpTransportContext.EMPTY, request).block();
      if (response instanceof McpTransportResponse.Result result) {
        write(result.response());
      } else if (response instanceof McpTransportResponse.Error error) {
        write(error.response());
      } else if (response instanceof McpTransportResponse.Streaming streaming) {
        streaming.messages().toIterable().forEach(this::write);
      }
    } else if (message instanceof JsonRpc.JSONRPCNotification notification) {
      server.modern().handleNotification(McpTransportContext.EMPTY, notification).block();
    }
  }

  private void serveLegacy(String line) throws IOException {
    McpSchema.JSONRPCMessage message = McpSchema.deserializeJsonRpcMessage(jsonMapper, line);
    if (message instanceof McpSchema.JSONRPCRequest request) {
      write(server.legacy().handleRequest(McpTransportContext.EMPTY, request).block());
    } else if (message instanceof McpSchema.JSONRPCNotification notification) {
      server.legacy().handleNotification(McpTransportContext.EMPTY, notification).block();
    }
  }

  // Written out instead of the response record to keep the null id JSON-RPC asks for here.
  private static Map<String, Object> error(Object id, int code, String message) {
    Map<String, Object> error = new LinkedHashMap<>();
    error.put("code", code);
    error.put("message", message);
    Map<String, Object> response = new LinkedHashMap<>();
    response.put("jsonrpc", "2.0");
    response.put("id", id);
    response.put("error", error);
    return response;
  }

  private void write(Object message) {
    if (message == null) {
      return;
    }
    try {
      writer.write(jsonMapper.writeValueAsString(message));
      writer.write("\n");
      writer.flush();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
