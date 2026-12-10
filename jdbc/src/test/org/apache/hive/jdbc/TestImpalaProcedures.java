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
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.hive.jdbc;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import org.apache.hive.service.rpc.thrift.TCLIService.Iface;
import org.apache.hive.service.rpc.thrift.TExecuteStatementReq;
import org.apache.hive.service.rpc.thrift.TGetFunctionsReq;
import org.apache.hive.service.rpc.thrift.TGetFunctionsResp;
import org.apache.hive.service.rpc.thrift.TGetInfoReq;
import org.apache.hive.service.rpc.thrift.TGetInfoResp;
import org.apache.hive.service.rpc.thrift.TGetInfoValue;
import org.apache.hive.service.rpc.thrift.TGetSchemasReq;
import org.apache.hive.service.rpc.thrift.TProtocolVersion;
import org.apache.hive.service.rpc.thrift.TSessionHandle;
import org.apache.hive.service.rpc.thrift.TStatus;
import org.apache.hive.service.rpc.thrift.TStatusCode;
import org.apache.thrift.TException;
import org.junit.Test;
import org.mockito.ArgumentCaptor;

/** Procedure metadata that the Hive JDBC driver adds when the server is Impala. */
public class TestImpalaProcedures {

  @Test
  public void jdbcPatternMatchesCaseInsensitively() {
    assertTrue(ImpalaProcedures.nameMatches(null, "add_up"));
    assertTrue(ImpalaProcedures.nameMatches("", "add_up"));
    assertTrue(ImpalaProcedures.nameMatches("%", "add_up"));
    assertTrue(ImpalaProcedures.nameMatches("add%", "add_up"));
    assertTrue(ImpalaProcedures.nameMatches("ADD%", "add_up"));
    assertTrue(ImpalaProcedures.nameMatches("add_u_", "add_up"));
    assertTrue(ImpalaProcedures.nameMatches("add\\_up", "add_up"));
    assertFalse(ImpalaProcedures.nameMatches("add\\_up", "addXup"));
    assertFalse(ImpalaProcedures.nameMatches("other%", "add_up"));
    assertFalse(ImpalaProcedures.nameMatches("a.b", "axb"));
    assertFalse(ImpalaProcedures.nameMatches("%", null));
  }

  @Test
  public void matchAllSchemaPatternsStaySchemaScoped() {
    assertEquals("_%", ImpalaProcedures.schemaForProcedureLookup(null));
    assertEquals("_%", ImpalaProcedures.schemaForProcedureLookup(""));
    assertEquals("_%", ImpalaProcedures.schemaForProcedureLookup("%"));
    assertEquals("sales%", ImpalaProcedures.schemaForProcedureLookup("sales%"));
    assertEquals("dm\\_iscra", ImpalaProcedures.schemaForProcedureLookup("dm\\_iscra"));
    assertFalse(ImpalaProcedures.schemaSelectsProcedures(null));
    assertFalse(ImpalaProcedures.schemaSelectsProcedures(""));
    assertFalse(ImpalaProcedures.schemaSelectsProcedures("%"));
    assertTrue(ImpalaProcedures.schemaSelectsProcedures("_%"));
    assertTrue(ImpalaProcedures.schemaSelectsProcedures("default"));
  }

  @Test
  public void proceduresFromFunctionsKeepsMarkerRows() throws SQLException {
    ResultSet functions = ImpalaProcedures.functionResult(Arrays.asList(
        new Object[] { null, "sales", "add_up", "stored procedure", Integer.valueOf(0), "add_up" },
        new Object[] { null, "sales", "abs", "", Integer.valueOf(1), "abs(DOUBLE)" },
        new Object[] { null, "sales", "axb", "stored procedure", Integer.valueOf(0), "axb" }));
    ResultSet procedures = ImpalaProcedures.proceduresFromFunctions(functions, "a%");
    assertTrue(procedures.next());
    assertEquals("sales", procedures.getString("PROCEDURE_SCHEM"));
    assertEquals("add_up", procedures.getString("PROCEDURE_NAME"));
    assertEquals("stored procedure", procedures.getString("REMARKS"));
    assertEquals(DatabaseMetaData.procedureResultUnknown, procedures.getShort("PROCEDURE_TYPE"));
    assertEquals("add_up", procedures.getString("SPECIFIC_NAME"));
    assertTrue(procedures.next());
    assertEquals("axb", procedures.getString("PROCEDURE_NAME"));
    assertFalse(procedures.next());
    assertTrue(functions.isClosed());
    assertFalse(ImpalaProcedures.proceduresFromFunctions(ImpalaProcedures.functionResult(
        Collections.singletonList(new Object[] {
            null, "sales", "axb", "stored procedure", Integer.valueOf(0), "axb" })), "a.b").next());
  }

  @Test
  public void procedureRowUsesTheJdbcColumns() throws SQLException {
    List<Object[]> rows = new ArrayList<Object[]>();
    rows.add(ImpalaProcedures.procedureRow("default", "add_up", "TSQL"));
    ResultSet rs = ImpalaProcedures.procedureResult(rows);
    assertEquals(9, rs.getMetaData().getColumnCount());
    assertEquals("PROCEDURE_CAT", rs.getMetaData().getColumnName(1));
    assertEquals("RESERVERD", rs.getMetaData().getColumnName(4));
    assertEquals("SPECIFIC_NAME", rs.getMetaData().getColumnName(9));
    assertTrue(rs.next());
    assertNull(rs.getString("PROCEDURE_CAT"));
    assertEquals("default", rs.getString("PROCEDURE_SCHEM"));
    assertEquals("add_up", rs.getString("PROCEDURE_NAME"));
    assertEquals("TSQL", rs.getString("REMARKS"));
    assertEquals(DatabaseMetaData.procedureResultUnknown, rs.getShort("PROCEDURE_TYPE"));
    assertEquals("add_up", rs.getString("SPECIFIC_NAME"));
    assertFalse(rs.next());
  }

  @Test
  public void functionListingDropsProcedureMarkerRows() throws SQLException {
    List<Object[]> raw = new ArrayList<Object[]>();
    raw.add(new Object[] {
      null, "_impala_builtins", "substring", "", Integer.valueOf(1), "substring(STRING)"});
    raw.add(new Object[] {
      null, "default", "add_up", ImpalaProcedures.PROCEDURE_MARKER,
      Integer.valueOf(0), "add_up"});
    ResultSet rs = ImpalaProcedures.withoutProcedureMarkers(
        ImpalaProcedures.functionResult(raw));
    assertTrue(rs.next());
    assertEquals("substring", rs.getString("FUNCTION_NAME"));
    assertEquals("", rs.getString("REMARKS"));
    assertFalse(rs.next());
  }

  @Test
  public void localRowsTracksLifecycleAndConvertsProcedureType() throws SQLException {
    ResultSet rs = ImpalaProcedures.procedureResult(new ArrayList<Object[]>(
        Collections.singletonList(ImpalaProcedures.procedureRow("default", "add_up", "TSQL"))));
    assertFalse(rs.isClosed());
    assertTrue(rs.isBeforeFirst());
    assertEquals(0, rs.getRow());
    rs.setFetchSize(25);
    assertEquals(25, rs.getFetchSize());
    assertTrue(rs.next());
    assertEquals(1, rs.getRow());
    assertFalse(rs.isBeforeFirst());
    assertEquals(Integer.valueOf(DatabaseMetaData.procedureResultUnknown),
        rs.getObject("PROCEDURE_TYPE", Integer.class));
    assertEquals("add_up", rs.getObject(3, String.class));
    try {
      rs.getObject(3, java.sql.Date.class);
      fail("expected a conversion error");
    } catch (SQLException expected) {
      assertTrue(expected.getMessage().contains("Cannot convert"));
    }
    assertFalse(rs.next());
    rs.close();
    assertTrue(rs.isClosed());
    try {
      rs.next();
      fail("closed result set should reject next");
    } catch (SQLException expected) {
      assertTrue(expected.getMessage().toLowerCase().contains("closed"));
    }
  }

  @Test
  public void hiveServerReturnsNoProcedures() throws Exception {
    HiveDatabaseMetaData meta = metadata("Apache Hive");
    assertFalse(meta.supportsStoredProcedures());
    ResultSet rs = meta.getProcedures(null, null, null);
    assertEquals(9, rs.getMetaData().getColumnCount());
    assertFalse(rs.next());
  }

  @Test
  public void impalaReportsStoredProcedures() throws Exception {
    HiveDatabaseMetaData meta = metadata("Impala");
    assertFalse(meta.supportsStoredProcedures());
    assertTrue(ImpalaProcedures.isImpala("impala"));
    assertFalse(ImpalaProcedures.isImpala("Apache Hive"));
  }

  @Test
  public void storedProceduresIsFalseWithoutAskingTheServer() throws Exception {
    HiveConnection connection = mock(HiveConnection.class);
    Iface client = mock(Iface.class);
    when(client.GetInfo(any(TGetInfoReq.class))).thenThrow(new TException("down"));
    HiveDatabaseMetaData meta = new HiveDatabaseMetaData(
        connection, client, mock(TSessionHandle.class));
    assertFalse(meta.supportsStoredProcedures());
    verify(client, never()).GetInfo(any(TGetInfoReq.class));
  }

  @Test
  public void impalaProceduresUseOneGetFunctionsCall() throws Exception {
    Iface client = mock(Iface.class);
    HiveDatabaseMetaData meta = metadata("Impala", client);
    TGetFunctionsResp failed = new TGetFunctionsResp();
    failed.setStatus(new TStatus(TStatusCode.ERROR_STATUS));
    when(client.GetFunctions(any(TGetFunctionsReq.class))).thenReturn(failed);
    try {
      meta.getProcedures(null, null, "add%");
      fail("error status must surface");
    } catch (SQLException expected) {
    }
    ArgumentCaptor<TGetFunctionsReq> sent = ArgumentCaptor.forClass(TGetFunctionsReq.class);
    verify(client).GetFunctions(sent.capture());
    assertEquals("_%", sent.getValue().getSchemaName());
    assertEquals("add%", sent.getValue().getFunctionName());
    sent.getValue().validate();
    verify(client, never()).GetSchemas(any(TGetSchemasReq.class));
    verify(client, never()).ExecuteStatement(any(TExecuteStatementReq.class));
  }

  @Test
  public void nullProcedureNameIsSentAsMatchAll() throws Exception {
    Iface client = mock(Iface.class);
    HiveDatabaseMetaData meta = metadata("Impala", client);
    TGetFunctionsResp failed = new TGetFunctionsResp();
    failed.setStatus(new TStatus(TStatusCode.ERROR_STATUS));
    when(client.GetFunctions(any(TGetFunctionsReq.class))).thenReturn(failed);
    try {
      meta.getProcedures(null, "sales", null);
      fail("error status must surface");
    } catch (SQLException expected) {
    }
    ArgumentCaptor<TGetFunctionsReq> sent = ArgumentCaptor.forClass(TGetFunctionsReq.class);
    verify(client).GetFunctions(sent.capture());
    assertEquals("sales", sent.getValue().getSchemaName());
    assertEquals("%", sent.getValue().getFunctionName());
    sent.getValue().validate();
  }

  private static HiveDatabaseMetaData metadata(String product) throws Exception {
    return metadata(product, mock(Iface.class));
  }

  private static HiveDatabaseMetaData metadata(String product, Iface client) throws Exception {
    HiveConnection connection = mock(HiveConnection.class);
    when(connection.getProtocol()).thenReturn(TProtocolVersion.HIVE_CLI_SERVICE_PROTOCOL_V11);
    TGetInfoResp resp = new TGetInfoResp();
    resp.setStatus(new TStatus(TStatusCode.SUCCESS_STATUS));
    TGetInfoValue value = new TGetInfoValue();
    value.setStringValue(product);
    resp.setInfoValue(value);
    when(client.GetInfo(any(TGetInfoReq.class))).thenReturn(resp);
    return new HiveDatabaseMetaData(connection, client, mock(TSessionHandle.class));
  }
}
