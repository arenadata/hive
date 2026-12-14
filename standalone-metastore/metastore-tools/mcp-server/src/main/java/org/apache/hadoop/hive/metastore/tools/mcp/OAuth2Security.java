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

import jakarta.servlet.http.HttpServlet;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.hive.metastore.auth.oauth2.OAuth2Authenticator;
import org.apache.hadoop.hive.metastore.auth.oauth2.OAuth2AuthenticatorFactory;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf;
import org.apache.hadoop.hive.metastore.conf.MetastoreConf.ConfVars;

import java.io.IOException;
import java.net.URI;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * The OAuth 2.0 security of the HTTP transport: the endpoint answers only to requests with a
 * valid bearer token, and the protected resource metadata of RFC 9728 tells the clients where to
 * get one. The settings are the {@code hive.metastore.mcp.oauth2.*} of the configuration.
 */
final class OAuth2Security {
  private OAuth2Security() {
  }

  static HttpSecurity from(Configuration conf) throws IOException {
    String ownUser = ImpersonatingMetastoreAccess.ownUserSetting(conf);
    if (ownUser != null) {
      throw new IllegalArgumentException("The users of the tokens cannot reach the Metastore as themselves while "
          + ownUser + " gives the Metastore client a user of its own. Serve the login alone with "
          + ConfVars.MCP_AUTH.getHiveName() + "=none instead.");
    }
    String resource = MetastoreConf.getVar(conf, ConfVars.MCP_OAUTH2_RESOURCE).trim();
    String issuer = MetastoreConf.getVar(conf, ConfVars.MCP_OAUTH2_ISSUER).trim();
    String audience = MetastoreConf.getVar(conf, ConfVars.MCP_OAUTH2_AUDIENCE).trim();
    String method = MetastoreConf.getVar(conf, ConfVars.MCP_OAUTH2_VALIDATION_METHOD);
    requireConfigured(ConfVars.MCP_OAUTH2_RESOURCE, resource);
    requireConfigured(ConfVars.MCP_OAUTH2_ISSUER, issuer);
    requireConfigured(ConfVars.MCP_OAUTH2_AUDIENCE, audience);
    try {
      ConfVars.MCP_OAUTH2_VALIDATION_METHOD.validate(method);
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException(ConfVars.MCP_OAUTH2_VALIDATION_METHOD.getHiveName()
          + " must be jwt or introspection: " + method);
    }
    requireOneGroup(MetastoreConf.getVar(conf, ConfVars.MCP_OAUTH2_PRINCIPAL_MAPPER_REGEX_PATTERN));
    return create(OAuth2AuthenticatorFactory.createAuthenticator(authenticatorSettings(conf)),
        URI.create(resource), issuer, scopes(MetastoreConf.getVar(conf, ConfVars.MCP_OAUTH2_SCOPE)));
  }

  static HttpSecurity create(OAuth2Authenticator authenticator, URI resource, String issuer,
      List<String> scopes) {
    checkResource(resource);
    String metadata = metadataUri(resource);
    Map<String, HttpServlet> servlets = new LinkedHashMap<>();
    servlets.put(ProtectedResourceMetadataServlet.PATH,
        new ProtectedResourceMetadataServlet(resource.toString(), issuer, scopes));
    servlets.put(ProtectedResourceMetadataServlet.PATH + "/*",
        new ProtectedResourceMetadataServlet(resource.toString(), issuer, scopes));
    return new HttpSecurity(new BearerTokenFilter(authenticator, metadata, scopes), Map.copyOf(servlets));
  }

  // The factory reads the settings of the catalog servlet, and the principal mapper it builds has
  // no constructor outside its package.
  private static Configuration authenticatorSettings(Configuration conf) throws IOException {
    Configuration settings = new Configuration(false);
    copy(conf, settings, ConfVars.MCP_OAUTH2_ISSUER, ConfVars.CATALOG_SERVLET_AUTH_OAUTH2_ISSUER);
    copy(conf, settings, ConfVars.MCP_OAUTH2_AUDIENCE, ConfVars.CATALOG_SERVLET_AUTH_OAUTH2_AUDIENCE);
    copy(conf, settings, ConfVars.MCP_OAUTH2_VALIDATION_METHOD,
        ConfVars.CATALOG_SERVLET_AUTH_OAUTH2_VALIDATION_METHOD);
    copy(conf, settings, ConfVars.MCP_OAUTH2_PRINCIPAL_MAPPER_REGEX_FIELD,
        ConfVars.CATALOG_SERVLET_AUTH_OAUTH2_PRINCIPAL_MAPPER_REGEX_FIELD);
    copy(conf, settings, ConfVars.MCP_OAUTH2_PRINCIPAL_MAPPER_REGEX_PATTERN,
        ConfVars.CATALOG_SERVLET_AUTH_OAUTH2_PRINCIPAL_MAPPER_REGEX_PATTERN);
    copy(conf, settings, ConfVars.MCP_OAUTH2_CLIENT_ID, ConfVars.CATALOG_SERVLET_AUTH_OAUTH2_CLIENT_ID);
    settings.set(ConfVars.CATALOG_SERVLET_AUTH_OAUTH2_CLIENT_SECRET.getVarname(),
        MetastoreConf.getPassword(conf, ConfVars.MCP_OAUTH2_CLIENT_SECRET));
    settings.set(ConfVars.CATALOG_SERVLET_AUTH_OAUTH2_INTROSPECTION_CACHE_EXPIRY.getVarname(),
        Long.toString(MetastoreConf.getTimeVar(conf, ConfVars.MCP_OAUTH2_INTROSPECTION_CACHE_EXPIRY,
            TimeUnit.SECONDS)));
    settings.set(ConfVars.CATALOG_SERVLET_AUTH_OAUTH2_INTROSPECTION_CACHE_SIZE.getVarname(),
        Long.toString(MetastoreConf.getLongVar(conf, ConfVars.MCP_OAUTH2_INTROSPECTION_CACHE_SIZE)));
    return settings;
  }

  private static void copy(Configuration from, Configuration to, ConfVars own, ConfVars ofTheCatalog) {
    to.set(ofTheCatalog.getVarname(), MetastoreConf.getVar(from, own));
  }

  // RFC 9728 inserts the well-known path between the authority and the path of the resource.
  private static String metadataUri(URI resource) {
    String path = resource.getRawPath().equals("/") ? "" : resource.getRawPath();
    return resource.getScheme() + "://" + resource.getRawAuthority()
        + ProtectedResourceMetadataServlet.PATH + path;
  }

  private static void checkResource(URI resource) {
    boolean http = "http".equalsIgnoreCase(resource.getScheme()) || "https".equalsIgnoreCase(resource.getScheme());
    if (!http || resource.getRawAuthority() == null || resource.getRawQuery() != null
        || resource.getRawFragment() != null) {
      throw new IllegalArgumentException(ConfVars.MCP_OAUTH2_RESOURCE.getHiveName()
          + " must be an http or https URL without a query or a fragment: " + resource);
    }
  }

  // The principal mapper of the Metastore takes the user name from the one capturing group.
  private static void requireOneGroup(String pattern) {
    int groups;
    try {
      groups = Pattern.compile(pattern).matcher("").groupCount();
    } catch (PatternSyntaxException e) {
      throw new IllegalArgumentException(ConfVars.MCP_OAUTH2_PRINCIPAL_MAPPER_REGEX_PATTERN.getHiveName()
          + " is not a regular expression: " + pattern, e);
    }
    if (groups != 1) {
      throw new IllegalArgumentException(ConfVars.MCP_OAUTH2_PRINCIPAL_MAPPER_REGEX_PATTERN.getHiveName()
          + " must capture the user name in exactly one group: " + pattern);
    }
  }

  private static List<String> scopes(String scope) {
    return Arrays.stream(scope.trim().split("\\s+")).filter(scopeValue -> !scopeValue.isEmpty()).toList();
  }

  private static void requireConfigured(ConfVars setting, String value) {
    if (value.isEmpty()) {
      throw new IllegalArgumentException(setting.getHiveName() + " is not configured");
    }
  }
}
