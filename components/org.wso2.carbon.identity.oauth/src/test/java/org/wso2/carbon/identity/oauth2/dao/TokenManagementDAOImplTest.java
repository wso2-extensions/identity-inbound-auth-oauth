/*
 * Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com)
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.oauth2.dao;

import org.mockito.MockedStatic;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.core.util.IdentityDatabaseUtil;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.tokenprocessor.TokenPersistenceProcessor;
import org.wso2.carbon.identity.oauth2.dao.util.DAOUtils;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;

/**
 * Tests the app-wide token revocations of {@link TokenManagementDAOImpl}, which filter tokens on the ID of the
 * consumer app resolved from its consumer key and tenant.
 */
@WithCarbonHome
public class TokenManagementDAOImplTest {

    private static final String DB_NAME = "TokenManagementDB";
    private static final String CONSUMER_KEY = "revokeAppConsumerKey";
    private static final String OTHER_CONSUMER_KEY = "revokeOtherAppConsumerKey";
    private static final int APP_TENANT_ID = 1;
    private static final int OTHER_TENANT_ID = 2;
    private static final String ACTIVE = "ACTIVE";
    private static final String REVOKED = "REVOKED";

    // Tokens: the app's own tenant user, a user of another tenant (SaaS), another app, and the same consumer key
    // registered in another tenant.
    private static final String APP_TOKEN = "revoke-app-token";
    private static final String APP_SAAS_TOKEN = "revoke-app-saas-token";
    private static final String OTHER_APP_TOKEN = "revoke-other-app-token";
    private static final String SAME_KEY_OTHER_TENANT_TOKEN = "revoke-same-key-other-tenant-token";

    private MockedStatic<IdentityDatabaseUtil> identityDatabaseUtil;
    private MockedStatic<IdentityTenantUtil> identityTenantUtil;
    private MockedStatic<IdentityUtil> identityUtil;
    private MockedStatic<OAuthServerConfiguration> oAuthServerConfiguration;
    private TokenManagementDAOImpl tokenManagementDAO;

    @BeforeClass
    public void initTest() throws Exception {

        DAOUtils.initializeDataSource(DB_NAME, DAOUtils.getFilePath("identity.sql"));
    }

    @BeforeMethod
    public void setUp() throws Exception {

        identityDatabaseUtil = mockStatic(IdentityDatabaseUtil.class);
        identityDatabaseUtil.when(IdentityDatabaseUtil::getDBConnection)
                .thenAnswer(invocation -> DAOUtils.getConnection(DB_NAME));
        identityTenantUtil = mockStatic(IdentityTenantUtil.class);
        identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(APP_TENANT_ID);
        identityUtil = mockStatic(IdentityUtil.class);
        identityUtil.when(IdentityUtil::getPrimaryDomainName).thenReturn("PRIMARY");
        oAuthServerConfiguration = mockStatic(OAuthServerConfiguration.class);
        OAuthServerConfiguration mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
        oAuthServerConfiguration.when(OAuthServerConfiguration::getInstance).thenReturn(mockOAuthServerConfiguration);
        when(mockOAuthServerConfiguration.getPersistenceProcessor())
                .thenReturn(mock(TokenPersistenceProcessor.class));

        try (Connection connection = DAOUtils.getConnection(DB_NAME);
             Statement statement = connection.createStatement()) {
            statement.executeUpdate("DELETE FROM IDN_OAUTH2_ACCESS_TOKEN");
            statement.executeUpdate("DELETE FROM IDN_OAUTH_CONSUMER_APPS");
            int appId = insertApp(connection, CONSUMER_KEY, APP_TENANT_ID);
            int otherAppId = insertApp(connection, OTHER_CONSUMER_KEY, APP_TENANT_ID);
            int sameKeyOtherTenantAppId = insertApp(connection, CONSUMER_KEY, OTHER_TENANT_ID);
            insertActiveToken(connection, APP_TOKEN, appId, APP_TENANT_ID);
            insertActiveToken(connection, APP_SAAS_TOKEN, appId, OTHER_TENANT_ID);
            insertActiveToken(connection, OTHER_APP_TOKEN, otherAppId, APP_TENANT_ID);
            insertActiveToken(connection, SAME_KEY_OTHER_TENANT_TOKEN, sameKeyOtherTenantAppId, OTHER_TENANT_ID);
        }
        tokenManagementDAO = new TokenManagementDAOImpl();
    }

    @AfterMethod(alwaysRun = true)
    public void tearDown() {

        identityDatabaseUtil.close();
        identityTenantUtil.close();
        identityUtil.close();
        oAuthServerConfiguration.close();
    }

    @Test
    public void testRevokeTokensRevokesOnlyTheTokensOfTheAppInItsTenant() throws Exception {

        tokenManagementDAO.revokeTokens(CONSUMER_KEY, new String[]{APP_TOKEN, APP_SAAS_TOKEN});

        assertEquals(getTokenState(APP_TOKEN), REVOKED);
        assertEquals(getTokenState(APP_SAAS_TOKEN), REVOKED);
        assertEquals(getTokenState(OTHER_APP_TOKEN), ACTIVE);
        assertEquals(getTokenState(SAME_KEY_OTHER_TENANT_TOKEN), ACTIVE);
    }

    @Test
    public void testRevokeTokensOfUnknownConsumerKeyRevokesNothing() throws Exception {

        tokenManagementDAO.revokeTokens("unknownConsumerKey", new String[]{APP_TOKEN});

        assertEquals(getTokenState(APP_TOKEN), ACTIVE);
        assertEquals(getTokenState(APP_SAAS_TOKEN), ACTIVE);
        assertEquals(getTokenState(OTHER_APP_TOKEN), ACTIVE);
        assertEquals(getTokenState(SAME_KEY_OTHER_TENANT_TOKEN), ACTIVE);
    }

    @Test
    public void testRevokeSaaSTokensOfOtherTenantsRevokesOnlyOtherTenantTokensOfTheApp() throws Exception {

        tokenManagementDAO.revokeSaaSTokensOfOtherTenants(CONSUMER_KEY, APP_TENANT_ID);

        assertEquals(getTokenState(APP_SAAS_TOKEN), REVOKED);
        assertEquals(getTokenState(APP_TOKEN), ACTIVE);
        assertEquals(getTokenState(OTHER_APP_TOKEN), ACTIVE);
        assertEquals(getTokenState(SAME_KEY_OTHER_TENANT_TOKEN), ACTIVE);
    }

    private static int insertApp(Connection connection, String consumerKey, int tenantId) throws SQLException {

        try (PreparedStatement statement = connection.prepareStatement("INSERT INTO IDN_OAUTH_CONSUMER_APPS " +
                "(CONSUMER_KEY, CONSUMER_SECRET, USERNAME, TENANT_ID, USER_DOMAIN, APP_NAME, OAUTH_VERSION, " +
                "GRANT_TYPES, APP_STATE) VALUES (?, 'secret', 'admin', ?, 'PRIMARY', ?, 'OAuth-2.0', " +
                "'authorization_code', 'ACTIVE')")) {
            statement.setString(1, consumerKey);
            statement.setInt(2, tenantId);
            statement.setString(3, consumerKey + "-" + tenantId);
            statement.executeUpdate();
        }
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT ID FROM IDN_OAUTH_CONSUMER_APPS WHERE CONSUMER_KEY = ? AND TENANT_ID = ?")) {
            statement.setString(1, consumerKey);
            statement.setInt(2, tenantId);
            try (ResultSet resultSet = statement.executeQuery()) {
                resultSet.next();
                return resultSet.getInt(1);
            }
        }
    }

    private static void insertActiveToken(Connection connection, String accessToken, int consumerAppId,
                                          int tenantId) throws SQLException {

        try (PreparedStatement statement = connection.prepareStatement("INSERT INTO IDN_OAUTH2_ACCESS_TOKEN " +
                "(TOKEN_ID, ACCESS_TOKEN, CONSUMER_KEY_ID, AUTHZ_USER, TENANT_ID, USER_DOMAIN, USER_TYPE, " +
                "GRANT_TYPE, TIME_CREATED, REFRESH_TOKEN_TIME_CREATED, VALIDITY_PERIOD, TOKEN_SCOPE_HASH, " +
                "TOKEN_STATE) VALUES (?, ?, ?, ?, ?, 'PRIMARY', 'APPLICATION_USER', 'authorization_code', NOW(), " +
                "NOW(), 3600000, 'hash', 'ACTIVE')")) {
            statement.setString(1, accessToken + "-id");
            statement.setString(2, accessToken);
            statement.setInt(3, consumerAppId);
            statement.setString(4, accessToken + "-user");
            statement.setInt(5, tenantId);
            statement.executeUpdate();
        }
    }

    private static String getTokenState(String accessToken) throws SQLException {

        try (Connection connection = DAOUtils.getConnection(DB_NAME);
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT TOKEN_STATE FROM IDN_OAUTH2_ACCESS_TOKEN WHERE ACCESS_TOKEN = ?")) {
            statement.setString(1, accessToken);
            try (ResultSet resultSet = statement.executeQuery()) {
                resultSet.next();
                return resultSet.getString(1);
            }
        }
    }
}
