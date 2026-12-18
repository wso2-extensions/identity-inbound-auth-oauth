/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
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
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.oauth2.dao;

import org.mockito.MockedStatic;
import org.mockito.invocation.InvocationOnMock;
import org.testng.annotations.AfterClass;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.core.util.IdentityDatabaseUtil;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.tokenprocessor.HashingPersistenceProcessor;
import org.wso2.carbon.identity.oauth.tokenprocessor.PlainTextPersistenceProcessor;
import org.wso2.carbon.identity.oauth2.dao.util.DAOUtils;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.model.RefreshTokenValidationDataDO;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotNull;

/**
 * Tests the user type of the access token read when validating a refresh token, in {@link TokenManagementDAOImpl}.
 */
@WithCarbonHome
public class TokenManagementDAOImplUserTypeTest {

    private static final String DB_NAME = "TokenManagementUserTypeDB";
    private static final String CONSUMER_KEY = "refresh-user-type-test-client-id";
    private static final String USER = "admin";
    private static final String SUPER_TENANT_DOMAIN = "carbon.super";
    private static final int SUPER_TENANT_ID = -1234;
    private static final String PRIMARY_USER_STORE = "PRIMARY";
    private static final String LOCAL_IDP = "LOCAL";
    private static final String SCOPE = "default";
    private static final String APPLICATION_USER_TOKEN_ID = "application-user-token-id";
    private static final String APPLICATION_TOKEN_ID = "application-token-id";

    private int consumerKeyId;
    private int localIdpId;
    private boolean idpIdColumnEnabled;

    private MockedStatic<IdentityDatabaseUtil> identityDatabaseUtil;
    private MockedStatic<OAuthServerConfiguration> oAuthServerConfiguration;
    private MockedStatic<OAuth2Util> oAuth2Util;
    private MockedStatic<IdentityUtil> identityUtil;
    private MockedStatic<IdentityTenantUtil> identityTenantUtil;

    @BeforeClass
    public void initTest() throws Exception {

        DAOUtils.initializeDataSource(DB_NAME, DAOUtils.getFilePath("identity.sql"));
        try (Connection connection = DAOUtils.getConnection(DB_NAME);
             Statement statement = connection.createStatement()) {
            statement.executeUpdate("INSERT INTO IDN_OAUTH_CONSUMER_APPS (CONSUMER_KEY, CONSUMER_SECRET, USERNAME, " +
                    "TENANT_ID, USER_DOMAIN, APP_NAME, OAUTH_VERSION, GRANT_TYPES) VALUES ('" + CONSUMER_KEY +
                    "', 'secret', '" + USER + "', " + SUPER_TENANT_ID + ", '" + PRIMARY_USER_STORE + "', " +
                    "'refreshUserTypeApp', 'OAuth-2.0', 'password client_credentials refresh_token')");
            statement.executeUpdate("INSERT INTO IDP (TENANT_ID, NAME, UUID) VALUES (" + SUPER_TENANT_ID + ", '" +
                    LOCAL_IDP + "', '" + UUID.randomUUID() + "')");
            consumerKeyId = getId(statement, "SELECT ID FROM IDN_OAUTH_CONSUMER_APPS WHERE CONSUMER_KEY = '" +
                    CONSUMER_KEY + "'");
            localIdpId = getId(statement, "SELECT ID FROM IDP WHERE NAME = '" + LOCAL_IDP + "' AND TENANT_ID = " +
                    SUPER_TENANT_ID);
            insertToken(connection, APPLICATION_USER_TOKEN_ID, OAuthConstants.UserType.APPLICATION_USER, "password",
                    new Timestamp(System.currentTimeMillis() - 120000));
            insertToken(connection, APPLICATION_TOKEN_ID, OAuthConstants.UserType.APPLICATION,
                    "client_credentials", new Timestamp(System.currentTimeMillis() - 60000));
        }
    }

    @AfterClass
    public void tearDown() throws Exception {

        DAOUtils.closeDataSource(DB_NAME);
    }

    @BeforeMethod
    public void setUp() throws Exception {

        idpIdColumnEnabled = OAuth2ServiceComponentHolder.isIDPIdColumnEnabled();

        identityDatabaseUtil = mockStatic(IdentityDatabaseUtil.class);
        identityDatabaseUtil.when(() -> IdentityDatabaseUtil.closeAllConnections(any(Connection.class),
                any(ResultSet.class), any(PreparedStatement.class))).thenCallRealMethod();
        identityDatabaseUtil.when(() -> IdentityDatabaseUtil.getDBConnection(anyBoolean()))
                .thenAnswer(invocation -> DAOUtils.getConnection(DB_NAME));

        OAuthServerConfiguration mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
        lenient().when(mockOAuthServerConfiguration.getPersistenceProcessor())
                .thenReturn(new PlainTextPersistenceProcessor());
        lenient().when(mockOAuthServerConfiguration.getHashAlgorithm()).thenReturn("SHA-256");
        oAuthServerConfiguration = mockStatic(OAuthServerConfiguration.class);
        oAuthServerConfiguration.when(OAuthServerConfiguration::getInstance).thenReturn(mockOAuthServerConfiguration);

        identityUtil = mockStatic(IdentityUtil.class);
        identityUtil.when(() -> IdentityUtil.isUserStoreCaseSensitive(anyString(), anyInt())).thenReturn(true);

        identityTenantUtil = mockStatic(IdentityTenantUtil.class);
        identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(SUPER_TENANT_ID))
                .thenReturn(SUPER_TENANT_DOMAIN);

        oAuth2Util = mockStatic(OAuth2Util.class, InvocationOnMock::callRealMethod);
        oAuth2Util.when(() -> OAuth2Util.getAppTenantId(anyString())).thenReturn(SUPER_TENANT_ID);
        oAuth2Util.when(() -> OAuth2Util.getTenantDomain(SUPER_TENANT_ID)).thenReturn(SUPER_TENANT_DOMAIN);
    }

    @AfterMethod(alwaysRun = true)
    public void closeMocks() {

        OAuth2ServiceComponentHolder.setIDPIdColumnEnabled(idpIdColumnEnabled);
        identityDatabaseUtil.close();
        oAuthServerConfiguration.close();
        oAuth2Util.close();
        identityUtil.close();
        identityTenantUtil.close();
    }

    @DataProvider(name = "idpIdColumnEnabledProvider")
    public Object[][] idpIdColumnEnabledProvider() {

        return new Object[][]{{true}, {false}};
    }

    @Test(dataProvider = "idpIdColumnEnabledProvider")
    public void testValidateRefreshTokenReturnsUserTypeOfAccessToken(boolean isIDPIdColumnEnabled)
            throws Exception {

        // The user type of the access token being refreshed is needed to clear its cache entry, as the tokens of
        // each user type are cached against separate keys.
        OAuth2ServiceComponentHolder.setIDPIdColumnEnabled(isIDPIdColumnEnabled);
        TokenManagementDAOImpl tokenManagementDAO = new TokenManagementDAOImpl();

        String[][] tokens = {{APPLICATION_USER_TOKEN_ID, OAuthConstants.UserType.APPLICATION_USER},
                {APPLICATION_TOKEN_ID, OAuthConstants.UserType.APPLICATION}};
        for (String[] token : tokens) {
            RefreshTokenValidationDataDO validationDataDO = tokenManagementDAO.validateRefreshToken(CONSUMER_KEY,
                    getRefreshToken(token[0]));
            assertNotNull(validationDataDO);
            assertEquals(validationDataDO.getTokenId(), token[0]);
            assertEquals(validationDataDO.getUserType(), token[1],
                    "The user type of the access token being refreshed should be returned.");
            if (isIDPIdColumnEnabled) {
                // The user type follows the IdP name column, which must still be read from its own column.
                assertEquals(validationDataDO.getAuthorizedUser().getFederatedIdPName(), LOCAL_IDP);
            }
        }
    }

    private void insertToken(Connection connection, String tokenId, String userType, String grantType,
                             Timestamp timeCreated) throws Exception {

        String sql = "INSERT INTO IDN_OAUTH2_ACCESS_TOKEN (TOKEN_ID, ACCESS_TOKEN, REFRESH_TOKEN, " +
                "REFRESH_TOKEN_HASH, CONSUMER_KEY_ID, AUTHZ_USER, TENANT_ID, USER_DOMAIN, USER_TYPE, GRANT_TYPE, " +
                "TIME_CREATED, REFRESH_TOKEN_TIME_CREATED, VALIDITY_PERIOD, REFRESH_TOKEN_VALIDITY_PERIOD, " +
                "TOKEN_SCOPE_HASH, TOKEN_STATE, TOKEN_STATE_ID, SUBJECT_IDENTIFIER, IDP_ID) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 3600, 3600, ?, 'ACTIVE', 'NONE', ?, ?)";
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, tokenId);
            statement.setString(2, tokenId + "-access-token");
            statement.setString(3, getRefreshToken(tokenId));
            // Refresh tokens are looked up by their hash.
            statement.setString(4, new HashingPersistenceProcessor().getProcessedRefreshToken(
                    getRefreshToken(tokenId)));
            statement.setInt(5, consumerKeyId);
            statement.setString(6, USER);
            statement.setInt(7, SUPER_TENANT_ID);
            statement.setString(8, PRIMARY_USER_STORE);
            statement.setString(9, userType);
            statement.setString(10, grantType);
            statement.setTimestamp(11, timeCreated);
            statement.setTimestamp(12, timeCreated);
            statement.setString(13, SCOPE);
            statement.setString(14, USER);
            statement.setInt(15, localIdpId);
            statement.executeUpdate();
        }
    }

    private static String getRefreshToken(String tokenId) {

        return tokenId + "-refresh-token";
    }

    private static int getId(Statement statement, String query) throws Exception {

        try (ResultSet resultSet = statement.executeQuery(query)) {
            resultSet.next();
            return resultSet.getInt(1);
        }
    }
}
