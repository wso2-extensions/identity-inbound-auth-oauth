/*
 * Copyright (c) 2017-2026, WSO2 LLC. (http://www.wso2.com).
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

package org.wso2.carbon.identity.oauth2.token.handlers.grant;

import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.MockitoAnnotations;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.base.MultitenantConstants;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.action.execution.api.exception.ActionExecutionException;
import org.wso2.carbon.identity.action.execution.api.model.ActionType;
import org.wso2.carbon.identity.action.execution.api.model.SuccessStatus;
import org.wso2.carbon.identity.action.execution.api.service.ActionExecutorService;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.base.IdentityException;
import org.wso2.carbon.identity.central.log.mgt.internal.CentralLogMgtServiceComponentHolder;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.common.testng.WithH2Database;
import org.wso2.carbon.identity.common.testng.WithRealmService;
import org.wso2.carbon.identity.compatibility.settings.core.exception.CompatibilitySettingServerException;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySetting;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySettingGroup;
import org.wso2.carbon.identity.compatibility.settings.core.service.CompatibilitySettingsService;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.event.services.IdentityEventService;
import org.wso2.carbon.identity.oauth.IdentityOAuthAdminException;
import org.wso2.carbon.identity.oauth.cache.CacheEntry;
import org.wso2.carbon.identity.oauth.cache.OAuthCache;
import org.wso2.carbon.identity.oauth.cache.OAuthCacheKey;
import org.wso2.carbon.identity.oauth.common.GrantType;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.config.OAuthCallbackHandlerMetaData;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDAO;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth.internal.OAuthComponentServiceHolder;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.OAuth2Constants;
import org.wso2.carbon.identity.oauth2.TestConstants;
import org.wso2.carbon.identity.oauth2.dao.AccessTokenDAO;
import org.wso2.carbon.identity.oauth2.dao.AccessTokenDAOImpl;
import org.wso2.carbon.identity.oauth2.dao.OAuthTokenPersistenceFactory;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenRespDTO;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.token.JWTTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.token.OauthTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.OauthTokenIssuerImpl;
import org.wso2.carbon.identity.oauth2.token.bindings.TokenBinding;
import org.wso2.carbon.identity.oauth2.util.AuthzUtil;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.identity.oauth2.validators.OAuth2ScopeHandler;
import org.wso2.carbon.identity.organization.management.service.OrganizationManager;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementException;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.wso2.carbon.identity.application.mgt.ApplicationConstants.DEFAULT_BACKCHANNEL_LOGOUT_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.TokenStates.TOKEN_STATE_ACTIVE;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.TokenStates.TOKEN_STATE_REVOKED;
import static org.wso2.carbon.identity.oauth2.token.handlers.grant.AbstractAuthorizationGrantHandler.SECONDS_TO_MILISECONDS_FACTOR;

@WithCarbonHome
@WithH2Database(jndiName = "jdbc/WSO2IdentityDB",
        files = {"dbScripts/identity.sql", "dbScripts/insert_application_and_token.sql",
                "dbScripts/insert_consumer_app.sql", "dbScripts/insert_local_idp.sql"})
@WithRealmService(injectToSingletons = {OAuthComponentServiceHolder.class})
public class AbstractAuthorizationGrantHandlerTest {

    private AbstractAuthorizationGrantHandler handler;
    @Mock
    private ActionExecutorService mockActionExecutionService;

    private RefreshGrantHandler refreshGrantHandler;
    private AuthenticatedUser authenticatedUser;
    private String clientId;
    private String appId = "TestApp1";
    private static final String OAUTH_APP_PROPERTY = "OAuthAppDO";

    private static final String CUSTOM_GRANT = "custom grant";
    private static final String DEFAULT_CALLBACK_HANDLER_CLASS_NAME =
            "org.wso2.carbon.identity.oauth.callback.DefaultCallbackHandler";
    private static final String PASSWORD_GRANT = "password";
    private OAuthAppDO oAuthAppDO;
    private MockedStatic<AuthzUtil> mockedAuthzUtil;

    @BeforeMethod
    public void setUp() throws IdentityOAuth2Exception, IdentityOAuthAdminException, ActionExecutionException {
        authenticatedUser = new AuthenticatedUser() {

        };
        OAuthComponentServiceHolder.getInstance().setRealmService(IdentityTenantUtil.getRealmService());

        OAuthComponentServiceHolder.getInstance().setActionExecutorService(mockActionExecutionService);
        MockitoAnnotations.initMocks(this);
        when(mockActionExecutionService.execute(any(ActionType.class), any(), any())).thenReturn(
                new SuccessStatus.Builder().build());

        authenticatedUser.setUserName("randomUser");
        authenticatedUser.setTenantDomain("Homeless");
        authenticatedUser.setUserStoreDomain("Street");
        authenticatedUser.setUserId("4b4414e1-916b-4475-aaee-6b0751c29ff6");
        clientId = UUID.randomUUID().toString();
        appId = clientId;

        handler = new MockAuthzGrantHandler();
        handler.init();

        OAuthAppDAO oAuthAppDAO = new OAuthAppDAO();
        oAuthAppDO = new OAuthAppDO();
        oAuthAppDO.setApplicationName(appId);
        oAuthAppDO.setOauthConsumerKey(clientId);
        oAuthAppDO.setUser(authenticatedUser);
        oAuthAppDO.setCallbackUrl("http://i.have.nowhere.to.go");
        oAuthAppDO.setOauthVersion(OAuthConstants.OAuthVersions.VERSION_2);
        oAuthAppDO.setBackChannelLogoutUrl(DEFAULT_BACKCHANNEL_LOGOUT_URL);

        oAuthAppDAO.addOAuthApplication(oAuthAppDO);

    }

    @BeforeClass
    public void setUpMocks() {

        IdentityEventService identityEventService = mock(IdentityEventService.class);
        CentralLogMgtServiceComponentHolder.getInstance().setIdentityEventService(identityEventService);
        Mockito.clearAllCaches();
        mockedAuthzUtil = mockStatic(AuthzUtil.class);
        mockedAuthzUtil.when(AuthzUtil::isLegacyAuthzRuntime).thenReturn(false);
    }

    @AfterClass
    public void tearDown() {

        CentralLogMgtServiceComponentHolder.getInstance().setIdentityEventService(null);
        mockedAuthzUtil.close();
    }

    @Test(dataProvider = "IssueWithRenewDataProvider", expectedExceptions = IdentityOAuth2Exception.class)
    public void testIssueWithRenewWithoutRevokingExistingEnabled
            (boolean cacheEnabled, boolean cacheEntryAvailable, long cachedTokenValidity,
             long cachedRefreshTokenValidity, long dbTokenValidity, long dbRefreshTokenValidity,
             boolean dbEntryAvailable, String dbTokenState, boolean tokenLoggable, boolean setBindingReference)
            throws Exception {

        PrivilegedCarbonContext.startTenantFlow();
        PrivilegedCarbonContext.getThreadLocalCarbonContext()
                .setTenantDomain(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);

        Map<String, AuthorizationGrantHandler> supportedGrantTypes = new HashMap<>();
        supportedGrantTypes.put("refresh_token", refreshGrantHandler);

        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO = new OAuth2AccessTokenReqDTO();
        oAuth2AccessTokenReqDTO.setClientId(clientId);
        oAuth2AccessTokenReqDTO.setGrantType(PASSWORD_GRANT);  // Ensure the grant type is valid for renewal

        OAuthTokenReqMessageContext tokReqMsgCtx = new OAuthTokenReqMessageContext(oAuth2AccessTokenReqDTO);
        tokReqMsgCtx.setAuthorizedUser(authenticatedUser);
        tokReqMsgCtx.setScope(new String[]{"scope1", "scope2"});

        tokReqMsgCtx.addProperty("OAuthAppDO", oAuthAppDO);

        TokenBinding tokenBinding = new TokenBinding();
        if (setBindingReference) {
            tokenBinding.setBindingReference("bindingReference");
        }
        tokReqMsgCtx.setTokenBinding(tokenBinding);

        // Mocking static methods using try-with-resources
        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuth2Util> oauth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {

            identityUtil.when(() -> IdentityUtil.getProperty(anyString()))
                    .thenReturn(Boolean.TRUE.toString());

            OAuthComponentServiceHolder.getInstance().setActionExecutorService(mockActionExecutionService);
            OAuthTokenPersistenceFactory persistenceFactory = mock(OAuthTokenPersistenceFactory.class);
            when(persistenceFactory.getAccessTokenDAO()).thenReturn(new AccessTokenDAOImpl());

            OauthTokenIssuer oauthTokenIssuer = mock(JWTTokenIssuer.class);
            when(oauthTokenIssuer.getAccessTokenType()).thenReturn("jwt");
            oauth2Util.when(() -> OAuth2Util.getOAuthTokenIssuerForOAuthApp(clientId)).thenReturn(oauthTokenIssuer);
            oauth2Util.when(() -> OAuth2Util.getAppInformationByClientId(eq(clientId), anyString())).
                    thenReturn(oAuthAppDO);

            identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(-1234);
            // Set allowed grant types (ensure PASSWORD_GRANT is allowed for renewal)
            OAuth2ServiceComponentHolder.setJwtRenewWithoutRevokeAllowedGrantTypes(
                    Collections.singletonList("password")); // This allows PASSWORD_GRANT

            OAuth2AccessTokenRespDTO tokenRespDTO = handler.issue(tokReqMsgCtx);
        } finally {
            PrivilegedCarbonContext.endTenantFlow();
        }
    }

    @DataProvider(name = "IssueDataProvider")
    public Object[][] issueDataProvider() {
        Object[][] objects = {
                {true, true, 3600L, 3600L, 0L, 0L, false, TOKEN_STATE_ACTIVE, false},
                {true, true, 0L, 3600L, 0L, 0L, false, TOKEN_STATE_ACTIVE, false},
                {true, true, 0L, 0L, 0L, 0L, false, TOKEN_STATE_ACTIVE, false},
                {true, false, 0L, 0L, 0L, 0L, false, TOKEN_STATE_ACTIVE, false},
                {false, false, 0L, 0L, 3600L, 0L, true, TOKEN_STATE_ACTIVE, false},
                {false, false, 0L, 0L, 3600L, 0L, true, TOKEN_STATE_REVOKED, false},
                {false, false, 0L, 0L, 0L, 0L, true, TOKEN_STATE_ACTIVE, false},
                {false, false, 0L, 0L, 0L, 3600L, true, TOKEN_STATE_ACTIVE, false},
                {true, false, 0L, 0L, 3600L, 0L, true, TOKEN_STATE_ACTIVE, false},
                {true, false, 0L, 0L, 3600L, 0L, true, TOKEN_STATE_REVOKED, false},
                {true, false, 0L, 0L, 0L, 0L, true, TOKEN_STATE_ACTIVE, false},
                {true, false, 0L, 0L, 0L, 3600L, true, TOKEN_STATE_ACTIVE, false},

                {true, true, 3600L, 3600L, 0L, 0L, false, TOKEN_STATE_ACTIVE, true},
                {true, true, 0L, 3600L, 0L, 0L, false, TOKEN_STATE_ACTIVE, true},
                {true, true, 0L, 0L, 0L, 0L, false, TOKEN_STATE_ACTIVE, true},
                {true, false, 0L, 0L, 0L, 0L, false, TOKEN_STATE_ACTIVE, true},
                {false, false, 0L, 0L, 3600L, 0L, true, TOKEN_STATE_ACTIVE, true},
                {false, false, 0L, 0L, 3600L, 0L, true, TOKEN_STATE_REVOKED, true},
                {false, false, 0L, 0L, 0L, 0L, true, TOKEN_STATE_ACTIVE, true},
                {false, false, 0L, 0L, 0L, 3600L, true, TOKEN_STATE_ACTIVE, true},
                {true, false, 0L, 0L, 3600L, 0L, true, TOKEN_STATE_ACTIVE, true},
                {true, false, 0L, 0L, 3600L, 0L, true, TOKEN_STATE_REVOKED, true},
                {true, false, 0L, 0L, 0L, 0L, true, TOKEN_STATE_ACTIVE, true},
                {true, false, 0L, 0L, 0L, 3600L, true, TOKEN_STATE_ACTIVE, true},
                {true, true, 0L, 0L, -1L, 3600L, true, TOKEN_STATE_ACTIVE, true},
                {false, true, 0L, 0L, -1L, 3600L, true, TOKEN_STATE_ACTIVE, true}};
        return objects;
    }

    @DataProvider(name = "IssueWithRenewDataProvider")
    public Object[][] issueWithRenewDataProvider() {
        return new Object[][]{
                {true, true, 3600L, 3600L, 0L, 0L, false, TOKEN_STATE_ACTIVE, false, true},
                {true, true, 3600L, 3600L, 0L, 0L, false, TOKEN_STATE_ACTIVE, false, false}
        };
    }

    @Test(dataProvider = "IssueDataProvider")
    public void testIssue(boolean cacheEnabled, boolean cacheEntryAvailable, long cachedTokenValidity,
                          long cachedRefreshTokenValidity, long dbTokenValidity, long dbRefreshTokenValidity,
                          boolean dbEntryAvailable, String dbTokenState, boolean tokenLoggable)
            throws Exception {

        PrivilegedCarbonContext.startTenantFlow();
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain(
                MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        OAuthComponentServiceHolder.getInstance().setActionExecutorService(mockActionExecutionService);


        Map<String, AuthorizationGrantHandler> supportedGrantTypes = new HashMap<>();
        supportedGrantTypes.put("refresh_token", refreshGrantHandler);

        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO = new OAuth2AccessTokenReqDTO();
        oAuth2AccessTokenReqDTO.setClientId(clientId);
        oAuth2AccessTokenReqDTO.setGrantType(PASSWORD_GRANT);

        OAuthTokenReqMessageContext tokReqMsgCtx = new OAuthTokenReqMessageContext(oAuth2AccessTokenReqDTO);
        tokReqMsgCtx.setAuthorizedUser(authenticatedUser);
        tokReqMsgCtx.setScope(new String[]{"scope1", "scope2"});
        tokReqMsgCtx.setValidityPeriod(cachedTokenValidity);
        tokReqMsgCtx.setRefreshTokenvalidityPeriod(cachedRefreshTokenValidity);
        tokReqMsgCtx.setRefreshTokenValidityPeriodInMillis(cachedRefreshTokenValidity * SECONDS_TO_MILISECONDS_FACTOR);

        OAuth2AccessTokenRespDTO tokenRespDTO = handler.issue(tokReqMsgCtx);
        assertNotNull(tokenRespDTO.getAccessToken());
        assertNotNull(tokenRespDTO.getTokenId());
        assertEquals(tokenRespDTO.getAuthorizedScopes(), "scope1 scope2");

        if (cachedTokenValidity > 0) {
            assertEquals(tokenRespDTO.getExpiresIn(), cachedTokenValidity);
        } else {
            assertEquals(tokenRespDTO.getExpiresIn(), 9223372036854775L);
        }
        if (cachedTokenValidity > 0 && cachedRefreshTokenValidity > 0) {
            assertEquals(tokenRespDTO.getRefreshTokenExpiresInMillis(),
                    cachedRefreshTokenValidity * SECONDS_TO_MILISECONDS_FACTOR);
        } else {
            assertEquals(tokenRespDTO.getRefreshTokenExpiresInMillis(), 9223372036854775807L);
        }
        PrivilegedCarbonContext.endTenantFlow();
    }

    @DataProvider(name = "AuthorizeAccessDelegationDataProvider")
    public Object[][] buildAuthorizeAccessDelegationDataProvider() {

        return new Object[][]{{GrantType.SAML20_BEARER.toString()}, {GrantType.IWA_NTLM.toString()},
                {PASSWORD_GRANT}};
    }

    @Test(dataProvider = "AuthorizeAccessDelegationDataProvider")
    public void testAuthorizeAccessDelegation(String grantType) throws Exception {

        Set<OAuthCallbackHandlerMetaData> callbackHandlerMetaData = new HashSet<>();
        callbackHandlerMetaData.add(new OAuthCallbackHandlerMetaData(DEFAULT_CALLBACK_HANDLER_CLASS_NAME, null, 1));

        //        OAuthCallbackManager oAuthCallbackManager = new OAuthCallbackManager();
        //        Field field = AbstractAuthorizationGrantHandler.class.getDeclaredField("callbackManager");
        //        field.setAccessible(true);
        //        field.set(handler, oAuthCallbackManager);
        //        field.setAccessible(false);

        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO = new OAuth2AccessTokenReqDTO();
        oAuth2AccessTokenReqDTO.setClientId(clientId);
        oAuth2AccessTokenReqDTO.setGrantType(grantType);

        OAuthTokenReqMessageContext tokReqMsgCtx = new OAuthTokenReqMessageContext(oAuth2AccessTokenReqDTO);
        tokReqMsgCtx.setScope(new String[]{"scope1", "scope2"});
        tokReqMsgCtx.setAuthorizedUser(authenticatedUser);

        boolean result = handler.authorizeAccessDelegation(tokReqMsgCtx);
        assertTrue(result);
    }

    @DataProvider(name = "IsAuthorizedClientDataProvider")
    public Object[][] buildIsAuthorizedClient() {

        return new Object[][]{
                {true, GrantType.SAML20_BEARER.toString() + " " + GrantType.IWA_NTLM.toString() + " " + PASSWORD_GRANT,
                        PASSWORD_GRANT, true},
                {true, GrantType.SAML20_BEARER.toString() + " " + GrantType.IWA_NTLM.toString(), PASSWORD_GRANT,
                        false}, {true, null, PASSWORD_GRANT, false}, {false, null, PASSWORD_GRANT, false}};
    }

    @Test(dataProvider = "IsAuthorizedClientDataProvider")
    public void testIsAuthorizedClient(boolean oAuthAppDOAvailable, String grantTypes, String grantType, boolean result)
            throws Exception {

        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO = new OAuth2AccessTokenReqDTO();
        oAuth2AccessTokenReqDTO.setClientId(clientId);
        oAuth2AccessTokenReqDTO.setGrantType(grantType);

        OAuthTokenReqMessageContext tokReqMsgCtx = new OAuthTokenReqMessageContext(oAuth2AccessTokenReqDTO);
        tokReqMsgCtx.setScope(new String[]{"scope1", "scope2"});
        tokReqMsgCtx.setAuthorizedUser(authenticatedUser);

        if (oAuthAppDOAvailable) {
            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            oAuthAppDO.setGrantTypes(grantTypes);
            tokReqMsgCtx.addProperty("OAuthAppDO", oAuthAppDO);
        }

        assertEquals(handler.isAuthorizedClient(tokReqMsgCtx), result);
    }

    @Test(expectedExceptions = IdentityOAuth2Exception.class)
    public void testStoreAccessToken() throws IdentityException {

        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO = new OAuth2AccessTokenReqDTO();
        AccessTokenDO newAccessTokenDO = new AccessTokenDO();
        AccessTokenDO existingAccessTokenDO = new AccessTokenDO();
        newAccessTokenDO.setAuthzUser(authenticatedUser);
        newAccessTokenDO.setScope(new String[]{"scope1", "scope2"});

        handler.storeAccessToken(oAuth2AccessTokenReqDTO, TestConstants.USERSTORE_DOMAIN, newAccessTokenDO,
                TestConstants.NEW_ACCESS_TOKEN, existingAccessTokenDO);

        verify(handler).storeAccessToken(oAuth2AccessTokenReqDTO, TestConstants.USERSTORE_DOMAIN, newAccessTokenDO,
                TestConstants.NEW_ACCESS_TOKEN, existingAccessTokenDO);
        handler.storeAccessToken(oAuth2AccessTokenReqDTO, TestConstants.USERSTORE_DOMAIN, newAccessTokenDO,
                TestConstants.NEW_ACCESS_TOKEN, existingAccessTokenDO);
    }

    @DataProvider(name = "BuildTokenRequestMessageContext")
    public Object[][] buildAttributeValues() {

        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO1 = new OAuth2AccessTokenReqDTO();
        oAuth2AccessTokenReqDTO1.setGrantType(GrantType.SAML20_BEARER.toString());
        OAuthTokenReqMessageContext oAuthTokenReqMessageContext1 = new OAuthTokenReqMessageContext(
                oAuth2AccessTokenReqDTO1);
        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO2 = new OAuth2AccessTokenReqDTO();
        oAuth2AccessTokenReqDTO2.setGrantType(GrantType.IWA_NTLM.toString());
        OAuthTokenReqMessageContext oAuthTokenReqMessageContext2 = new OAuthTokenReqMessageContext(
                oAuth2AccessTokenReqDTO2);
        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO3 = new OAuth2AccessTokenReqDTO();
        oAuth2AccessTokenReqDTO3.setGrantType(CUSTOM_GRANT);
        OAuthTokenReqMessageContext oAuthTokenReqMessageContext3 = new OAuthTokenReqMessageContext(
                oAuth2AccessTokenReqDTO3);
        OAuth2ScopeHandler oAuth2ScopeHandler1 = new OAuth2ScopeHandler() {

            @Override
            public boolean validateScope(OAuthTokenReqMessageContext tokReqMsgCtx) throws IdentityOAuth2Exception {
                return false;
            }

            @Override
            public boolean canHandle(OAuthTokenReqMessageContext tokReqMsgCtx) {
                return false;
            }
        };
        OAuth2ScopeHandler oAuth2ScopeHandler2 = new OAuth2ScopeHandler() {

            @Override
            public boolean validateScope(OAuthTokenReqMessageContext tokReqMsgCtx) throws IdentityOAuth2Exception {
                return true;
            }

            @Override
            public boolean canHandle(OAuthTokenReqMessageContext tokReqMsgCtx) {
                return true;
            }
        };
        OAuth2ScopeHandler oAuth2ScopeHandler3 = new OAuth2ScopeHandler() {

            @Override
            public boolean validateScope(OAuthTokenReqMessageContext tokReqMsgCtx) throws IdentityOAuth2Exception {
                return false;
            }

            @Override
            public boolean canHandle(OAuthTokenReqMessageContext tokReqMsgCtx) {
                return true;
            }
        };
        Set<OAuth2ScopeHandler> scopeHandlers = new HashSet<>();
        scopeHandlers.add(null);
        scopeHandlers.add(oAuth2ScopeHandler1);
        scopeHandlers.add(oAuth2ScopeHandler2);
        scopeHandlers.add(oAuth2ScopeHandler3);

        return new Object[][]{{oAuthTokenReqMessageContext1, Collections.EMPTY_SET, true},
                {oAuthTokenReqMessageContext2, Collections.EMPTY_SET, true},
                {oAuthTokenReqMessageContext3, Collections.EMPTY_SET, true},
                {oAuthTokenReqMessageContext3, scopeHandlers, false}};
    }

    @Test(dataProvider = "BuildTokenRequestMessageContext")
    public void testValidateScope(Object tokenRequestMessageContext, Set<OAuth2ScopeHandler> scopeHandlers,
                                  boolean expectedValue) throws IdentityOAuth2Exception {

        OAuthTokenReqMessageContext tokReqMsgCtx = (OAuthTokenReqMessageContext) tokenRequestMessageContext;
        OAuthServerConfiguration serverConfiguration = OAuthServerConfiguration.getInstance();
        serverConfiguration.setOAuth2ScopeHandlers(scopeHandlers);
        tokReqMsgCtx.addProperty(OAUTH_APP_PROPERTY, oAuthAppDO);
        assertEquals(handler.validateScope(tokReqMsgCtx), expectedValue);
    }

    @DataProvider(name = "BuildTokenRequestMsgContextForAuthorizedClient")
    public Object[][] buildTokenRequestMsgContextForAuthorizedClient() {

        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO = new OAuth2AccessTokenReqDTO();
        oAuth2AccessTokenReqDTO.setGrantType(GrantType.SAML20_BEARER.toString());
        OAuthTokenReqMessageContext oAuthTokenReqMessageContext1 = new OAuthTokenReqMessageContext(
                oAuth2AccessTokenReqDTO);
        OAuthTokenReqMessageContext oAuthTokenReqMessageContext2 = new OAuthTokenReqMessageContext(
                oAuth2AccessTokenReqDTO);
        OAuthTokenReqMessageContext oAuthTokenReqMessageContext3 = new OAuthTokenReqMessageContext(
                oAuth2AccessTokenReqDTO);
        OAuthAppDO oAuthAppDO1 = new OAuthAppDO();
        OAuthAppDO oAuthAppDO2 = new OAuthAppDO();
        OAuthAppDO oAuthAppDO3 = new OAuthAppDO();
        oAuthAppDO2.setGrantTypes(GrantType.SAML20_BEARER.toString());
        oAuthAppDO3.setGrantTypes(GrantType.IWA_NTLM.toString());
        oAuthTokenReqMessageContext1.addProperty("OAuthAppDO", oAuthAppDO1);
        oAuthTokenReqMessageContext2.addProperty("OAuthAppDO", oAuthAppDO2);
        oAuthTokenReqMessageContext3.addProperty("OAuthAppDO", oAuthAppDO3);

        return new Object[][]{{oAuthTokenReqMessageContext1, false, false},
                {oAuthTokenReqMessageContext1, true, false}, {oAuthTokenReqMessageContext2, false, true},
                {oAuthTokenReqMessageContext2, true, true}, {oAuthTokenReqMessageContext3, false, false},
                {oAuthTokenReqMessageContext3, true, false}};
    }

    @Test(dataProvider = "BuildTokenRequestMsgContextForAuthorizedClient")
    public void testIsAuthorizedClient(Object tokenRequestMsgCtx, boolean debugEnabled, boolean expectedValue)
            throws IdentityOAuth2Exception {
        OAuthTokenReqMessageContext tokReqMsgCtx = (OAuthTokenReqMessageContext) tokenRequestMsgCtx;
        assertEquals(handler.isAuthorizedClient(tokReqMsgCtx), expectedValue);
    }

    @Test
    public void testIssueExistingAccessTokensWithoutConsent() throws Exception {

        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO = new OAuth2AccessTokenReqDTO();
        oAuth2AccessTokenReqDTO.setClientId(clientId);
        oAuth2AccessTokenReqDTO.setGrantType("client_credential");

        AccessTokenDO existingAccessTokenDO = new AccessTokenDO();
        existingAccessTokenDO.setAuthzUser(authenticatedUser);
        existingAccessTokenDO.setScope(new String[]{"scope1", "scope2"});
        existingAccessTokenDO.setAccessToken("existingAccessToken");
        existingAccessTokenDO.setTokenState(TOKEN_STATE_ACTIVE);
        existingAccessTokenDO.setConsumerKey(clientId);

        OAuthTokenReqMessageContext tokReqMsgCtx = new OAuthTokenReqMessageContext(oAuth2AccessTokenReqDTO);
        authenticatedUser.setAccessingOrganization("orgabc");
        tokReqMsgCtx.setAuthorizedUser(authenticatedUser);
        tokReqMsgCtx.setScope(new String[]{"scope1", "scope2"});

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuth2Util> oauth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<OAuthTokenPersistenceFactory> factoryMock = mockStatic(OAuthTokenPersistenceFactory.class)) {

            OAuthComponentServiceHolder.getInstance().setActionExecutorService(mockActionExecutionService);

            identityUtil.when(() -> IdentityUtil.getProperty(anyString())).thenReturn(Boolean.TRUE.toString());
            identityUtil.when(() -> IdentityUtil.isTokenLoggable(anyString())).thenCallRealMethod();

            OauthTokenIssuer oauthTokenIssuer = mock(OauthTokenIssuerImpl.class);
            when(oauthTokenIssuer.getAccessTokenType()).thenReturn(OAuth2Constants.TokenTypes.OPAQUE);

            oauth2Util.when(() -> OAuth2Util.getOAuthTokenIssuerForOAuthApp(eq(clientId))).thenReturn(oauthTokenIssuer);
            oauth2Util.when(() -> OAuth2Util.getAppInformationByClientId(eq(clientId))).thenReturn(oAuthAppDO);
            oauth2Util.when(() -> OAuth2Util.getAppInformationByClientId(eq(clientId), any())).thenReturn(oAuthAppDO);
            oauth2Util.when(() -> OAuth2Util.isOrganizationValidAndActive(anyString())).thenReturn(true);
            oauth2Util.when(() -> OAuth2Util.buildScopeString(any())).thenCallRealMethod();
            oauth2Util.when(() -> OAuth2Util.getTokenPartitionedSqlByUserStore(anyString(), any()))
                    .thenCallRealMethod();
            oauth2Util.when(() -> OAuth2Util.getTokenExpireTimeMillis(eq(existingAccessTokenDO), eq(false)))
                    .thenReturn(3600L);

            OAuthCache mockOAuthCache = mock(OAuthCache.class);
            handler.oauthCache = mockOAuthCache;
            doNothing().when(mockOAuthCache).addToCache(any(OAuthCacheKey.class), any(CacheEntry.class));

            OAuthTokenPersistenceFactory mockFactory = mock(OAuthTokenPersistenceFactory.class);
            AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
            factoryMock.when(OAuthTokenPersistenceFactory::getInstance).thenReturn(mockFactory);
            when(mockFactory.getAccessTokenDAOImpl(anyString())).thenReturn(mockAccessTokenDAO);
            when(mockAccessTokenDAO.getLatestAccessToken(
                    eq(clientId),
                    eq(authenticatedUser),
                    eq(null),
                    eq("scope1 scope2"),
                    eq("NONE"),
                    eq(false),
                    eq(OAuthConstants.UserType.APPLICATION_USER))).thenReturn(existingAccessTokenDO);

            OAuth2AccessTokenRespDTO tokenRespDTO = handler.issue(tokReqMsgCtx);
            assertNotNull(tokenRespDTO.getAccessToken());
            assertEquals(tokenRespDTO.getAccessToken(), existingAccessTokenDO.getAccessToken());
        }
    }

    @DataProvider(name = "tokenUserTypeProvider")
    public Object[][] tokenUserTypeProvider() {

        return new Object[][]{{true, OAuthConstants.UserType.APPLICATION_USER},
                {false, OAuthConstants.UserType.APPLICATION}};
    }

    @Test(dataProvider = "tokenUserTypeProvider")
    public void testIssueLooksUpAndCachesExistingTokenOfSameUserType(boolean isOfTypeApplicationUser,
                                                                     String userType) throws Exception {

        // A user can hold a token of each user type for the same client and scope, for example the application
        // owner's client credentials (APPLICATION) and password (APPLICATION_USER) tokens. The existing token is
        // looked up and cached for the user type of the grant only.
        AbstractAuthorizationGrantHandler userTypeHandler = new MockAuthzGrantHandler() {

            @Override
            public boolean isOfTypeApplicationUser() {

                return isOfTypeApplicationUser;
            }
        };
        userTypeHandler.init();

        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO = new OAuth2AccessTokenReqDTO();
        oAuth2AccessTokenReqDTO.setClientId(clientId);
        oAuth2AccessTokenReqDTO.setGrantType(PASSWORD_GRANT);

        AccessTokenDO existingAccessTokenDO = new AccessTokenDO();
        existingAccessTokenDO.setAuthzUser(authenticatedUser);
        existingAccessTokenDO.setScope(new String[]{"scope1", "scope2"});
        existingAccessTokenDO.setAccessToken("existingAccessToken");
        existingAccessTokenDO.setTokenState(TOKEN_STATE_ACTIVE);
        existingAccessTokenDO.setConsumerKey(clientId);
        existingAccessTokenDO.setTokenType(userType);

        OAuthTokenReqMessageContext tokReqMsgCtx = new OAuthTokenReqMessageContext(oAuth2AccessTokenReqDTO);
        tokReqMsgCtx.setAuthorizedUser(authenticatedUser);
        tokReqMsgCtx.setScope(new String[]{"scope1", "scope2"});

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuth2Util> oauth2Util = mockStatic(OAuth2Util.class, invocation ->
                     // The cache key builders use this private method, which has to be real for the keys to be built.
                     "buildUserTypeAwareCacheKeyString".equals(invocation.getMethod().getName()) ?
                             invocation.callRealMethod() : Mockito.RETURNS_DEFAULTS.answer(invocation));
             MockedStatic<OAuthTokenPersistenceFactory> factoryMock = mockStatic(OAuthTokenPersistenceFactory.class)) {

            identityUtil.when(() -> IdentityUtil.getProperty(anyString())).thenReturn(Boolean.TRUE.toString());
            identityUtil.when(() -> IdentityUtil.isTokenLoggable(anyString())).thenCallRealMethod();

            OauthTokenIssuer oauthTokenIssuer = mock(OauthTokenIssuerImpl.class);
            when(oauthTokenIssuer.getAccessTokenType()).thenReturn(OAuth2Constants.TokenTypes.OPAQUE);
            oauth2Util.when(() -> OAuth2Util.getOAuthTokenIssuerForOAuthApp(eq(clientId))).thenReturn(oauthTokenIssuer);
            oauth2Util.when(() -> OAuth2Util.getAppInformationByClientId(eq(clientId))).thenReturn(oAuthAppDO);
            oauth2Util.when(() -> OAuth2Util.getAppInformationByClientId(eq(clientId), any())).thenReturn(oAuthAppDO);
            oauth2Util.when(() -> OAuth2Util.buildScopeString(any())).thenCallRealMethod();
            oauth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                    any(), any())).thenCallRealMethod();
            oauth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                    any(), any(), any())).thenCallRealMethod();
            oauth2Util.when(OAuth2Util::getTokenUserTypes).thenReturn(new HashSet<>(Arrays.asList(
                    OAuthConstants.UserType.APPLICATION, OAuthConstants.UserType.APPLICATION_USER)));
            oauth2Util.when(() -> OAuth2Util.getTokenExpireTimeMillis(eq(existingAccessTokenDO), eq(false)))
                    .thenReturn(3600L);
            oauth2Util.when(() -> OAuth2Util.getAccessTokenExpireMillis(eq(existingAccessTokenDO), eq(false)))
                    .thenReturn(3600L);

            OAuthCache mockOAuthCache = mock(OAuthCache.class);
            userTypeHandler.oauthCache = mockOAuthCache;

            OAuthTokenPersistenceFactory mockFactory = mock(OAuthTokenPersistenceFactory.class);
            AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
            factoryMock.when(OAuthTokenPersistenceFactory::getInstance).thenReturn(mockFactory);
            when(mockFactory.getAccessTokenDAOImpl(anyString())).thenReturn(mockAccessTokenDAO);
            when(mockAccessTokenDAO.getLatestAccessToken(eq(clientId), eq(authenticatedUser), eq(null),
                    eq("scope1 scope2"), eq("NONE"), eq(false), eq(userType))).thenReturn(existingAccessTokenDO);

            OAuth2AccessTokenRespDTO tokenRespDTO = userTypeHandler.issue(tokReqMsgCtx);
            assertEquals(tokenRespDTO.getAccessToken(), existingAccessTokenDO.getAccessToken());

            // The token read from the database is cached against the key of its user type.
            ArgumentCaptor<OAuthCacheKey> cacheKeyCaptor = ArgumentCaptor.forClass(OAuthCacheKey.class);
            verify(mockOAuthCache, atLeastOnce()).addToCacheOnRead(cacheKeyCaptor.capture(),
                    eq(existingAccessTokenDO));
            assertTrue(cacheKeyCaptor.getAllValues().stream()
                            .anyMatch(cacheKey -> cacheKey.getCacheKeyString().endsWith(":" + userType)),
                    "The token should be cached against the key of the user type: " + userType);
        }
    }

    @DataProvider(name = "userTypeDecidedPerRequestProvider")
    public Object[][] userTypeDecidedPerRequestProvider() {

        // Whether the user type is configured, user type of the cached token, whether the cached token is used.
        return new Object[][]{
                {true, null, false},
                {true, "CUSTOM_USER_TYPE", true},
                {false, null, false},
                {false, "CUSTOM_USER_TYPE", true},
                // Another user type which is not configured shares the key without the user type.
                {false, "OTHER_USER_TYPE", false}
        };
    }

    @Test(dataProvider = "userTypeDecidedPerRequestProvider")
    public void testIssueCachesTokenOfUserTypeDecidedPerRequest(boolean isUserTypeConfigured, String cachedUserType,
                                                                boolean isCachedTokenUsed) throws Exception {

        // A grant handler can decide the user type per token request. Its tokens are cached against the key of the
        // user type if the user type is configured, and against the key without the user type otherwise.
        String customUserType = "CUSTOM_USER_TYPE";
        Set<String> tokenUserTypes = new HashSet<>(Arrays.asList(OAuthConstants.UserType.APPLICATION,
                OAuthConstants.UserType.APPLICATION_USER));
        if (isUserTypeConfigured) {
            tokenUserTypes.add(customUserType);
        }
        AbstractAuthorizationGrantHandler customUserTypeHandler = new MockAuthzGrantHandler() {

            @Override
            protected String getTokenType(OAuthTokenReqMessageContext tokReqMsgCtx) {

                return customUserType;
            }
        };
        customUserTypeHandler.init();

        OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO = new OAuth2AccessTokenReqDTO();
        oAuth2AccessTokenReqDTO.setClientId(clientId);
        oAuth2AccessTokenReqDTO.setGrantType(PASSWORD_GRANT);

        AccessTokenDO existingAccessTokenDO = new AccessTokenDO();
        existingAccessTokenDO.setAuthzUser(authenticatedUser);
        existingAccessTokenDO.setScope(new String[]{"scope1", "scope2"});
        existingAccessTokenDO.setAccessToken("existingAccessToken");
        existingAccessTokenDO.setTokenState(TOKEN_STATE_ACTIVE);
        existingAccessTokenDO.setConsumerKey(clientId);
        existingAccessTokenDO.setTokenType(customUserType);

        OAuthTokenReqMessageContext tokReqMsgCtx = new OAuthTokenReqMessageContext(oAuth2AccessTokenReqDTO);
        tokReqMsgCtx.setAuthorizedUser(authenticatedUser);
        tokReqMsgCtx.setScope(new String[]{"scope1", "scope2"});

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuth2Util> oauth2Util = mockStatic(OAuth2Util.class, invocation ->
                     // The cache key builders use this private method, which has to be real for the keys to be built.
                     "buildUserTypeAwareCacheKeyString".equals(invocation.getMethod().getName()) ?
                             invocation.callRealMethod() : Mockito.RETURNS_DEFAULTS.answer(invocation));
             MockedStatic<OAuthTokenPersistenceFactory> factoryMock = mockStatic(OAuthTokenPersistenceFactory.class)) {

            identityUtil.when(() -> IdentityUtil.getProperty(anyString())).thenReturn(Boolean.TRUE.toString());
            identityUtil.when(() -> IdentityUtil.isTokenLoggable(anyString())).thenCallRealMethod();

            OauthTokenIssuer oauthTokenIssuer = mock(OauthTokenIssuerImpl.class);
            when(oauthTokenIssuer.getAccessTokenType()).thenReturn(OAuth2Constants.TokenTypes.OPAQUE);
            oauth2Util.when(() -> OAuth2Util.getOAuthTokenIssuerForOAuthApp(eq(clientId))).thenReturn(oauthTokenIssuer);
            oauth2Util.when(() -> OAuth2Util.getAppInformationByClientId(eq(clientId))).thenReturn(oAuthAppDO);
            oauth2Util.when(() -> OAuth2Util.getAppInformationByClientId(eq(clientId), any())).thenReturn(oAuthAppDO);
            oauth2Util.when(() -> OAuth2Util.buildScopeString(any())).thenCallRealMethod();
            oauth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                    any(), any())).thenCallRealMethod();
            oauth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                    any(), any(), any())).thenCallRealMethod();
            oauth2Util.when(OAuth2Util::getTokenUserTypes).thenReturn(tokenUserTypes);
            oauth2Util.when(OAuth2Util::isTokenPersistenceEnabled).thenReturn(true);
            oauth2Util.when(() -> OAuth2Util.getTokenExpireTimeMillis(eq(existingAccessTokenDO), eq(false)))
                    .thenReturn(3600L);
            oauth2Util.when(() -> OAuth2Util.getAccessTokenExpireMillis(eq(existingAccessTokenDO), eq(false)))
                    .thenReturn(3600L);

            OAuthCache mockOAuthCache = mock(OAuthCache.class);
            customUserTypeHandler.oauthCache = mockOAuthCache;
            AccessTokenDO cachedAccessTokenDO = new AccessTokenDO();
            cachedAccessTokenDO.setAuthzUser(authenticatedUser);
            cachedAccessTokenDO.setScope(new String[]{"scope1", "scope2"});
            cachedAccessTokenDO.setAccessToken("cachedAccessToken");
            cachedAccessTokenDO.setTokenState(TOKEN_STATE_ACTIVE);
            cachedAccessTokenDO.setConsumerKey(clientId);
            cachedAccessTokenDO.setTokenType(cachedUserType);
            oauth2Util.when(() -> OAuth2Util.getTokenExpireTimeMillis(eq(cachedAccessTokenDO), eq(false)))
                    .thenReturn(3600L);
            oauth2Util.when(() -> OAuth2Util.getAccessTokenExpireMillis(eq(cachedAccessTokenDO), eq(false)))
                    .thenReturn(3600L);
            if (cachedUserType != null) {
                when(mockOAuthCache.getValueFromCache(any(OAuthCacheKey.class), any()))
                        .thenReturn(cachedAccessTokenDO);
            }

            OAuthTokenPersistenceFactory mockFactory = mock(OAuthTokenPersistenceFactory.class);
            AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
            factoryMock.when(OAuthTokenPersistenceFactory::getInstance).thenReturn(mockFactory);
            when(mockFactory.getAccessTokenDAOImpl(anyString())).thenReturn(mockAccessTokenDAO);
            when(mockAccessTokenDAO.getLatestAccessToken(eq(clientId), eq(authenticatedUser), eq(null),
                    eq("scope1 scope2"), eq("NONE"), eq(false), eq(customUserType))).thenReturn(existingAccessTokenDO);

            OAuth2AccessTokenRespDTO tokenRespDTO = customUserTypeHandler.issue(tokReqMsgCtx);
            if (isCachedTokenUsed) {
                assertEquals(tokenRespDTO.getAccessToken(), cachedAccessTokenDO.getAccessToken());
                return;
            }
            assertEquals(tokenRespDTO.getAccessToken(), existingAccessTokenDO.getAccessToken());

            ArgumentCaptor<OAuthCacheKey> cacheKeyCaptor = ArgumentCaptor.forClass(OAuthCacheKey.class);
            verify(mockOAuthCache, atLeastOnce()).addToCacheOnRead(cacheKeyCaptor.capture(),
                    eq(existingAccessTokenDO));
            assertEquals(cacheKeyCaptor.getAllValues().stream()
                            .anyMatch(cacheKey -> cacheKey.getCacheKeyString().endsWith(":" + customUserType)),
                    isUserTypeConfigured,
                    "The key should have the user type only if the user type is configured.");
        }
    }

    @DataProvider(name = "PreIssueAccessTokenActionGrantTypeDataProvider")
    public Object[][] preIssueAccessTokenActionGrantTypeDataProvider() {

        return new Object[][]{
                {OAuthConstants.GrantTypes.AUTHORIZATION_CODE, true},
                {OAuthConstants.GrantTypes.CLIENT_CREDENTIALS, true},
                {OAuthConstants.GrantTypes.PASSWORD, true},
                {OAuthConstants.GrantTypes.REFRESH_TOKEN, true},
                {OAuthConstants.GrantTypes.TOKEN_EXCHANGE, true},
                {OAuthConstants.GrantTypes.ORGANIZATION_SWITCH, false}
        };
    }

    @Test(dataProvider = "PreIssueAccessTokenActionGrantTypeDataProvider")
    public void testCheckExecutePreIssueAccessTokenActionsForGrantType(String grantType, boolean expected)
            throws Exception {

        OAuthComponentServiceHolder.getInstance().setActionExecutorService(mockActionExecutionService);
        when(mockActionExecutionService.isExecutionEnabled(ActionType.PRE_ISSUE_ACCESS_TOKEN)).thenReturn(true);
        OAuth2AccessTokenReqDTO tokenReqDTO = new OAuth2AccessTokenReqDTO();
        tokenReqDTO.setGrantType(grantType);
        OAuthAppDO jwtApp = new OAuthAppDO();
        jwtApp.setTokenType("JWT");

        Method method = AbstractAuthorizationGrantHandler.class.getDeclaredMethod(
                "checkExecutePreIssueAccessTokensActions", OAuthTokenReqMessageContext.class, OAuthAppDO.class);
        method.setAccessible(true);
        assertEquals(method.invoke(handler, new OAuthTokenReqMessageContext(tokenReqDTO), jwtApp), expected);
    }

    @DataProvider(name = "IssuerOrganizationTenantFailureDataProvider")
    public Object[][] issuerOrganizationTenantFailureDataProvider() {

        // Grant type, whether the request fails.
        return new Object[][]{{OAuthConstants.GrantTypes.TOKEN_EXCHANGE, false}, {PASSWORD_GRANT, true}};
    }

    @Test(dataProvider = "IssuerOrganizationTenantFailureDataProvider")
    public void testExecutePreIssueAccessTokenActionsWhenIssuerOrganizationTenantFails(String grantType,
                                                                                       boolean expectFailure)
            throws Exception {

        OAuthComponentServiceHolder.getInstance().setActionExecutorService(mockActionExecutionService);
        when(mockActionExecutionService.isExecutionEnabled(ActionType.PRE_ISSUE_ACCESS_TOKEN)).thenReturn(true);
        OAuthAppDO sharedApp = new OAuthAppDO();
        sharedApp.setTokenType("JWT");
        sharedApp.setIssuerOrg("issuer-org-id");
        OrganizationManager organizationManager = mock(OrganizationManager.class);
        when(organizationManager.resolveTenantDomain("issuer-org-id"))
                .thenThrow(new OrganizationManagementException("error"));
        OrganizationManager existingOrganizationManager =
                OAuth2ServiceComponentHolder.getInstance().getOrganizationManager();
        OAuth2ServiceComponentHolder.getInstance().setOrganizationManager(organizationManager);

        OAuth2AccessTokenReqDTO tokenReqDTO = new OAuth2AccessTokenReqDTO();
        tokenReqDTO.setClientId(clientId);
        tokenReqDTO.setGrantType(grantType);
        Method method = AbstractAuthorizationGrantHandler.class.getDeclaredMethod(
                "executePreIssueAccessTokenActions", OAuthTokenReqMessageContext.class);
        method.setAccessible(true);

        PrivilegedCarbonContext.startTenantFlow();
        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            PrivilegedCarbonContext.getThreadLocalCarbonContext()
                    .setTenantDomain(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setApplicationResidentOrganizationId("sub-org-id");
            oAuth2Util.when(() -> OAuth2Util.getAppInformationFromOrgHierarchy(anyString(), anyString()))
                    .thenReturn(sharedApp);
            try {
                Object executionStatus = method.invoke(handler, new OAuthTokenReqMessageContext(tokenReqDTO));
                assertFalse(expectFailure, "Expected the request to fail for grant type: " + grantType);
                assertNull(executionStatus);
            } catch (InvocationTargetException e) {
                assertTrue(expectFailure, "Unexpected failure for grant type: " + grantType);
                assertTrue(e.getCause() instanceof IdentityOAuth2Exception);
            }
            verify(mockActionExecutionService, never()).execute(any(ActionType.class), any(), any());
        } finally {
            PrivilegedCarbonContext.endTenantFlow();
            OAuth2ServiceComponentHolder.getInstance().setOrganizationManager(existingOrganizationManager);
        }
    }

    @DataProvider(name = "TokenExchangeCompatibilitySettingDataProvider")
    public Object[][] tokenExchangeCompatibilitySettingDataProvider() {

        return new Object[][]{{"true", true}, {"false", false}, {null, false}};
    }

    @Test(dataProvider = "TokenExchangeCompatibilitySettingDataProvider")
    public void testIsPreIssueAccessTokenActionEnabledForTokenExchange(String settingValue, boolean expected)
            throws Exception {

        CompatibilitySettingsService compatibilitySettingsService = mock(CompatibilitySettingsService.class);
        CompatibilitySettingGroup group = new CompatibilitySettingGroup();
        group.setSettingGroup("preIssueAccessTokenAction");
        if (settingValue != null) {
            group.addSetting("enableForTokenExchangeGrant", settingValue);
        }
        CompatibilitySetting setting = new CompatibilitySetting();
        setting.addCompatibilitySetting(group);
        when(compatibilitySettingsService.getCompatibilitySettingsByGroupAndSetting(
                "carbon.super", "preIssueAccessTokenAction", "enableForTokenExchangeGrant")).thenReturn(setting);

        assertEquals(invokeIsEnabledForTokenExchange(compatibilitySettingsService), expected);
    }

    @Test
    public void testIsPreIssueAccessTokenActionEnabledForTokenExchangeOnError() throws Exception {

        CompatibilitySettingsService compatibilitySettingsService = mock(CompatibilitySettingsService.class);
        when(compatibilitySettingsService.getCompatibilitySettingsByGroupAndSetting(anyString(), anyString(),
                anyString())).thenThrow(new CompatibilitySettingServerException("error"));

        assertFalse(invokeIsEnabledForTokenExchange(compatibilitySettingsService));
        assertFalse(invokeIsEnabledForTokenExchange(null));
    }

    private boolean invokeIsEnabledForTokenExchange(CompatibilitySettingsService compatibilitySettingsService)
            throws Exception {

        CompatibilitySettingsService existing =
                OAuthComponentServiceHolder.getInstance().getCompatibilitySettingsService();
        OAuthComponentServiceHolder.getInstance().setCompatibilitySettingsService(compatibilitySettingsService);
        try {
            Method method = AbstractAuthorizationGrantHandler.class.getDeclaredMethod(
                    "isPreIssueAccessTokenActionEnabledForTokenExchange", String.class);
            method.setAccessible(true);
            return (boolean) method.invoke(handler, "carbon.super");
        } finally {
            OAuthComponentServiceHolder.getInstance().setCompatibilitySettingsService(existing);
        }
    }

    private static class MockAuthzGrantHandler extends AbstractAuthorizationGrantHandler {

    }
}
