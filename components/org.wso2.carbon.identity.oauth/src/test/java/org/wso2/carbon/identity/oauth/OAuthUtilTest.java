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
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.oauth;

import org.apache.commons.lang.StringUtils;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.MockitoAnnotations;
import org.mockito.testng.MockitoTestNGListener;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Listeners;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils;
import org.wso2.carbon.identity.application.common.model.InboundAuthenticationConfig;
import org.wso2.carbon.identity.application.common.model.InboundAuthenticationRequestConfig;
import org.wso2.carbon.identity.application.common.model.ServiceProvider;
import org.wso2.carbon.identity.application.common.model.User;
import org.wso2.carbon.identity.application.mgt.ApplicationConstants;
import org.wso2.carbon.identity.application.mgt.ApplicationManagementService;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.common.testng.WithRealmService;
import org.wso2.carbon.identity.core.util.IdentityDatabaseUtil;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.event.services.IdentityEventService;
import org.wso2.carbon.identity.oauth.cache.AuthorizationGrantCache;
import org.wso2.carbon.identity.oauth.cache.AuthorizationGrantCacheKey;
import org.wso2.carbon.identity.oauth.cache.CacheEntry;
import org.wso2.carbon.identity.oauth.cache.OAuthCache;
import org.wso2.carbon.identity.oauth.cache.OAuthCacheKey;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth.dao.OAuthConsumerSecretDO;
import org.wso2.carbon.identity.oauth.dao.OAuthConsumerSecretExpiryDO;
import org.wso2.carbon.identity.oauth.dto.OAuthClientSecretResponseDTO;
import org.wso2.carbon.identity.oauth.dto.OAuthConsumerAppDTO;
import org.wso2.carbon.identity.oauth.internal.OAuthComponentServiceHolder;
import org.wso2.carbon.identity.oauth.internal.util.AccessTokenEventUtil;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.dao.AccessTokenDAO;
import org.wso2.carbon.identity.oauth2.dao.AuthorizationCodeDAO;
import org.wso2.carbon.identity.oauth2.dao.AuthorizationCodeDAOImpl;
import org.wso2.carbon.identity.oauth2.dao.OAuthTokenPersistenceFactory;
import org.wso2.carbon.identity.oauth2.dao.TokenManagementDAO;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.model.AuthzCodeDO;
import org.wso2.carbon.identity.oauth2.model.OAuthAppInfo;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.identity.openidconnect.internal.OpenIDConnectServiceComponentHolder;
import org.wso2.carbon.identity.organization.management.organization.user.sharing.OrganizationUserSharingService;
import org.wso2.carbon.identity.organization.management.organization.user.sharing.models.UserAssociation;
import org.wso2.carbon.identity.organization.management.service.OrganizationManager;
import org.wso2.carbon.identity.organization.management.service.util.OrganizationManagementUtil;
import org.wso2.carbon.identity.role.v2.mgt.core.RoleConstants;
import org.wso2.carbon.identity.role.v2.mgt.core.RoleManagementService;
import org.wso2.carbon.identity.role.v2.mgt.core.model.RoleBasicInfo;
import org.wso2.carbon.idp.mgt.IdpManager;
import org.wso2.carbon.idp.mgt.util.IdPManagementUtil;
import org.wso2.carbon.user.api.RealmConfiguration;
import org.wso2.carbon.user.api.UserRealm;
import org.wso2.carbon.user.api.UserStoreException;
import org.wso2.carbon.user.core.UserStoreManager;
import org.wso2.carbon.user.core.common.AbstractUserStoreManager;
import org.wso2.carbon.user.core.jdbc.UniqueIDJDBCUserStoreManager;
import org.wso2.carbon.user.core.service.RealmService;
import org.wso2.carbon.user.core.util.UserCoreUtil;
import org.wso2.carbon.utils.multitenancy.MultitenantConstants;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.fail;
import static org.wso2.carbon.identity.application.authentication.framework.util.FrameworkConstants.CURRENT_TOKEN_IDENTIFIER;
import static org.wso2.carbon.identity.oauth2.TestConstants.CARBON_TENANT_DOMAIN;
import static org.wso2.carbon.identity.oauth2.TestConstants.LOCAL_IDP;
import static org.wso2.carbon.identity.oauth2.TestConstants.MANAGED_ORG_CLAIM_URI;
import static org.wso2.carbon.identity.oauth2.TestConstants.SAMPLE_ID;

/**
 * Unit tests for OAuthUtil class.
 */
@WithCarbonHome
@WithRealmService
@Listeners(MockitoTestNGListener.class)
public class OAuthUtilTest {

    @Mock
    private OrganizationManager organizationManager;

    @Mock
    private OrganizationUserSharingService organizationUserSharingService;

    @Mock
    private TokenManagementDAO tokenManagementDAO;

    @Mock
    private IdpManager idpManager;

    @Mock
    private RealmService realmService;

    @Mock
    RoleManagementService roleManagementService;

    @Mock
    ApplicationManagementService applicationManagementService;

    @Mock
    private IdentityEventService identityEventService;

    private AutoCloseable closeable;
    private MockedStatic<OrganizationManagementUtil> organizationManagementUtil;
    private MockedStatic<OAuth2Util> oAuth2Util;
    private MockedStatic<IdentityDatabaseUtil> identityDatabaseUtil;
    private MockedStatic<AuthorizationGrantCache> authorizationGrantCache;
    private MockedStatic<OAuthTokenPersistenceFactory> oAuthTokenPersistenceFactory;
    private MockedStatic<IdPManagementUtil> idpManagementUtil;

    @BeforeMethod
    public void setUp() throws Exception {

        closeable = MockitoAnnotations.openMocks(this);
        organizationManagementUtil = mockStatic(OrganizationManagementUtil.class);
        OAuthComponentServiceHolder.getInstance().setOrganizationUserSharingService(organizationUserSharingService);
        OAuthComponentServiceHolder.getInstance().setRoleV2ManagementService(roleManagementService);
        OAuthComponentServiceHolder.getInstance().setApplicationManagementService(applicationManagementService);
        OAuthComponentServiceHolder.getInstance().setIdpManager(idpManager);
        OAuthComponentServiceHolder.getInstance().setOrganizationManager(organizationManager);
        OAuthComponentServiceHolder.getInstance().setRealmService(realmService);
        oAuth2Util = mockStatic(OAuth2Util.class, invocation ->
                // The cache key builders use this private method, which has to be real for the keys to be built.
                "buildUserTypeAwareCacheKeyString".equals(invocation.getMethod().getName()) ?
                        invocation.callRealMethod() : Mockito.RETURNS_DEFAULTS.answer(invocation));
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserId(any(), any(), any(), any()))
                .thenCallRealMethod();
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdAndUserType(any(), any(), any(), any()))
                .thenCallRealMethod();
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdAndUserType(any(), any(), any(), any(),
                any())).thenCallRealMethod();
        oAuth2Util.when(OAuth2Util::getTokenUserTypes).thenReturn(new HashSet<>(Arrays.asList(
                OAuthConstants.UserType.APPLICATION, OAuthConstants.UserType.APPLICATION_USER)));
        identityDatabaseUtil = mockStatic(IdentityDatabaseUtil.class);
        oAuthTokenPersistenceFactory = mockStatic(OAuthTokenPersistenceFactory.class);
        authorizationGrantCache = mockStatic(AuthorizationGrantCache.class);
        idpManagementUtil = mockStatic(IdPManagementUtil.class);
        OpenIDConnectServiceComponentHolder.setIdentityEventService(identityEventService);
    }

    @AfterMethod
    public void tearDown() throws Exception {

        organizationManagementUtil.close();
        oAuth2Util.close();
        identityDatabaseUtil.close();
        oAuthTokenPersistenceFactory.close();
        authorizationGrantCache.close();
        idpManagementUtil.close();
        reset(organizationUserSharingService);
        reset(roleManagementService);
        reset(applicationManagementService);
        reset(realmService);
        reset(idpManager);
        reset(organizationManager);
        closeable.close();
    }
    
    @DataProvider(name = "testGetAuthenticatedUser")
    public Object[][] fullQualifiedUserName() {
        return new Object[][] { { "JDBC/siripala@is.com", "siripala" }, { "JDBC/siripala", "siripala" },
                { "siripala@is.com", "siripala" }, { "siripala", "siripala" } };
    }

    @DataProvider(name = "testClearOAuthCache")
    public Object[][] isUserStoreCaseSensitive() {
        return new Object[][] { { true }, { false } };
    }

    @Test
    public void testGetRandomNumber() throws Exception {
        assertTrue(StringUtils.isNotBlank(OAuthUtil.getRandomNumber()), "Generated random string should not be blank.");
    }

    @Test
    public void testClearOAuthCache() throws Exception {

        String cacheKey = "some-cache-key";
        OAuthCacheKey oAuthCacheKey = new OAuthCacheKey(cacheKey);
        OAuthCache oAuthCache = getOAuthCache(oAuthCacheKey);

        assertNotNull(oAuthCache.getValueFromCache(oAuthCacheKey), "Should give the cached value before cleaning it.");
        OAuthUtil.clearOAuthCache(cacheKey);
        assertNull(oAuthCache.getValueFromCache(oAuthCacheKey), "Should clear the cached value against the cache key.");

        // Clear all the cached values to make sure no side effect on other tests.
        oAuthCache.clear(-1234);
    }

    @Test(dataProvider = "testClearOAuthCache")
    public void testClearOAuthCacheKeyUser(boolean isUserStoreCaseSensitive) throws Exception {

        String consumerKey = "consumer-key";
        String authorizedUser = "authorized-user";
        String cacheKey = consumerKey + ":" + authorizedUser + ":" + LOCAL_IDP;
        OAuthCacheKey oAuthCacheKey = new OAuthCacheKey(cacheKey);
        OAuthCache oAuthCache = getOAuthCache(oAuthCacheKey);

        assertNotNull(oAuthCache.getValueFromCache(oAuthCacheKey), "Should give the cached value before cleaning it.");
        OAuthUtil.clearOAuthCache(cacheKey);
        assertNull(oAuthCache.getValueFromCache(oAuthCacheKey), "Should clear the cached value against the cache key.");

        // Clear all the cached values to make sure no side effect on other tests.
        oAuthCache.clear(-1234);
    }

    @Test
    public void testClearOAuthCacheKeyUserclass() throws Exception {

        String consumerKey = "consumer-key";
        User authorizedUser = new User();
        authorizedUser.setUserName("siripala");
        authorizedUser.setTenantDomain("is.com");
        authorizedUser.setUserStoreDomain("JDBC");
        String cacheKey = consumerKey + ":" + authorizedUser.toString() + ":" + LOCAL_IDP;

        OAuthCacheKey oAuthCacheKey = new OAuthCacheKey(cacheKey);
        OAuthCache oAuthCache = getOAuthCache(oAuthCacheKey);

        assertNotNull(oAuthCache.getValueFromCache(oAuthCacheKey), "Should give the cached value before cleaning it.");
        OAuthUtil.clearOAuthCache(cacheKey);
        assertNull(oAuthCache.getValueFromCache(oAuthCacheKey), "Should clear the cached value against the cache key.");

        // Clear all the cached values to make sure no side effect on other tests.
        oAuthCache.clear(-1234);
    }

    @Test(dataProvider = "testClearOAuthCache")
    public void testClearOAuthCacheKeyUserScope(boolean isUserStoreCaseSensitive) throws Exception {

        String consumerKey = "consumer-key";
        String authorizedUser = "authorized-user";
        String scope = "scope";
        String cacheKey = consumerKey + ":" + authorizedUser + ":" + scope + ":" + LOCAL_IDP;
        OAuthCacheKey oAuthCacheKey = new OAuthCacheKey(cacheKey);
        OAuthCache oAuthCache = getOAuthCache(oAuthCacheKey);

        assertNotNull(oAuthCache.getValueFromCache(oAuthCacheKey), "Should give the cached value before cleaning it.");
        OAuthUtil.clearOAuthCache(cacheKey);
        assertNull(oAuthCache.getValueFromCache(oAuthCacheKey), "Should clear the cached value against the cache key.");

        // Clear all the cached values to make sure no side effect on other tests.
        oAuthCache.clear(-1234);
    }

    @Test
    public void testClearOAuthCacheKeyUserclassScope() throws Exception {

        String consumerKey = "consumer-key";
        User authorizedUser = new User();
        authorizedUser.setUserName("siripala");
        authorizedUser.setTenantDomain("is.com");
        authorizedUser.setUserStoreDomain("JDBC");
        String scope = "scope";
        String cacheKey = consumerKey + ":" + authorizedUser.toString() + ":" + scope + ":" + LOCAL_IDP;
        OAuthCacheKey oAuthCacheKey = new OAuthCacheKey(cacheKey);
        OAuthCache oAuthCache = getOAuthCache(oAuthCacheKey);

        assertNotNull(oAuthCache.getValueFromCache(oAuthCacheKey), "Should give the cached value before cleaning it.");
        OAuthUtil.clearOAuthCache(cacheKey);
        assertNull(oAuthCache.getValueFromCache(oAuthCacheKey), "Should clear the cached value against the cache key.");

        // Clear all the cached values to make sure no side effect on other tests.
        oAuthCache.clear(-1234);
    }

    @Test(dataProvider = "testGetAuthenticatedUser")
    public void testGetAuthenticatedUser(String fullQualifiedName, String username) throws Exception {
        assertEquals(OAuthUtil.getAuthenticatedUser(fullQualifiedName).getUserName(), username,
                "Should set the " + "cleared username from fullyQualifiedName.");
    }

    @Test(expectedExceptions = RuntimeException.class)
    public void testGetAuthenticatedUserException() throws Exception {
        OAuthUtil.getAuthenticatedUser("");
    }

    @Test
    public void testRevokeTokensForApplicationAudienceRoles() throws Exception {

        String username = "testUser";
        String roleId = "testRoleId";
        String roleName = "testRole";
        String appId = "testAppId";
        String clientId = "testClientId";
        String accessToken = "testAccessToken";

        UserStoreManager userStoreManager = mock(UserStoreManager.class);
        when(userStoreManager.getTenantId()).thenReturn(-1234);
        when(userStoreManager.getRealmConfiguration()).thenReturn(mock(RealmConfiguration.class));
        when(userStoreManager.getRealmConfiguration().getUserStoreProperty(anyString())).thenReturn("PRIMARY");

        when(OrganizationManagementUtil.isOrganization(anyString())).thenReturn(false);
        when(OAuth2Util.getTenantId(anyString())).thenReturn(-1234);

        RoleBasicInfo roleBasicInfo = new RoleBasicInfo();
        roleBasicInfo.setId(roleId);
        roleBasicInfo.setAudience(RoleConstants.APPLICATION);
        roleBasicInfo.setAudienceId(appId);
        roleBasicInfo.setName(roleName);
        when(roleManagementService.getRoleBasicInfoById(roleId, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                .thenReturn(roleBasicInfo);

        ServiceProvider serviceProvider = new ServiceProvider();
        InboundAuthenticationConfig inboundAuthenticationConfig = new InboundAuthenticationConfig();
        InboundAuthenticationRequestConfig[] inboundAuthenticationRequestConfigs =
                new InboundAuthenticationRequestConfig[1];
        InboundAuthenticationRequestConfig inboundAuthenticationRequestConfig =
                new InboundAuthenticationRequestConfig();
        inboundAuthenticationRequestConfig.setInboundAuthKey(clientId);
        inboundAuthenticationRequestConfig.setInboundAuthType(ApplicationConstants.StandardInboundProtocols.OAUTH2);
        inboundAuthenticationRequestConfigs[0] = inboundAuthenticationRequestConfig;
        inboundAuthenticationConfig.setInboundAuthenticationRequestConfigs(inboundAuthenticationRequestConfigs);
        serviceProvider.setInboundAuthenticationConfig(inboundAuthenticationConfig);
        when(applicationManagementService.getApplicationByResourceId(
                appId, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME)).thenReturn(serviceProvider);

        OAuthTokenPersistenceFactory mockOAuthTokenPersistenceFactory = mock(OAuthTokenPersistenceFactory.class);
        when(OAuthTokenPersistenceFactory.getInstance()).thenReturn(mockOAuthTokenPersistenceFactory);
        AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
        when(mockOAuthTokenPersistenceFactory.getAccessTokenDAOImpl(anyString())).thenReturn(mockAccessTokenDAO);
        Set<AccessTokenDO> accessTokens = new HashSet<>();
        AccessTokenDO accessTokenDO = new AccessTokenDO();
        accessTokenDO.setAccessToken(accessToken);
        accessTokenDO.setConsumerKey(clientId);
        accessTokenDO.setScope(new String[]{"default"});

        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setUserId("testUserId");
        authenticatedUser.setUserName(username);
        authenticatedUser.setUserStoreDomain("PRIMARY");
        authenticatedUser.setTenantDomain("carbon.super");

        accessTokenDO.setAuthzUser(authenticatedUser);
        accessTokens.add(accessTokenDO);
        when(mockAccessTokenDAO.getAccessTokens(anyString(), anyString(),
                any(AuthenticatedUser.class), nullable(String.class), anyBoolean())).thenReturn(accessTokens);

        when(OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(), any(),
                any())).thenReturn("someCacheKey");
        when(OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(), any(),
                any(), any())).thenReturn("someCacheKey");

        idpManagementUtil.when(() -> IdPManagementUtil.getPreserveCurrentSessionAtPasswordUpdate(anyString()))
                .thenReturn(false);

        try (MockedStatic<AccessTokenEventUtil> mockedEventUtil = mockStatic(AccessTokenEventUtil.class)) {

            mockedEventUtil
                    .when(() -> AccessTokenEventUtil.publishTokenRevokeEvent(anySet(), any(AuthenticatedUser.class)))
                    .thenAnswer(invocation -> null);

            boolean result = OAuthUtil.revokeTokens(username, userStoreManager, roleId);
            verify(mockAccessTokenDAO, times(1)).revokeAccessTokens(any(), anyBoolean());
            assertTrue(result, "Token revocation failed.");
        }
    }

    @DataProvider(name = "tokenPreservationProvider")
    public Object[][] tokenPreservationProvider() {

        return new Object[][]{
                {false, OAuthConstants.UserType.APPLICATION, false},
                {true, OAuthConstants.UserType.APPLICATION, false},
                // A token of a custom user type is revoked as well.
                {false, "CUSTOM_USER_TYPE", false},
                // A DAO that does not filter by user type returns the same token for every user type. It is revoked
                // only once.
                {false, OAuthConstants.UserType.APPLICATION, true}
        };
    }

    @Test(dataProvider = "tokenPreservationProvider")
    public void testRevokeTokensRevokesLatestTokenOfEachUserType(boolean preserveCurrentToken, String otherUserType,
                                                                 boolean daoIgnoresUserType) throws Exception {

        String username = "testUser";
        String roleId = "testRoleId";
        String appId = "testAppId";
        String clientId = "testClientId";

        UserStoreManager userStoreManager = mock(UserStoreManager.class);
        when(userStoreManager.getTenantId()).thenReturn(-1234);
        when(userStoreManager.getRealmConfiguration()).thenReturn(mock(RealmConfiguration.class));
        when(userStoreManager.getRealmConfiguration().getUserStoreProperty(anyString())).thenReturn("PRIMARY");

        when(OrganizationManagementUtil.isOrganization(anyString())).thenReturn(false);
        when(OAuth2Util.getTenantId(anyString())).thenReturn(-1234);
        // The latest token of each scope is revoked only when the token hashing is disabled.
        when(OAuth2Util.isHashDisabled()).thenReturn(true);
        when(OAuth2Util.buildScopeString(any(String[].class))).thenCallRealMethod();

        RoleBasicInfo roleBasicInfo = new RoleBasicInfo();
        roleBasicInfo.setId(roleId);
        roleBasicInfo.setAudience(RoleConstants.APPLICATION);
        roleBasicInfo.setAudienceId(appId);
        roleBasicInfo.setName("testRole");
        when(roleManagementService.getRoleBasicInfoById(roleId, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                .thenReturn(roleBasicInfo);

        ServiceProvider serviceProvider = new ServiceProvider();
        InboundAuthenticationConfig inboundAuthenticationConfig = new InboundAuthenticationConfig();
        InboundAuthenticationRequestConfig inboundAuthenticationRequestConfig =
                new InboundAuthenticationRequestConfig();
        inboundAuthenticationRequestConfig.setInboundAuthKey(clientId);
        inboundAuthenticationRequestConfig.setInboundAuthType(ApplicationConstants.StandardInboundProtocols.OAUTH2);
        inboundAuthenticationConfig.setInboundAuthenticationRequestConfigs(
                new InboundAuthenticationRequestConfig[]{inboundAuthenticationRequestConfig});
        serviceProvider.setInboundAuthenticationConfig(inboundAuthenticationConfig);
        when(applicationManagementService.getApplicationByResourceId(
                appId, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME)).thenReturn(serviceProvider);

        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setUserId("testUserId");
        authenticatedUser.setUserName(username);
        authenticatedUser.setUserStoreDomain("PRIMARY");
        authenticatedUser.setTenantDomain("carbon.super");

        // The user holds a token of each user type for the same client and scope.
        AccessTokenDO applicationToken = buildAccessTokenDO("applicationToken", clientId, authenticatedUser,
                otherUserType);
        AccessTokenDO applicationUserToken = buildAccessTokenDO("applicationUserToken", clientId,
                authenticatedUser, OAuthConstants.UserType.APPLICATION_USER);
        // An older token of the APPLICATION_USER user type, which is not preserved on password update.
        AccessTokenDO olderApplicationUserToken = buildAccessTokenDO("olderApplicationUserToken", clientId,
                authenticatedUser, OAuthConstants.UserType.APPLICATION_USER);

        OAuthTokenPersistenceFactory mockOAuthTokenPersistenceFactory = mock(OAuthTokenPersistenceFactory.class);
        when(OAuthTokenPersistenceFactory.getInstance()).thenReturn(mockOAuthTokenPersistenceFactory);
        AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
        when(mockOAuthTokenPersistenceFactory.getAccessTokenDAOImpl(anyString())).thenReturn(mockAccessTokenDAO);
        when(mockAccessTokenDAO.getAccessTokens(anyString(), anyString(), any(AuthenticatedUser.class),
                nullable(String.class), anyBoolean()))
                .thenReturn(new HashSet<>(Arrays.asList(applicationToken, applicationUserToken,
                        olderApplicationUserToken)));
        when(mockAccessTokenDAO.getLatestAccessToken(eq(clientId), anyString(), any(AuthenticatedUser.class),
                nullable(String.class), eq("default"), eq(OAuthConstants.TokenBindings.NONE), eq(true),
                eq(otherUserType))).thenReturn(applicationToken);
        when(mockAccessTokenDAO.getLatestAccessToken(eq(clientId), anyString(), any(AuthenticatedUser.class),
                nullable(String.class), eq("default"), eq(OAuthConstants.TokenBindings.NONE), eq(true),
                eq(OAuthConstants.UserType.APPLICATION_USER)))
                .thenReturn(daoIgnoresUserType ? applicationToken : applicationUserToken);

        when(OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(), any(),
                any())).thenReturn("someCacheKey");
        when(OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(), any(),
                any(), any())).thenReturn("someCacheKey");
        idpManagementUtil.when(() -> IdPManagementUtil.getPreserveCurrentSessionAtPasswordUpdate(anyString()))
                .thenReturn(preserveCurrentToken);
        if (preserveCurrentToken) {
            // The latest APPLICATION_USER token is the current token, which is preserved on password update.
            IdentityUtil.threadLocalProperties.get().put(CURRENT_TOKEN_IDENTIFIER,
                    applicationUserToken.getTokenId());
        }

        try (MockedStatic<AccessTokenEventUtil> mockedEventUtil = mockStatic(AccessTokenEventUtil.class)) {
            mockedEventUtil
                    .when(() -> AccessTokenEventUtil.publishTokenRevokeEvent(anySet(), any(AuthenticatedUser.class)))
                    .thenAnswer(invocation -> null);

            assertTrue(OAuthUtil.revokeTokens(username, userStoreManager, roleId), "Token revocation failed.");
            verify(mockAccessTokenDAO, times(1)).revokeAccessTokens(
                    eq(new String[]{applicationToken.getAccessToken()}), anyBoolean());
            verify(mockAccessTokenDAO, times(preserveCurrentToken || daoIgnoresUserType ? 0 : 1))
                    .revokeAccessTokens(eq(new String[]{applicationUserToken.getAccessToken()}), anyBoolean());
        } finally {
            IdentityUtil.threadLocalProperties.get().remove(CURRENT_TOKEN_IDENTIFIER);
        }
    }

    @Test
    public void testClearOAuthCacheClearsTokensOfAllUserTypes() {

        String consumerKey = "consumer-key";
        String scope = "scope";
        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setUserId("user-id");
        authenticatedUser.setUserName("user");
        authenticatedUser.setUserStoreDomain("PRIMARY");
        authenticatedUser.setTenantDomain(CARBON_TENANT_DOMAIN);

        String customUserType = "CUSTOM_USER_TYPE";
        oAuth2Util.when(() -> OAuth2Util.getAuthenticatedIDP(any(AuthenticatedUser.class))).thenReturn(LOCAL_IDP);
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                any(), any())).thenCallRealMethod();
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                any(), any(), any())).thenCallRealMethod();
        // The user types of the tokens issued so far, including the custom user type of a grant handler.
        oAuth2Util.when(OAuth2Util::getTokenUserTypes).thenReturn(new HashSet<>(Arrays.asList(
                OAuthConstants.UserType.APPLICATION, OAuthConstants.UserType.APPLICATION_USER, customUserType)));

        List<OAuthCacheKey> cacheKeys = new ArrayList<>();
        for (String userType : new String[]{null, OAuthConstants.UserType.APPLICATION,
                OAuthConstants.UserType.APPLICATION_USER, customUserType}) {
            cacheKeys.add(new OAuthCacheKey(OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(consumerKey, scope,
                    "user-id", LOCAL_IDP, OAuthConstants.TokenBindings.NONE,
                    OAuthConstants.AuthorizedOrganization.NONE, userType)));
        }
        OAuthCache oAuthCache = OAuthCache.getInstance();
        try {
            for (OAuthCacheKey cacheKey : cacheKeys) {
                getOAuthCache(cacheKey);
                assertNotNull(oAuthCache.getValueFromCache(cacheKey),
                        "Should give the cached value before cleaning it.");
            }

            OAuthUtil.clearOAuthCache(consumerKey, authenticatedUser, scope, OAuthConstants.TokenBindings.NONE);

            for (OAuthCacheKey cacheKey : cacheKeys) {
                assertNull(oAuthCache.getValueFromCache(cacheKey),
                        "Should clear the cached value against the cache key: " + cacheKey.getCacheKeyString());
            }
        } finally {
            oAuthCache.clear(-1234);
        }
    }

    @Test
    public void testClearOAuthCacheWithUserTypeClearsTokensOfUserType() {

        String consumerKey = "consumer-key";
        String scope = "scope";
        String customUserType = "CUSTOM_USER_TYPE";
        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setUserId("user-id");
        authenticatedUser.setUserName("user");
        authenticatedUser.setUserStoreDomain("PRIMARY");
        authenticatedUser.setTenantDomain(CARBON_TENANT_DOMAIN);

        oAuth2Util.when(() -> OAuth2Util.getAuthenticatedIDP(any(AuthenticatedUser.class))).thenReturn(LOCAL_IDP);
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                any(), any())).thenCallRealMethod();
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                any(), any(), any())).thenCallRealMethod();

        OAuthCacheKey customUserTypeCacheKey = new OAuthCacheKey(
                OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(consumerKey, scope, "user-id", LOCAL_IDP,
                        OAuthConstants.TokenBindings.NONE, OAuthConstants.AuthorizedOrganization.NONE,
                        customUserType));
        OAuthCacheKey applicationCacheKey = new OAuthCacheKey(
                OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(consumerKey, scope, "user-id", LOCAL_IDP,
                        OAuthConstants.TokenBindings.NONE, OAuthConstants.AuthorizedOrganization.NONE,
                        OAuthConstants.UserType.APPLICATION));
        OAuthCache oAuthCache = OAuthCache.getInstance();
        try {
            getOAuthCache(customUserTypeCacheKey);
            getOAuthCache(applicationCacheKey);

            // The cache entry of the token's user type is cleared, even if the user type is not known on this node.
            OAuthUtil.clearOAuthCacheWithUserType(consumerKey, authenticatedUser, scope,
                    OAuthConstants.TokenBindings.NONE, customUserType);

            assertNull(oAuthCache.getValueFromCache(customUserTypeCacheKey),
                    "Should clear the cached value of the token's user type.");
            assertNotNull(oAuthCache.getValueFromCache(applicationCacheKey),
                    "Should not clear the cached value of another user type.");
        } finally {
            oAuthCache.clear(-1234);
        }
    }

    @Test
    public void testClearOAuthCacheForUserClearsKeysOfEarlierVersions() {

        String consumerKey = "consumer-key";
        String scope = "scope";
        String binding = "binding-reference";
        String customUserType = "CUSTOM_USER_TYPE";
        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setUserId("user-id");
        authenticatedUser.setUserName("user");
        authenticatedUser.setUserStoreDomain("PRIMARY");
        authenticatedUser.setTenantDomain(CARBON_TENANT_DOMAIN);

        oAuth2Util.when(() -> OAuth2Util.getAuthenticatedIDP(any(AuthenticatedUser.class))).thenReturn(LOCAL_IDP);
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserId(any(), any(), any(), any(), any()))
                .thenCallRealMethod();
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                any(), any())).thenCallRealMethod();
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                any(), any(), any())).thenCallRealMethod();

        // The keys built by OAuth2Util.buildCacheKeyStringForToken(..., binding, userType) of earlier versions, which
        // do not have the authorized organization.
        String legacyKey = OAuth2Util.buildCacheKeyStringForTokenWithUserId(consumerKey, scope, "user-id", LOCAL_IDP,
                binding);
        OAuthCacheKey customUserTypeCacheKey = new OAuthCacheKey(legacyKey + ":" + customUserType);
        OAuthCacheKey untypedCacheKey = new OAuthCacheKey(legacyKey);
        OAuthCacheKey applicationCacheKey = new OAuthCacheKey(legacyKey + ":" + OAuthConstants.UserType.APPLICATION);
        OAuthCache oAuthCache = OAuthCache.getInstance();
        try {
            getOAuthCache(customUserTypeCacheKey);
            getOAuthCache(untypedCacheKey);
            getOAuthCache(applicationCacheKey);

            OAuthUtil.clearOAuthCache(consumerKey, (User) authenticatedUser, scope, binding, customUserType);

            assertNull(oAuthCache.getValueFromCache(customUserTypeCacheKey),
                    "Should clear the cached value of the user type, cached against the key of earlier versions.");
            assertNull(oAuthCache.getValueFromCache(untypedCacheKey),
                    "Should clear the cached value without a user type, cached against the key of earlier versions.");
            assertNotNull(oAuthCache.getValueFromCache(applicationCacheKey),
                    "Should not clear the cached value of another user type.");

            // A blank user type clears the entries of all user types.
            OAuthUtil.clearOAuthCache(consumerKey, (User) authenticatedUser, scope, binding, null);
            assertNull(oAuthCache.getValueFromCache(applicationCacheKey),
                    "Should clear the cached values of all user types for a blank user type.");
        } finally {
            oAuthCache.clear(-1234);
        }
    }

    @Test
    public void testClearOAuthCacheTakesLastArgumentAsOrganizationOrUserType() {

        String consumerKey = "consumer-key";
        String scope = "scope";
        String customUserType = "CUSTOM_USER_TYPE";
        String organizationId = "10084a8d-113f-4211-a0d5-efe36b082211";
        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setUserId("user-id");
        authenticatedUser.setUserName("user");
        authenticatedUser.setUserStoreDomain("PRIMARY");
        authenticatedUser.setTenantDomain(CARBON_TENANT_DOMAIN);

        oAuth2Util.when(() -> OAuth2Util.getAuthenticatedIDP(any(AuthenticatedUser.class))).thenReturn(LOCAL_IDP);
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                any(), any())).thenCallRealMethod();
        oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(),
                any(), any(), any())).thenCallRealMethod();

        // A token of a custom user type not bound to an organization, as cleared by callers that pass the user type.
        OAuthCacheKey customUserTypeCacheKey = new OAuthCacheKey(
                OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(consumerKey, scope, "user-id", LOCAL_IDP,
                        OAuthConstants.TokenBindings.NONE, OAuthConstants.AuthorizedOrganization.NONE,
                        customUserType));
        // A token bound to an organization, as cleared by callers that pass the organization.
        OAuthCacheKey organizationCacheKey = new OAuthCacheKey(
                OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(consumerKey, scope, "user-id", LOCAL_IDP,
                        OAuthConstants.TokenBindings.NONE, organizationId,
                        OAuthConstants.UserType.APPLICATION_USER));
        // A token of another user type, which must not be cleared.
        OAuthCacheKey applicationCacheKey = new OAuthCacheKey(
                OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(consumerKey, scope, "user-id", LOCAL_IDP,
                        OAuthConstants.TokenBindings.NONE, OAuthConstants.AuthorizedOrganization.NONE,
                        OAuthConstants.UserType.APPLICATION));
        OAuthCache oAuthCache = OAuthCache.getInstance();
        try {
            getOAuthCache(customUserTypeCacheKey);
            getOAuthCache(organizationCacheKey);
            getOAuthCache(applicationCacheKey);

            OAuthUtil.clearOAuthCache(consumerKey, authenticatedUser, scope, OAuthConstants.TokenBindings.NONE,
                    customUserType);
            assertNull(oAuthCache.getValueFromCache(customUserTypeCacheKey),
                    "Should clear the cached value of the user type given as the last argument.");

            OAuthUtil.clearOAuthCache(consumerKey, authenticatedUser, scope, OAuthConstants.TokenBindings.NONE,
                    organizationId);
            assertNull(oAuthCache.getValueFromCache(organizationCacheKey),
                    "Should clear the cached value of the organization given as the last argument.");

            assertNotNull(oAuthCache.getValueFromCache(applicationCacheKey),
                    "Should not clear the cached value of another user type.");

            // A blank last argument, such as the user type of a token without one, clears all the user types of the
            // tokens not bound to an organization.
            for (String blankValue : new String[]{null, ""}) {
                getOAuthCache(applicationCacheKey);
                OAuthUtil.clearOAuthCache(consumerKey, authenticatedUser, scope, OAuthConstants.TokenBindings.NONE,
                        blankValue);
                assertNull(oAuthCache.getValueFromCache(applicationCacheKey),
                        "Should clear the cached values of all user types for a blank last argument.");
            }
        } finally {
            oAuthCache.clear(-1234);
        }
    }

    private AccessTokenDO buildAccessTokenDO(String accessToken, String clientId, AuthenticatedUser user,
                                             String userType) {

        AccessTokenDO accessTokenDO = new AccessTokenDO();
        accessTokenDO.setAccessToken(accessToken);
        accessTokenDO.setTokenId(accessToken + "-id");
        accessTokenDO.setConsumerKey(clientId);
        accessTokenDO.setScope(new String[]{"default"});
        accessTokenDO.setAuthzUser(user);
        accessTokenDO.setTokenType(userType);
        return accessTokenDO;
    }

    @Test
    public void testRevokeTokensForOrganizationAudienceRoles() throws Exception {

        String username = "testUser";
        String roleId = "testRoleId";
        String roleName = "testRole";
        String appId = "testAppId";
        String clientId = "testClientId";
        String accessToken = "testAccessToken";

        UserStoreManager userStoreManager = mock(UserStoreManager.class);
        when(userStoreManager.getTenantId()).thenReturn(-1234);
        when(userStoreManager.getRealmConfiguration()).thenReturn(mock(RealmConfiguration.class));
        when(userStoreManager.getRealmConfiguration().getUserStoreProperty(anyString())).thenReturn("PRIMARY");

        when(OrganizationManagementUtil.isOrganization(anyString())).thenReturn(false);
        when(OAuth2Util.getTenantId(anyString())).thenReturn(-1234);

        RoleBasicInfo roleBasicInfo = new RoleBasicInfo();
        roleBasicInfo.setId(roleId);
        roleBasicInfo.setAudience(RoleConstants.ORGANIZATION);
        roleBasicInfo.setAudienceId(appId);
        roleBasicInfo.setName(roleName);
        when(roleManagementService.getRoleBasicInfoById(roleId, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                .thenReturn(roleBasicInfo);

        ServiceProvider serviceProvider = new ServiceProvider();
        InboundAuthenticationConfig inboundAuthenticationConfig = new InboundAuthenticationConfig();
        InboundAuthenticationRequestConfig[] inboundAuthenticationRequestConfigs =
                new InboundAuthenticationRequestConfig[1];
        InboundAuthenticationRequestConfig inboundAuthenticationRequestConfig =
                new InboundAuthenticationRequestConfig();
        inboundAuthenticationRequestConfig.setInboundAuthKey(clientId);
        inboundAuthenticationRequestConfig.setInboundAuthType(ApplicationConstants.StandardInboundProtocols.OAUTH2);
        inboundAuthenticationRequestConfigs[0] = inboundAuthenticationRequestConfig;
        inboundAuthenticationConfig.setInboundAuthenticationRequestConfigs(inboundAuthenticationRequestConfigs);
        serviceProvider.setInboundAuthenticationConfig(inboundAuthenticationConfig);
        lenient().when(applicationManagementService.getApplicationByResourceId(
                appId, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME)).thenReturn(serviceProvider);
        when(applicationManagementService.getApplicationResourceIDByInboundKey(anyString(), anyString(), anyString())).
                thenReturn(appId);
        when(applicationManagementService.getAllowedAudienceForRoleAssociation(anyString(), anyString())).
                thenReturn(RoleConstants.ORGANIZATION);
        OAuthTokenPersistenceFactory mockOAuthTokenPersistenceFactory = mock(OAuthTokenPersistenceFactory.class);
        when(OAuthTokenPersistenceFactory.getInstance()).thenReturn(mockOAuthTokenPersistenceFactory);
        AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
        when(mockOAuthTokenPersistenceFactory.getAccessTokenDAOImpl(anyString())).thenReturn(mockAccessTokenDAO);
        Set<AccessTokenDO> accessTokens = new HashSet<>();
        AccessTokenDO accessTokenDO = new AccessTokenDO();
        accessTokenDO.setAccessToken(accessToken);
        accessTokenDO.setConsumerKey(clientId);
        accessTokenDO.setScope(new String[]{"default"});

        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setUserId("testUserId");
        authenticatedUser.setUserName(username);
        authenticatedUser.setUserStoreDomain("PRIMARY");
        authenticatedUser.setTenantDomain("carbon.super");
        accessTokenDO.setAuthzUser(authenticatedUser);
        accessTokens.add(accessTokenDO);
        when(mockAccessTokenDAO.getAccessTokens(anyString(), anyString(),
                any(AuthenticatedUser.class), nullable(String.class), anyBoolean())).thenReturn(accessTokens);

        when(mockOAuthTokenPersistenceFactory.getTokenManagementDAO()).thenReturn(tokenManagementDAO);
        when(tokenManagementDAO.getAllTimeAuthorizedClientIdsWithAppTenantDomain(any()))
                .thenReturn(Collections.singletonList(
                        new OAuthAppInfo(clientId, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME)));

        when(OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(), any(),
                any())).thenReturn("someCacheKey");
        when(OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(any(), any(), any(), any(), any(),
                any(), any())).thenReturn("someCacheKey");

        idpManagementUtil.when(() -> IdPManagementUtil.getPreserveCurrentSessionAtPasswordUpdate(anyString()))
                .thenReturn(false);

        try (MockedStatic<AccessTokenEventUtil> mockedEventUtil = mockStatic(AccessTokenEventUtil.class)) {

            mockedEventUtil
                    .when(() -> AccessTokenEventUtil.publishTokenRevokeEvent(anySet(), any(AuthenticatedUser.class)))
                    .thenAnswer(invocation -> null);

            boolean result = OAuthUtil.revokeTokens(username, userStoreManager, roleId);
            verify(mockAccessTokenDAO, times(1)).revokeAccessTokens(any(), anyBoolean());
            assertTrue(result, "Token revocation failed.");
        }
    }

    @DataProvider(name = "authenticatedSharedUserFlowDataProvider")
    public Object[][] authenticatedSharedUserFlowDataProvider() {

        return new Object[][]{
                {false, true, false},   // Shared User Flow
                {true, true, false},    // SSO Login User Shared Flow
                {false, false, false},  // No user association found
                {false, true, true}     // Throws UserStoreException
        };
    }

    @Test(dataProvider = "authenticatedSharedUserFlowDataProvider")
    public void testAuthenticatedUserInSharedUserFlow(boolean isSSOLoginUser, boolean isUserAssociationFound,
                                                      boolean shouldThrowUserStoreException) throws Exception {

        try (MockedStatic<UserCoreUtil> userCoreUtil = mockStatic(UserCoreUtil.class);
             MockedStatic<FrameworkUtils> frameworkUtils = mockStatic(FrameworkUtils.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {

            frameworkUtils.when(() -> FrameworkUtils.resolveUserIdFromUsername(
                    anyInt(), anyString(), anyString())).thenReturn("dummyUserId");

            userCoreUtil.when(() -> UserCoreUtil.getDomainName(any())).thenReturn("dummyDomainName");

            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(anyInt()))
                    .thenReturn("dummyTenantDomain");
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(-1234);
            when(organizationManager.resolveOrganizationId(anyString())).thenReturn("dummyOrgId");
            when(organizationManager.getPrimaryOrganizationId(anyString())).thenReturn("dummyPrimaryOrgId");
            when(organizationManager.resolveTenantDomain(anyString())).thenReturn("dummyTenantDomain");

            UniqueIDJDBCUserStoreManager userStoreManager = Mockito.spy(
                    new UniqueIDJDBCUserStoreManager(new RealmConfiguration(), 1));

            org.wso2.carbon.user.core.common.User mockUser = Mockito.mock(org.wso2.carbon.user.core.common.User.class);
            doReturn(mockUser).when(userStoreManager).getUser(any(), eq(null));
            lenient().doReturn(false).when(userStoreManager).isExistingUser(anyString());

            Map<String, String> claimsMap = new HashMap<>();
            claimsMap.put(MANAGED_ORG_CLAIM_URI, SAMPLE_ID);
            doReturn(claimsMap).when(userStoreManager)
                    .getUserClaimValuesWithID(null, new String[]{MANAGED_ORG_CLAIM_URI}, null);

            if (isSSOLoginUser) {
                when(organizationManager.isPrimaryOrganization(anyString())).thenReturn(false);
            } else {
                when(organizationManager.isPrimaryOrganization(anyString())).thenReturn(true);
            }
            when(OrganizationManagementUtil.isOrganization(anyString())).thenReturn(true);
            when(UserCoreUtil.removeDomainFromName(null)).thenReturn(CARBON_TENANT_DOMAIN);

            if (isUserAssociationFound) {
                UserAssociation userAssociation = new UserAssociation();
                userAssociation.setAssociatedUserId(SAMPLE_ID);
                when(organizationUserSharingService.getUserAssociation(isNull(), anyString()))
                        .thenReturn(userAssociation);
            }
            if (shouldThrowUserStoreException) {
                when(realmService.getTenantUserRealm(anyInt())).thenThrow(new UserStoreException());
            } else {
                UserRealm userRealm = mock(UserRealm.class);
                lenient().when(userRealm.getUserStoreManager()).thenReturn(userStoreManager);
                lenient().when(realmService.getTenantUserRealm(anyInt())).thenReturn(userRealm);

                OAuthTokenPersistenceFactory mockOAuthTokenPersistenceFactory =
                        mock(OAuthTokenPersistenceFactory.class);
                when(OAuthTokenPersistenceFactory.getInstance()).thenReturn(mockOAuthTokenPersistenceFactory);
                when(mockOAuthTokenPersistenceFactory.getTokenManagementDAO()).thenReturn(tokenManagementDAO);
            }

            idpManagementUtil.when(() -> IdPManagementUtil.getPreserveCurrentSessionAtPasswordUpdate(anyString()))
                    .thenReturn(false);

            if (isSSOLoginUser || !isUserAssociationFound) {
                boolean result = OAuthUtil.revokeTokens(null, userStoreManager, null);
                assertTrue(result);
                verify(mockUser, never()).getUserStoreDomain();
            } else if (shouldThrowUserStoreException) {
                try {
                    OAuthUtil.revokeTokens(null, userStoreManager, null);
                    fail();
                } catch (UserStoreException e) {
                    assertTrue(e.getMessage().contains("Failed to retrieve the user store domain"),
                            "Unexpected exception message: " + e.getMessage());
                }
            } else {
                boolean result = OAuthUtil.revokeTokens(null, userStoreManager, null);
                assertTrue(result);
                verify(mockUser, times(1)).getUserStoreDomain();
            }
        }
    }

    @Test
    public void testRevokeAuthzCodes() throws Exception {

        UserStoreManager userStoreManager = mock(UserStoreManager.class);

        // Create a real instance of AuthorizationCodeDAO and spy on it
        AuthorizationCodeDAO authorizationCodeDAO = Mockito.spy(new AuthorizationCodeDAOImpl());

        when(userStoreManager.getTenantId()).thenReturn(-1234);
        when(userStoreManager.getRealmConfiguration()).thenReturn(mock(RealmConfiguration.class));

        OAuthTokenPersistenceFactory mockOAuthTokenPersistenceFactory = mock(OAuthTokenPersistenceFactory.class);
        when(OAuthTokenPersistenceFactory.getInstance()).thenReturn(mockOAuthTokenPersistenceFactory);
        when(mockOAuthTokenPersistenceFactory.getAuthorizationCodeDAO()).thenReturn(authorizationCodeDAO);

        List<AuthzCodeDO> authorizationCodes = new ArrayList<>();
        AuthzCodeDO mockAuthzCodeDO = mock(AuthzCodeDO.class);
        when(mockAuthzCodeDO.getConsumerKey()).thenReturn("consumer-key");
        when(mockAuthzCodeDO.getAuthorizationCode()).thenReturn("auth-code");
        when(mockAuthzCodeDO.getAuthzCodeId()).thenReturn("auth-code-id");

        authorizationCodes.add(mockAuthzCodeDO);

        // Mock the getAuthorizationCodesDataByUser method to return the list of authorization codes
        Mockito.doReturn(authorizationCodes).when(authorizationCodeDAO)
                .getAuthorizationCodesDataByUser(any(AuthenticatedUser.class));

        when(OAuth2Util.buildCacheKeyStringForAuthzCode(anyString(), anyString())).thenReturn("testAuthzCode");

        Connection connection = mock(Connection.class);
        PreparedStatement preparedStatement = mock(PreparedStatement.class);
        when(IdentityDatabaseUtil.getDBConnection()).thenReturn(connection);
        when(connection.prepareStatement(anyString())).thenReturn(preparedStatement);

        AuthorizationGrantCache mockAuthorizationGrantCache = mock(AuthorizationGrantCache.class);
        when(AuthorizationGrantCache.getInstance()).thenReturn(mockAuthorizationGrantCache);

        boolean result = OAuthUtil.revokeAuthzCodes("testUser", userStoreManager);
        // Verify the result
        assertTrue(result, "Authorization code revocation failed.");
    }

    @Test
    public void testRemoveAuthzGrantCacheForUser_WithoutDomainInUsername() throws Exception {

        String userName = "testUser";
        String userStoreDomain = "PRIMARY";
        String tenantDomain = "carbon.super";
        int tenantId = -1234;

        UserStoreManager userStoreManager = mock(UserStoreManager.class);
        RealmConfiguration realmConfiguration = mock(RealmConfiguration.class);
        when(userStoreManager.getRealmConfiguration()).thenReturn(realmConfiguration);
        when(userStoreManager.getTenantId()).thenReturn(tenantId);

        OAuthTokenPersistenceFactory mockFactory = mock(OAuthTokenPersistenceFactory.class);
        when(OAuthTokenPersistenceFactory.getInstance()).thenReturn(mockFactory);
        AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
        AuthorizationCodeDAO mockAuthorizationCodeDAO = mock(AuthorizationCodeDAO.class);
        when(mockFactory.getAccessTokenDAO()).thenReturn(mockAccessTokenDAO);
        when(mockFactory.getAuthorizationCodeDAO()).thenReturn(mockAuthorizationCodeDAO);

        AccessTokenDO accessTokenDO = mock(AccessTokenDO.class);
        when(accessTokenDO.getGrantType()).thenReturn("authorization_code");
        when(accessTokenDO.getAccessToken()).thenReturn("accessToken");
        when(accessTokenDO.getTokenId()).thenReturn("tokenId");

        AuthzCodeDO authzCodeDO = mock(AuthzCodeDO.class);
        when(authzCodeDO.getAuthorizationCode()).thenReturn("authCode");
        when(authzCodeDO.getAuthzCodeId()).thenReturn("authzCodeId");

        when(mockAccessTokenDAO.getAccessTokensByUserForOpenidScope(any(AuthenticatedUser.class), anyBoolean()))
                .thenReturn(new HashSet<>(Collections.singletonList(accessTokenDO)))
                .thenReturn(new HashSet<>());
        when(mockAuthorizationCodeDAO.getAuthorizationCodesByUserForOpenidScope(any(AuthenticatedUser.class)))
                .thenReturn(new ArrayList<>(Collections.singletonList(authzCodeDO)))
                .thenReturn(new ArrayList<>());

        AuthorizationGrantCache mockAuthorizationGrantCache = mock(AuthorizationGrantCache.class);
        when(AuthorizationGrantCache.getInstance()).thenReturn(mockAuthorizationGrantCache);
        when(OrganizationManagementUtil.isOrganization(tenantDomain)).thenReturn(false);

        try (MockedStatic<UserCoreUtil> mockedUserCoreUtil = mockStatic(UserCoreUtil.class);
             MockedStatic<IdentityTenantUtil> mockedIdentityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<IdentityUtil> mockedIdentityUtil = mockStatic(IdentityUtil.class)) {

            when(UserCoreUtil.getDomainName(realmConfiguration)).thenReturn(userStoreDomain);
            when(IdentityTenantUtil.getTenantDomain(tenantId)).thenReturn(tenantDomain);
            when(IdentityUtil.addDomainToName(userName, userStoreDomain)).thenReturn(userStoreDomain + "/" + userName);

            OAuthUtil.removeAuthzGrantCacheForUser(userName, userStoreManager);

            // Tokens and codes should be fetched twice: once with plain username, once with domain-qualified username.
            verify(mockAccessTokenDAO, times(2))
                    .getAccessTokensByUserForOpenidScope(any(AuthenticatedUser.class), anyBoolean());
            verify(mockAuthorizationCodeDAO, times(2))
                    .getAuthorizationCodesByUserForOpenidScope(any(AuthenticatedUser.class));
            // Cache should be cleared for the retrieved token and code.
            verify(mockAuthorizationGrantCache, times(2))
                    .clearCacheEntry(any(AuthorizationGrantCacheKey.class));
            verify(mockAuthorizationGrantCache)
                    .clearFromSessionStoreBatch(Collections.singletonList("tokenId"));
            verify(mockAuthorizationGrantCache)
                    .clearFromSessionStoreBatch(Collections.singletonList("authzCodeId"));
        }
    }

    @Test
    public void testRemoveAuthzGrantCacheForUser_WithDomainInUsername() throws Exception {

        String userName = "PRIMARY/testUser";
        String userStoreDomain = "PRIMARY";
        String tenantDomain = "carbon.super";
        int tenantId = -1234;

        UserStoreManager userStoreManager = mock(UserStoreManager.class);
        RealmConfiguration realmConfiguration = mock(RealmConfiguration.class);
        when(userStoreManager.getRealmConfiguration()).thenReturn(realmConfiguration);
        when(userStoreManager.getTenantId()).thenReturn(tenantId);

        OAuthTokenPersistenceFactory mockFactory = mock(OAuthTokenPersistenceFactory.class);
        when(OAuthTokenPersistenceFactory.getInstance()).thenReturn(mockFactory);
        AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
        AuthorizationCodeDAO mockAuthorizationCodeDAO = mock(AuthorizationCodeDAO.class);
        when(mockFactory.getAccessTokenDAO()).thenReturn(mockAccessTokenDAO);
        when(mockFactory.getAuthorizationCodeDAO()).thenReturn(mockAuthorizationCodeDAO);

        AccessTokenDO accessTokenDO = mock(AccessTokenDO.class);
        when(accessTokenDO.getGrantType()).thenReturn("authorization_code");
        when(accessTokenDO.getAccessToken()).thenReturn("accessToken");
        when(accessTokenDO.getTokenId()).thenReturn("tokenId");

        AuthzCodeDO authzCodeDO = mock(AuthzCodeDO.class);
        when(authzCodeDO.getAuthorizationCode()).thenReturn("authCode");
        when(authzCodeDO.getAuthzCodeId()).thenReturn("authzCodeId");

        when(mockAccessTokenDAO.getAccessTokensByUserForOpenidScope(any(AuthenticatedUser.class), anyBoolean()))
                .thenReturn(new HashSet<>(Collections.singletonList(accessTokenDO)));
        when(mockAuthorizationCodeDAO.getAuthorizationCodesByUserForOpenidScope(any(AuthenticatedUser.class)))
                .thenReturn(new ArrayList<>(Collections.singletonList(authzCodeDO)));

        AuthorizationGrantCache mockAuthorizationGrantCache = mock(AuthorizationGrantCache.class);
        when(AuthorizationGrantCache.getInstance()).thenReturn(mockAuthorizationGrantCache);
        when(OrganizationManagementUtil.isOrganization(tenantDomain)).thenReturn(false);

        try (MockedStatic<UserCoreUtil> mockedUserCoreUtil = mockStatic(UserCoreUtil.class);
             MockedStatic<IdentityTenantUtil> mockedIdentityTenantUtil = mockStatic(IdentityTenantUtil.class)) {

            when(UserCoreUtil.getDomainName(realmConfiguration)).thenReturn(userStoreDomain);
            when(IdentityTenantUtil.getTenantDomain(tenantId)).thenReturn(tenantDomain);

            OAuthUtil.removeAuthzGrantCacheForUser(userName, userStoreManager);

            // Tokens and codes should be fetched only once since username already contains the domain separator.
            verify(mockAccessTokenDAO, times(1))
                    .getAccessTokensByUserForOpenidScope(any(AuthenticatedUser.class), anyBoolean());
            verify(mockAuthorizationCodeDAO, times(1))
                    .getAuthorizationCodesByUserForOpenidScope(any(AuthenticatedUser.class));
            verify(mockAuthorizationGrantCache, times(2))
                    .clearCacheEntry(any(AuthorizationGrantCacheKey.class));
            verify(mockAuthorizationGrantCache)
                    .clearFromSessionStoreBatch(Collections.singletonList("tokenId"));
            verify(mockAuthorizationGrantCache)
                    .clearFromSessionStoreBatch(Collections.singletonList("authzCodeId"));
        }
    }

    @Test
    public void testRemoveAuthzGrantCacheForUser_OrgUser() throws Exception {

        String userName = "testUser";
        String userStoreDomain = "PRIMARY";
        String tenantDomain = "org.carbon.super";
        int tenantId = 1;
        String userId = "testUserId";
        String accessingOrg = "accessingOrgId";
        String primaryOrgId = "primaryOrgId";
        String rootTenantDomain = "carbon.super";

        AbstractUserStoreManager abstractUserStoreManager = mock(AbstractUserStoreManager.class);
        RealmConfiguration realmConfiguration = mock(RealmConfiguration.class);
        when(abstractUserStoreManager.getRealmConfiguration()).thenReturn(realmConfiguration);
        when(abstractUserStoreManager.getTenantId()).thenReturn(tenantId);

        org.wso2.carbon.user.core.common.User user = mock(org.wso2.carbon.user.core.common.User.class);
        when(user.getUserID()).thenReturn(userId);
        when(abstractUserStoreManager.getUser(null, userName)).thenReturn(user);

        OAuthTokenPersistenceFactory mockFactory = mock(OAuthTokenPersistenceFactory.class);
        when(OAuthTokenPersistenceFactory.getInstance()).thenReturn(mockFactory);
        AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
        AuthorizationCodeDAO mockAuthorizationCodeDAO = mock(AuthorizationCodeDAO.class);
        when(mockFactory.getAccessTokenDAO()).thenReturn(mockAccessTokenDAO);
        when(mockFactory.getAuthorizationCodeDAO()).thenReturn(mockAuthorizationCodeDAO);

        when(mockAccessTokenDAO.getAccessTokensByUserForOpenidScope(any(AuthenticatedUser.class), anyBoolean()))
                .thenReturn(new HashSet<>())
                .thenReturn(new HashSet<>())
                .thenReturn(new HashSet<>());
        when(mockAuthorizationCodeDAO.getAuthorizationCodesByUserForOpenidScope(any(AuthenticatedUser.class)))
                .thenReturn(new ArrayList<>())
                .thenReturn(new ArrayList<>())
                .thenReturn(new ArrayList<>());

        AuthorizationGrantCache mockAuthorizationGrantCache = mock(AuthorizationGrantCache.class);
        when(AuthorizationGrantCache.getInstance()).thenReturn(mockAuthorizationGrantCache);
        when(OrganizationManagementUtil.isOrganization(tenantDomain)).thenReturn(true);
        when(organizationManager.resolveOrganizationId(tenantDomain)).thenReturn(accessingOrg);
        when(organizationManager.getPrimaryOrganizationId(accessingOrg)).thenReturn(primaryOrgId);
        when(organizationManager.resolveTenantDomain(primaryOrgId)).thenReturn(rootTenantDomain);

        try (MockedStatic<UserCoreUtil> mockedUserCoreUtil = mockStatic(UserCoreUtil.class);
             MockedStatic<IdentityTenantUtil> mockedIdentityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<IdentityUtil> mockedIdentityUtil = mockStatic(IdentityUtil.class)) {

            when(UserCoreUtil.getDomainName(realmConfiguration)).thenReturn(userStoreDomain);
            when(IdentityTenantUtil.getTenantDomain(tenantId)).thenReturn(tenantDomain);
            when(IdentityUtil.addDomainToName(userName, userStoreDomain)).thenReturn(userStoreDomain + "/" + userName);

            OAuthUtil.removeAuthzGrantCacheForUser(userName, abstractUserStoreManager);

            // For org users: 2 fetches for regular user (plain + domain-qualified) + 1 fetch for federated user.
            verify(mockAccessTokenDAO, times(3))
                    .getAccessTokensByUserForOpenidScope(any(AuthenticatedUser.class), anyBoolean());
            verify(mockAuthorizationCodeDAO, times(3))
                    .getAuthorizationCodesByUserForOpenidScope(any(AuthenticatedUser.class));
        }
    }

    @Test
    public void testRemoveAuthzGrantCacheForUser_WithIdentityOAuth2Exception() throws Exception {

        String userName = "testUser";
        String userStoreDomain = "PRIMARY";
        String tenantDomain = "carbon.super";
        int tenantId = -1234;

        UserStoreManager userStoreManager = mock(UserStoreManager.class);
        RealmConfiguration realmConfiguration = mock(RealmConfiguration.class);
        when(userStoreManager.getRealmConfiguration()).thenReturn(realmConfiguration);
        when(userStoreManager.getTenantId()).thenReturn(tenantId);

        OAuthTokenPersistenceFactory mockFactory = mock(OAuthTokenPersistenceFactory.class);
        when(OAuthTokenPersistenceFactory.getInstance()).thenReturn(mockFactory);
        AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
        when(mockFactory.getAccessTokenDAO()).thenReturn(mockAccessTokenDAO);
        when(mockAccessTokenDAO.getAccessTokensByUserForOpenidScope(any(AuthenticatedUser.class), anyBoolean()))
                .thenThrow(new IdentityOAuth2Exception("Test DAO error"));

        try (MockedStatic<UserCoreUtil> mockedUserCoreUtil = mockStatic(UserCoreUtil.class);
             MockedStatic<IdentityTenantUtil> mockedIdentityTenantUtil = mockStatic(IdentityTenantUtil.class)) {

            when(UserCoreUtil.getDomainName(realmConfiguration)).thenReturn(userStoreDomain);
            when(IdentityTenantUtil.getTenantDomain(tenantId)).thenReturn(tenantDomain);

            // Should not throw; IdentityOAuth2Exception is caught and logged internally.
            OAuthUtil.removeAuthzGrantCacheForUser(userName, userStoreManager);
        }
    }

    private OAuthCache getOAuthCache(OAuthCacheKey oAuthCacheKey) {

        // Add some value to OAuthCache.
        DummyOAuthCacheEntry dummyOAuthCacheEntry = new DummyOAuthCacheEntry("identifier");
        OAuthCache oAuthCache = OAuthCache.getInstance();
        oAuthCache.addToCache(oAuthCacheKey, dummyOAuthCacheEntry);
        return oAuthCache;
    }

    private static class DummyOAuthCacheEntry extends CacheEntry {

        private String identifier;

        DummyOAuthCacheEntry(String identifier) {
            this.identifier = identifier;
        }

        public String getIdentifier() {
            return identifier;
        }
    }

    @DataProvider(name = "clientSecretResponseData")
    public Object[][] clientSecretResponseData() {

        // expiryMillis, expiryInPast, expectedExpirySeconds, expectedStatus.
        return new Object[][]{
                {4102444800000L, false, 4102444800L, OAuthConstants.ClientSecretStatus.ACTIVE},
                {1000L, true, 1L, OAuthConstants.ClientSecretStatus.EXPIRED},
                {null, false, 0L, OAuthConstants.ClientSecretStatus.ACTIVE}
        };
    }

    @Test(description = "Build the client secret response DTO with expiry and status mapping",
            dataProvider = "clientSecretResponseData")
    public void testBuildClientSecretResponseDTO(Long expiryMillis, boolean expiryInPast, Long expectedExpirySeconds,
                                                 OAuthConstants.ClientSecretStatus expectedStatus) {

        OAuthConsumerSecretDO consumerSecretDO = new OAuthConsumerSecretDO();
        consumerSecretDO.setSecretId("secret-id");
        consumerSecretDO.setSecretValue("secret-value");
        consumerSecretDO.setExpiryTime(expiryMillis);

        oAuth2Util.when(() -> OAuth2Util.isExpiryTimeInPast(expiryMillis)).thenReturn(expiryInPast);

        OAuthClientSecretResponseDTO responseDTO = OAuthUtil.buildClientSecretResponseDTO(consumerSecretDO);
        assertEquals(responseDTO.getSecretId(), "secret-id");
        assertEquals(responseDTO.getSecretValue(), "secret-value");
        assertEquals(responseDTO.getExpiryTime(), expectedExpirySeconds);
        assertEquals(responseDTO.getStatus(), expectedStatus);
    }

    @DataProvider(name = "getApplicationClientSecretScenarios")
    public Object[][] getApplicationClientSecretScenarios() {

        /* storedSecretCount, latestSecretExpiryMillis, expectMultipleSecretsFlag,
           expectedLatestSecretExpirySeconds. */
        return new Object[][]{
                // Basic app with a single (latest) secret that never expires: not multi-secret; expiry 0 (= never).
                {1, null, false, 0L},
                // App with two secrets whose latest secret expires in the future: multi-secret; expiry in seconds.
                {2, 5000L, true, 5L}
        };
    }

    @Test(description = "On GET application, the response flags multipleClientSecretsConfigured only when the app "
            + "holds more than one secret and exposes the latest secret's expiry converted from millis to seconds",
            dataProvider = "getApplicationClientSecretScenarios")
    public void testBuildConsumerAppDTOExposesLatestSecretExpiryAndMultipleSecretsFlag(int storedSecretCount,
            Long latestSecretExpiryMillis, Boolean expectMultipleSecretsFlag,
            Long expectedLatestSecretExpirySeconds) {

        AuthenticatedUser user = new AuthenticatedUser();
        user.setUserName("app-owner");
        user.setTenantDomain("carbon.super");
        user.setUserStoreDomain("PRIMARY");

        // The additional secrets list holds the non-latest secrets (one entry per stored secret beyond the latest).
        List<OAuthConsumerSecretExpiryDO> additionalSecrets = new ArrayList<>();
        for (int i = 1; i < storedSecretCount; i++) {
            additionalSecrets.add(new OAuthConsumerSecretExpiryDO("secret-value-" + i, null));
        }

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setApplicationName("sample-app");
        appDO.setOauthConsumerKey("consumer-key");
        appDO.setOauthConsumerSecret("consumer-secret");
        appDO.setUser(user);
        // On a load, this carries the LATEST secret's expiry (epoch millis); the DTO must expose it in seconds.
        appDO.setOauthConsumerSecretExpiryTime(latestSecretExpiryMillis);
        appDO.setAdditionalOauthConsumerSecrets(additionalSecrets);

        OAuthConsumerAppDTO dto = OAuthUtil.buildConsumerAppDTO(appDO);
        assertEquals(dto.getMultipleConsumerSecretsConfigured(), expectMultipleSecretsFlag,
                "multipleClientSecretsConfigured should be true only when the app holds more than one secret.");
        assertEquals(dto.getOauthConsumerSecretExpiryTime(), expectedLatestSecretExpirySeconds,
                "The latest secret's expiry should be exposed in epoch seconds (0 when it never expires).");
    }
}
