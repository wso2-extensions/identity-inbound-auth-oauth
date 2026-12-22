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

package org.wso2.carbon.identity.oauth;

import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.oauth.cache.OAuthCache;
import org.wso2.carbon.identity.oauth.cache.OAuthCacheKey;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth.dto.OAuthConsumerAppDTO;
import org.wso2.carbon.identity.oauth.dto.OAuthRevocationRequestDTO;
import org.wso2.carbon.identity.oauth2.dao.AccessTokenDAO;
import org.wso2.carbon.identity.oauth2.dao.OAuthTokenPersistenceFactory;
import org.wso2.carbon.identity.oauth2.dao.TokenManagementDAO;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;

/**
 * Tests that the application level token cache clearing clears the cache entries of the token's user type.
 */
@WithCarbonHome
public class OAuthAdminServiceImplUserTypeTest {

    private static final String CONSUMER_KEY = "admin-user-type-client-id";
    private static final String USER_ID = "admin-user-type-user-id";
    private static final String IDP = "LOCAL";
    private static final String CUSTOM_USER_TYPE = "CUSTOM_USER_TYPE";
    private static final String[] SCOPES = {"openid"};

    @DataProvider(name = "tokenUserTypeProvider")
    public Object[][] tokenUserTypeProvider() {

        return new Object[][]{
                {OAuthConstants.UserType.APPLICATION_USER,
                        Collections.singletonList(OAuthConstants.UserType.APPLICATION_USER)},
                // The tokens read for an application do not carry the user type: all the known user types are cleared.
                {null, Arrays.asList(OAuthConstants.UserType.APPLICATION, OAuthConstants.UserType.APPLICATION_USER,
                        CUSTOM_USER_TYPE)}
        };
    }

    @Test(dataProvider = "tokenUserTypeProvider")
    public void testClearTokensFromCacheClearsEntryOfTokenUserType(String tokenUserType,
                                                                   List<String> clearedUserTypes) throws Exception {

        OAuthCache mockOAuthCache = mock(OAuthCache.class);
        try (MockedStatic<OAuthCache> oAuthCache = mockStatic(OAuthCache.class);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class);
             MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class, Mockito.CALLS_REAL_METHODS)) {

            oAuthCache.when(OAuthCache::getInstance).thenReturn(mockOAuthCache);
            identityUtil.when(() -> IdentityUtil.isUserStoreInUsernameCaseSensitive(anyString())).thenReturn(true);
            oAuth2Util.when(OAuth2Util::getTokenUserTypes).thenReturn(new HashSet<>(Arrays.asList(
                    OAuthConstants.UserType.APPLICATION, OAuthConstants.UserType.APPLICATION_USER,
                    CUSTOM_USER_TYPE)));

            AuthenticatedUser user = new AuthenticatedUser();
            user.setUserId(USER_ID);
            user.setUserName("user");
            user.setFederatedIdPName(IDP);
            AccessTokenDO accessTokenDO = new AccessTokenDO();
            accessTokenDO.setAccessToken("access-token");
            accessTokenDO.setConsumerKey(CONSUMER_KEY);
            accessTokenDO.setScope(SCOPES);
            accessTokenDO.setAuthzUser(user);
            accessTokenDO.setTokenType(tokenUserType);

            Method clearTokensFromCache = OAuthAdminServiceImpl.class.getDeclaredMethod("clearTokensFromCache",
                    String.class, AccessTokenDO.class, String.class);
            clearTokensFromCache.setAccessible(true);
            clearTokensFromCache.invoke(null, CONSUMER_KEY, accessTokenDO, "access-token");

            ArgumentCaptor<OAuthCacheKey> cacheKeyCaptor = ArgumentCaptor.forClass(OAuthCacheKey.class);
            verify(mockOAuthCache, atLeastOnce()).clearCacheEntry(cacheKeyCaptor.capture());
            Set<String> clearedKeys = cacheKeyCaptor.getAllValues().stream().map(OAuthCacheKey::getCacheKeyString)
                    .collect(Collectors.toSet());

            String scope = OAuth2Util.buildScopeString(SCOPES);
            for (String userType : clearedUserTypes) {
                String typedKey = OAuth2Util.buildCacheKeyStringForTokenWithUserIdAndUserType(CONSUMER_KEY, scope,
                        USER_ID, IDP, userType);
                assertTrue(clearedKeys.contains(typedKey), "The cache entry should be cleared: " + typedKey);
            }
            assertTrue(clearedKeys.contains(OAuth2Util.buildCacheKeyStringForTokenWithUserId(CONSUMER_KEY, scope,
                    USER_ID, IDP)), "The cache entry without the user type should be cleared.");
        }
    }

    @Test
    public void testGetAppsAuthorizedByUserLooksUpLatestTokenOfEachUserType() throws Exception {

        // The latest APPLICATION token is not active, while the APPLICATION_USER token is. The application is still
        // listed as authorized, as the latest token is looked up per user type.
        AccessTokenDO applicationToken = buildToken("application-token", OAuthConstants.UserType.APPLICATION);
        AccessTokenDO applicationUserToken = buildToken("application-user-token",
                OAuthConstants.UserType.APPLICATION_USER);
        AccessTokenDAO accessTokenDAO = mockAccessTokenDAO(applicationToken, applicationUserToken);
        when(accessTokenDAO.getLatestAccessToken(eq(CONSUMER_KEY), any(AuthenticatedUser.class), isNull(),
                eq("openid"), eq(OAuthConstants.TokenBindings.NONE), eq(true),
                eq(OAuthConstants.UserType.APPLICATION_USER))).thenReturn(applicationUserToken);
        TokenManagementDAO tokenManagementDAO = mock(TokenManagementDAO.class);
        when(tokenManagementDAO.getAllTimeAuthorizedClientIds(any(AuthenticatedUser.class)))
                .thenReturn(Collections.singleton(CONSUMER_KEY));

        OAuthConsumerAppDTO authorizedApp = new OAuthConsumerAppDTO();
        authorizedApp.setOauthConsumerKey(CONSUMER_KEY);
        PrivilegedCarbonContext.startTenantFlow();
        try (MockedStatic<OAuthTokenPersistenceFactory> persistenceFactory =
                     mockPersistenceFactory(accessTokenDAO, tokenManagementDAO);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class, Mockito.CALLS_REAL_METHODS);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class)) {

            setLoggedInUser();
            oAuth2Util.when(OAuth2Util::checkAccessTokenPartitioningEnabled).thenReturn(false);
            oAuthUtil.when(() -> OAuthUtil.buildConsumerAppDTO(any())).thenReturn(authorizedApp);
            OAuthAdminServiceImpl oAuthAdminService = spy(new OAuthAdminServiceImpl());
            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            oAuthAppDO.setOauthConsumerKey(CONSUMER_KEY);
            oAuthAppDO.setApplicationName("authorized-app");
            doReturn(oAuthAppDO).when(oAuthAdminService).getOAuthApp(eq(CONSUMER_KEY), anyString());

            OAuthConsumerAppDTO[] authorizedApps = oAuthAdminService.getAppsAuthorizedByUser();

            assertEquals(authorizedApps.length, 1, "The application with an active token should be listed.");
            assertEquals(authorizedApps[0].getOauthConsumerKey(), CONSUMER_KEY);
            verify(accessTokenDAO).getLatestAccessToken(eq(CONSUMER_KEY), any(AuthenticatedUser.class), isNull(),
                    eq("openid"), eq(OAuthConstants.TokenBindings.NONE), eq(true),
                    eq(OAuthConstants.UserType.APPLICATION));
        } finally {
            PrivilegedCarbonContext.endTenantFlow();
        }
    }

    @Test
    public void testRevokeAuthzForAppsByResourceOwnerRevokesLatestTokenOfEachUserType() throws Exception {

        // The resource owner holds a token of each user type for the same client and scope. Revoking the application
        // revokes the latest token of each user type and clears the cache entry of each user type.
        AccessTokenDO applicationToken = buildToken("application-token", OAuthConstants.UserType.APPLICATION);
        AccessTokenDO applicationUserToken = buildToken("application-user-token",
                OAuthConstants.UserType.APPLICATION_USER);
        AccessTokenDAO accessTokenDAO = mockAccessTokenDAO(applicationToken, applicationUserToken);
        when(accessTokenDAO.getLatestAccessToken(eq(CONSUMER_KEY), any(AuthenticatedUser.class), isNull(),
                eq("openid"), eq(OAuthConstants.TokenBindings.NONE), eq(true),
                eq(OAuthConstants.UserType.APPLICATION))).thenReturn(applicationToken);
        when(accessTokenDAO.getLatestAccessToken(eq(CONSUMER_KEY), any(AuthenticatedUser.class), isNull(),
                eq("openid"), eq(OAuthConstants.TokenBindings.NONE), eq(true),
                eq(OAuthConstants.UserType.APPLICATION_USER))).thenReturn(applicationUserToken);
        TokenManagementDAO tokenManagementDAO = mock(TokenManagementDAO.class);

        OAuthConsumerAppDTO authorizedApp = new OAuthConsumerAppDTO();
        authorizedApp.setApplicationName("authorized-app");
        authorizedApp.setOauthConsumerKey(CONSUMER_KEY);
        PrivilegedCarbonContext.startTenantFlow();
        try (MockedStatic<OAuthTokenPersistenceFactory> persistenceFactory =
                     mockPersistenceFactory(accessTokenDAO, tokenManagementDAO);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class, Mockito.CALLS_REAL_METHODS);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class)) {

            setLoggedInUser();
            oAuth2Util.when(OAuth2Util::checkAccessTokenPartitioningEnabled).thenReturn(false);
            OAuthAdminServiceImpl oAuthAdminService = spy(new OAuthAdminServiceImpl());
            doReturn(new OAuthConsumerAppDTO[]{authorizedApp}).when(oAuthAdminService).getAppsAuthorizedByUser();
            doNothing().when(oAuthAdminService).triggerPreRevokeListeners(any());
            doNothing().when(oAuthAdminService).triggerPostRevokeListeners(any(), any(), any());

            OAuthRevocationRequestDTO revokeRequestDTO = new OAuthRevocationRequestDTO();
            revokeRequestDTO.setApps(new String[]{"authorized-app"});
            oAuthAdminService.revokeAuthzForAppsByResourceOwner(revokeRequestDTO);

            verify(accessTokenDAO).revokeAccessTokens(new String[]{"application-token"});
            verify(accessTokenDAO).revokeAccessTokens(new String[]{"application-user-token"});
            for (String userType : new String[]{OAuthConstants.UserType.APPLICATION,
                    OAuthConstants.UserType.APPLICATION_USER}) {
                oAuthUtil.verify(() -> OAuthUtil.clearOAuthCacheWithUserType(CONSUMER_KEY,
                        applicationToken.getAuthzUser(), "openid", OAuthConstants.TokenBindings.NONE, userType));
            }
            // The latest token is not looked up without the user type.
            verify(accessTokenDAO, never()).getLatestAccessToken(any(), any(AuthenticatedUser.class), any(), any(),
                    any(), eq(true));
        } finally {
            PrivilegedCarbonContext.endTenantFlow();
        }
    }

    private void setLoggedInUser() {

        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(-1234);
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername("admin");
    }

    private AccessTokenDO buildToken(String accessToken, String userType) {

        AuthenticatedUser user = new AuthenticatedUser();
        user.setUserName("admin");
        user.setUserStoreDomain("PRIMARY");
        user.setTenantDomain("carbon.super");
        user.setAuthenticatedSubjectIdentifier("admin");
        AccessTokenDO accessTokenDO = new AccessTokenDO();
        accessTokenDO.setAccessToken(accessToken);
        accessTokenDO.setConsumerKey(CONSUMER_KEY);
        accessTokenDO.setScope(SCOPES);
        accessTokenDO.setAuthzUser(user);
        accessTokenDO.setTokenType(userType);
        return accessTokenDO;
    }

    private AccessTokenDAO mockAccessTokenDAO(AccessTokenDO... accessTokens) throws Exception {

        AccessTokenDAO accessTokenDAO = mock(AccessTokenDAO.class);
        when(accessTokenDAO.getAccessTokens(eq(CONSUMER_KEY), any(AuthenticatedUser.class), isNull(), eq(true)))
                .thenReturn(new HashSet<>(Arrays.asList(accessTokens)));
        return accessTokenDAO;
    }

    private MockedStatic<OAuthTokenPersistenceFactory> mockPersistenceFactory(AccessTokenDAO accessTokenDAO,
                                                                            TokenManagementDAO tokenManagementDAO) {

        OAuthTokenPersistenceFactory persistenceFactory = mock(OAuthTokenPersistenceFactory.class);
        when(persistenceFactory.getAccessTokenDAOImpl(CONSUMER_KEY)).thenReturn(accessTokenDAO);
        when(persistenceFactory.getTokenManagementDAO()).thenReturn(tokenManagementDAO);
        MockedStatic<OAuthTokenPersistenceFactory> mockedFactory = mockStatic(OAuthTokenPersistenceFactory.class);
        mockedFactory.when(OAuthTokenPersistenceFactory::getInstance).thenReturn(persistenceFactory);
        return mockedFactory;
    }
}
