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

package org.wso2.carbon.identity.oauth2.token.handlers.grant;

import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.oauth.cache.OAuthCache;
import org.wso2.carbon.identity.oauth.cache.OAuthCacheKey;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.model.RefreshTokenValidationDataDO;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.lang.reflect.Field;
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
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.testng.Assert.assertEquals;

/**
 * Tests that the refresh grant clears the cache entry of the user type of the access token being refreshed.
 */
@WithCarbonHome
public class RefreshGrantHandlerUserTypeTest {

    private static final String CLIENT_ID = "refresh-user-type-client-id";
    private static final String USER_ID = "refresh-user-type-user-id";
    private static final String TENANT_DOMAIN = "carbon.super";
    private static final String CUSTOM_USER_TYPE = "CUSTOM_USER_TYPE";
    private static final String[] SCOPES = {"scope1", "scope2"};

    @DataProvider(name = "inactiveRefreshTokenUserTypeProvider")
    public Object[][] inactiveRefreshTokenUserTypeProvider() {

        return new Object[][]{
                {OAuthConstants.UserType.APPLICATION_USER,
                        Collections.singletonList(OAuthConstants.UserType.APPLICATION_USER)},
                {CUSTOM_USER_TYPE, Collections.singletonList(CUSTOM_USER_TYPE)},
                // The entries of all the known user types are cleared if the user type is not known.
                {null, Arrays.asList(OAuthConstants.UserType.APPLICATION, OAuthConstants.UserType.APPLICATION_USER,
                        CUSTOM_USER_TYPE)}
        };
    }

    @Test(dataProvider = "inactiveRefreshTokenUserTypeProvider")
    public void testInactiveRefreshTokenClearsCacheEntryOfItsUserType(String userType,
                                                                      List<String> clearedUserTypes)
            throws Exception {

        OAuthCache mockOAuthCache = mock(OAuthCache.class);
        try (MockedStatic<OAuthCache> oAuthCache = mockStatic(OAuthCache.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class, Mockito.CALLS_REAL_METHODS)) {

            oAuthCache.when(OAuthCache::getInstance).thenReturn(mockOAuthCache);
            oAuth2Util.when(OAuth2Util::isHashDisabled).thenReturn(true);
            oAuth2Util.when(OAuth2Util::getTokenUserTypes).thenReturn(new HashSet<>(Arrays.asList(
                    OAuthConstants.UserType.APPLICATION, OAuthConstants.UserType.APPLICATION_USER,
                    CUSTOM_USER_TYPE)));

            RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
            Field cacheEnabled = AbstractAuthorizationGrantHandler.class.getDeclaredField("cacheEnabled");
            cacheEnabled.setAccessible(true);
            cacheEnabled.set(refreshGrantHandler, true);

            AuthenticatedUser authenticatedUser = new AuthenticatedUser();
            authenticatedUser.setUserId(USER_ID);
            authenticatedUser.setUserName("user");
            authenticatedUser.setTenantDomain(TENANT_DOMAIN);
            RefreshTokenValidationDataDO validationBean = new RefreshTokenValidationDataDO();
            validationBean.setAuthorizedUser(authenticatedUser);
            validationBean.setScope(SCOPES);
            validationBean.setAccessToken("old-access-token");
            validationBean.setTokenBindingReference(OAuthConstants.TokenBindings.NONE);
            validationBean.setUserType(userType);
            OAuth2AccessTokenReqDTO tokenReqDTO = new OAuth2AccessTokenReqDTO();
            tokenReqDTO.setClientId(CLIENT_ID);

            Method removeIfCached = RefreshGrantHandler.class.getDeclaredMethod("removeIfCached",
                    OAuth2AccessTokenReqDTO.class, RefreshTokenValidationDataDO.class);
            removeIfCached.setAccessible(true);
            removeIfCached.invoke(refreshGrantHandler, tokenReqDTO, validationBean);

            // The 6 part keys the access token can be cached against, and the access token entry are cleared.
            String key = CLIENT_ID + ":" + USER_ID + ":" + OAuth2Util.buildScopeString(SCOPES) + ":LOCAL:NONE:NONE";
            Set<String> expectedKeys = new HashSet<>(Arrays.asList(key, "old-access-token"));
            clearedUserTypes.forEach(clearedUserType -> expectedKeys.add(key + ":" + clearedUserType));
            ArgumentCaptor<OAuthCacheKey> cacheKeyCaptor = ArgumentCaptor.forClass(OAuthCacheKey.class);
            verify(mockOAuthCache, atLeastOnce()).clearCacheEntry(cacheKeyCaptor.capture(), eq(TENANT_DOMAIN));
            assertEquals(cacheKeyCaptor.getAllValues().stream().map(OAuthCacheKey::getCacheKeyString)
                    .collect(Collectors.toSet()), expectedKeys);
        }
    }

    @DataProvider(name = "oldTokenUserTypeProvider")
    public Object[][] oldTokenUserTypeProvider() {

        return new Object[][]{
                {OAuthConstants.UserType.APPLICATION_USER,
                        Collections.singletonList(OAuthConstants.UserType.APPLICATION_USER)},
                {OAuthConstants.UserType.APPLICATION, Collections.singletonList(OAuthConstants.UserType.APPLICATION)},
                // A user type decided by a grant handler per token request.
                {CUSTOM_USER_TYPE, Collections.singletonList(CUSTOM_USER_TYPE)},
                // Not one of the known user types: the entry without the user type is cleared.
                {"UNKNOWN_USER_TYPE", Collections.emptyList()},
                // Not known, for example a refresh token that is not persisted: all the known user types are cleared.
                {null, Arrays.asList(OAuthConstants.UserType.APPLICATION, OAuthConstants.UserType.APPLICATION_USER,
                        CUSTOM_USER_TYPE)}
        };
    }

    @Test(dataProvider = "oldTokenUserTypeProvider")
    public void testRefreshClearsCacheEntryOfOldTokenUserType(String oldTokenUserType,
                                                             List<String> clearedUserTypes) throws Exception {

        OAuthCache mockOAuthCache = mock(OAuthCache.class);
        try (MockedStatic<OAuthCache> oAuthCache = mockStatic(OAuthCache.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class, Mockito.CALLS_REAL_METHODS)) {

            oAuthCache.when(OAuthCache::getInstance).thenReturn(mockOAuthCache);
            oAuth2Util.when(OAuth2Util::isHashDisabled).thenReturn(true);
            oAuth2Util.when(OAuth2Util::isTokenPersistenceEnabled).thenReturn(false);
            oAuth2Util.when(OAuth2Util::getTokenUserTypes).thenReturn(new HashSet<>(Arrays.asList(
                    OAuthConstants.UserType.APPLICATION, OAuthConstants.UserType.APPLICATION_USER,
                    CUSTOM_USER_TYPE)));
            oAuth2Util.when(() -> OAuth2Util.addTokenDOtoCache(any(AccessTokenDO.class)))
                    .thenAnswer(invocation -> null);

            RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
            Field cacheEnabled = AbstractAuthorizationGrantHandler.class.getDeclaredField("cacheEnabled");
            cacheEnabled.setAccessible(true);
            cacheEnabled.set(refreshGrantHandler, true);

            AuthenticatedUser authenticatedUser = new AuthenticatedUser();
            authenticatedUser.setUserId(USER_ID);
            authenticatedUser.setUserName("user");
            authenticatedUser.setTenantDomain(TENANT_DOMAIN);

            OAuth2AccessTokenReqDTO tokenReqDTO = new OAuth2AccessTokenReqDTO();
            tokenReqDTO.setClientId(CLIENT_ID);
            OAuthTokenReqMessageContext tokReqMsgCtx = new OAuthTokenReqMessageContext(tokenReqDTO);
            tokReqMsgCtx.setAuthorizedUser(authenticatedUser);
            tokReqMsgCtx.setScope(SCOPES);

            AccessTokenDO accessTokenBean = new AccessTokenDO();
            accessTokenBean.setAuthzUser(authenticatedUser);
            accessTokenBean.setTokenType(oldTokenUserType);

            RefreshTokenValidationDataDO oldAccessToken = new RefreshTokenValidationDataDO();
            oldAccessToken.setAuthorizedUser(authenticatedUser);
            oldAccessToken.setTokenBindingReference(OAuthConstants.TokenBindings.NONE);
            oldAccessToken.setUserType(oldTokenUserType);

            Method updateCacheIfEnabled = RefreshGrantHandler.class.getDeclaredMethod("updateCacheIfEnabled",
                    OAuthTokenReqMessageContext.class, AccessTokenDO.class, String.class,
                    RefreshTokenValidationDataDO.class);
            updateCacheIfEnabled.setAccessible(true);
            updateCacheIfEnabled.invoke(refreshGrantHandler, tokReqMsgCtx, accessTokenBean, CLIENT_ID,
                    oldAccessToken);

            ArgumentCaptor<OAuthCacheKey> cacheKeyCaptor = ArgumentCaptor.forClass(OAuthCacheKey.class);
            verify(mockOAuthCache, atLeastOnce()).clearCacheEntry(cacheKeyCaptor.capture(), anyString());
            Set<String> clearedKeys = cacheKeyCaptor.getAllValues().stream().map(OAuthCacheKey::getCacheKeyString)
                    .collect(Collectors.toSet());

            String scope = OAuth2Util.buildScopeString(SCOPES);
            Set<String> expectedKeys = new HashSet<>();
            expectedKeys.add(OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(CLIENT_ID, scope, USER_ID, null,
                    OAuthConstants.TokenBindings.NONE, OAuthConstants.AuthorizedOrganization.NONE));
            for (String userType : clearedUserTypes) {
                expectedKeys.add(OAuth2Util.buildCacheKeyStringForTokenWithUserIdOrgId(CLIENT_ID, scope, USER_ID,
                        null, OAuthConstants.TokenBindings.NONE, OAuthConstants.AuthorizedOrganization.NONE,
                        userType));
            }
            assertEquals(clearedKeys, expectedKeys, "Unexpected cache entries cleared for the old access token.");
        }
    }
}
