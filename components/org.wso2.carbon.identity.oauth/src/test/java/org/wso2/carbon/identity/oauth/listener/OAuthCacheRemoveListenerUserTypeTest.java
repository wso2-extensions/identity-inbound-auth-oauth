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

package org.wso2.carbon.identity.oauth.listener;

import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.oauth.cache.CacheEntry;
import org.wso2.carbon.identity.oauth.cache.OAuthCache;
import org.wso2.carbon.identity.oauth.cache.OAuthCacheKey;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.util.Set;
import java.util.stream.Collectors;

import javax.cache.event.CacheEntryEvent;

import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;

/**
 * Tests that {@link OAuthCacheRemoveListener} clears the cache entry of the user type of the removed token.
 */
@WithCarbonHome
public class OAuthCacheRemoveListenerUserTypeTest {

    private static final String CONSUMER_KEY = "listener-user-type-client-id";
    private static final String USER_ID = "listener-user-type-user-id";
    private static final String IDP = "LOCAL";
    private static final String[] SCOPES = {"openid"};

    @Test
    @SuppressWarnings("unchecked")
    public void testEntryRemovedClearsEntryOfTokenUserType() throws Exception {

        AuthenticatedUser user = new AuthenticatedUser();
        user.setUserId(USER_ID);
        user.setUserName("user");
        user.setTenantDomain("carbon.super");
        user.setFederatedIdPName(IDP);
        AccessTokenDO accessTokenDO = new AccessTokenDO();
        accessTokenDO.setAccessToken("access-token");
        accessTokenDO.setConsumerKey(CONSUMER_KEY);
        accessTokenDO.setScope(SCOPES);
        accessTokenDO.setAuthzUser(user);
        accessTokenDO.setTokenType(OAuthConstants.UserType.APPLICATION_USER);

        CacheEntryEvent<OAuthCacheKey, CacheEntry> event = mock(CacheEntryEvent.class);
        when(event.getValue()).thenReturn(accessTokenDO);
        when(event.getKey()).thenReturn(new OAuthCacheKey("removed-cache-key"));

        OAuthCache mockOAuthCache = mock(OAuthCache.class);
        try (MockedStatic<OAuthCache> oAuthCache = mockStatic(OAuthCache.class)) {
            oAuthCache.when(OAuthCache::getInstance).thenReturn(mockOAuthCache);

            new OAuthCacheRemoveListener().entryRemoved(event);

            ArgumentCaptor<OAuthCacheKey> cacheKeyCaptor = ArgumentCaptor.forClass(OAuthCacheKey.class);
            verify(mockOAuthCache, atLeastOnce()).clearCacheEntry(cacheKeyCaptor.capture());
            verify(mockOAuthCache).clearCacheEntry(new OAuthCacheKey("access-token"), "carbon.super");
            Set<String> clearedKeys = cacheKeyCaptor.getAllValues().stream().map(OAuthCacheKey::getCacheKeyString)
                    .collect(Collectors.toSet());

            String scope = OAuth2Util.buildScopeString(SCOPES);
            assertTrue(clearedKeys.contains(OAuth2Util.buildCacheKeyStringForTokenWithUserIdAndUserType(
                    CONSUMER_KEY, scope, USER_ID, IDP, OAuthConstants.UserType.APPLICATION_USER)),
                    "The cache entry of the user type of the removed token should be cleared.");
            assertFalse(clearedKeys.contains(OAuth2Util.buildCacheKeyStringForTokenWithUserIdAndUserType(
                    CONSUMER_KEY, scope, USER_ID, IDP, OAuthConstants.UserType.APPLICATION)),
                    "The cache entry of another user type should not be cleared.");
        }
    }
}
