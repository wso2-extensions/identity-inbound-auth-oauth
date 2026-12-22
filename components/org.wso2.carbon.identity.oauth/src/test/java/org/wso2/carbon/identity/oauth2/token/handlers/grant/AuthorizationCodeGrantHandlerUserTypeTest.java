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

import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.oauth.cache.OAuthCache;
import org.wso2.carbon.identity.oauth.cache.OAuthCacheKey;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth2.model.AuthzCodeDO;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.sql.Timestamp;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;

/**
 * Tests that an inactive authorization code clears the cache entries of the token issued for it.
 */
@WithCarbonHome
public class AuthorizationCodeGrantHandlerUserTypeTest {

    private static final String CLIENT_ID = "code-user-type-client-id";
    private static final String[] SCOPES = {"openid", "profile"};

    @Test
    public void testInactiveCodeClearsCachedToken() throws Exception {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class, Mockito.CALLS_REAL_METHODS);
             MockedStatic<OAuthCache> oAuthCache = mockStatic(OAuthCache.class)) {

            OAuthCache mockOAuthCache = mock(OAuthCache.class);
            oAuthCache.when(OAuthCache::getInstance).thenReturn(mockOAuthCache);
            oAuth2Util.when(OAuth2Util::isHashDisabled).thenReturn(true);
            AuthorizationCodeGrantHandler handler = new AuthorizationCodeGrantHandler();
            Field cacheEnabled = AbstractAuthorizationGrantHandler.class.getDeclaredField("cacheEnabled");
            cacheEnabled.setAccessible(true);
            cacheEnabled.set(handler, true);

            AuthenticatedUser user = new AuthenticatedUser();
            user.setUserId("code-user-id");
            user.setUserName("user");
            user.setTenantDomain("carbon.super");
            AuthzCodeDO authzCodeDO = new AuthzCodeDO(user, SCOPES, new Timestamp(System.currentTimeMillis()), 600L,
                    "https://localhost/callback", CLIENT_ID, "code", "code-id");
            authzCodeDO.setTokenBindingReference(OAuthConstants.TokenBindings.NONE);

            Method clearTokenCache = AuthorizationCodeGrantHandler.class.getDeclaredMethod("clearTokenCache",
                    AuthzCodeDO.class, String.class);
            clearTokenCache.setAccessible(true);
            clearTokenCache.invoke(handler, authzCodeDO, CLIENT_ID);

            // The token is cached against the 6 part key of the user type the handler issues. The key without the user
            // type is used for the tokens of any other user type.
            String key = CLIENT_ID + ":code-user-id:" + OAuth2Util.buildScopeString(SCOPES) + ":LOCAL:NONE:NONE";
            verify(mockOAuthCache).clearCacheEntry(new OAuthCacheKey(key), "carbon.super");
            verify(mockOAuthCache).clearCacheEntry(new OAuthCacheKey(key + ":" +
                    OAuthConstants.UserType.APPLICATION_USER), "carbon.super");
        }
    }
}
