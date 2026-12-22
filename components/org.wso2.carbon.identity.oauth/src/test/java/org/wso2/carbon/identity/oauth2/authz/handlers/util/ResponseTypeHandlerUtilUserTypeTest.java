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

package org.wso2.carbon.identity.oauth2.authz.handlers.util;

import org.testng.annotations.Test;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.oauth.cache.OAuthCacheKey;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.lang.reflect.Method;

import static org.testng.Assert.assertEquals;

/**
 * Tests the user type of the cache key of the tokens issued through response types.
 */
@WithCarbonHome
public class ResponseTypeHandlerUtilUserTypeTest {

    @Test
    public void testTokensOfResponseTypesAreCachedAgainstApplicationUserKey() throws Exception {

        // The tokens issued through response types are of the APPLICATION_USER user type, hence the cache key
        // includes it, separating them from the APPLICATION tokens of the same client, user and scope.
        Method getOAuthCacheKey = ResponseTypeHandlerUtil.class.getDeclaredMethod("getOAuthCacheKey", String.class,
                String.class, String.class, String.class);
        getOAuthCacheKey.setAccessible(true);
        OAuthCacheKey cacheKey = (OAuthCacheKey) getOAuthCacheKey.invoke(null, "client-id", "openid", "user-id",
                "LOCAL");

        assertEquals(cacheKey.getCacheKeyString(), OAuth2Util.buildCacheKeyStringForTokenWithUserIdAndUserType(
                "client-id", "openid", "user-id", "LOCAL", OAuthConstants.UserType.APPLICATION_USER));
        assertEquals(cacheKey.getCacheKeyString(), "client-id:user-id:openid:LOCAL:"
                + OAuthConstants.UserType.APPLICATION_USER);
    }
}
