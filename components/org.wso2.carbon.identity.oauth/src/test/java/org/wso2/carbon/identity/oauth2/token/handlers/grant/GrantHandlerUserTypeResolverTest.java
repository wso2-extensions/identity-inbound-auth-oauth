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

import org.testng.annotations.Test;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth2.token.handlers.grant.custom.CustomUserTypeGrantHandler;
import org.wso2.carbon.identity.oauth2.token.handlers.grant.custom.FailingUserTypeGrantHandler;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.mockito.Mockito.mock;
import static org.testng.Assert.assertEquals;

/**
 * Tests for {@link GrantHandlerUserTypeResolver}.
 */
@WithCarbonHome
public class GrantHandlerUserTypeResolverTest {

    @Test
    public void testGetTokenUserTypes() {

        Set<String> userTypes = GrantHandlerUserTypeResolver.getTokenUserTypes(Arrays.asList(
                new CustomUserTypeGrantHandler(), new FailingUserTypeGrantHandler(),
                mock(AuthorizationGrantHandler.class)));

        // The custom user type of a grant handler of another package is resolved through its protected
        // getTokenType(). Grant handlers that do not extend AbstractAuthorizationGrantHandler, or whose user type
        // cannot be resolved, are skipped.
        assertEquals(userTypes, new HashSet<>(Arrays.asList(OAuthConstants.UserType.APPLICATION,
                OAuthConstants.UserType.APPLICATION_USER, CustomUserTypeGrantHandler.CUSTOM_USER_TYPE)));
    }

    @Test
    public void testGetTokenUserTypesWithoutGrantHandlers() {

        Set<String> expected = new HashSet<>(Arrays.asList(OAuthConstants.UserType.APPLICATION,
                OAuthConstants.UserType.APPLICATION_USER));
        assertEquals(GrantHandlerUserTypeResolver.getTokenUserTypes(Collections.emptyList()), expected);
    }
}
