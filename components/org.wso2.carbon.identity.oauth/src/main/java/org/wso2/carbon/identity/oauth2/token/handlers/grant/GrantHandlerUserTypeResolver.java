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

import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Resolves the user types (for example APPLICATION and APPLICATION_USER) of the tokens issued by grant handlers.
 * It is in the package of {@link AbstractAuthorizationGrantHandler} to read the protected
 * {@link AbstractAuthorizationGrantHandler#getTokenType()} of the configured grant handlers.
 */
public final class GrantHandlerUserTypeResolver {

    private static final Log log = LogFactory.getLog(GrantHandlerUserTypeResolver.class);

    private GrantHandlerUserTypeResolver() {

    }

    /**
     * Get the user types of the tokens issued by the given grant handlers. The user types issued by the product,
     * APPLICATION and APPLICATION_USER, are always included. Grant handlers that do not extend
     * {@link AbstractAuthorizationGrantHandler}, or whose user type cannot be read, are skipped. A grant handler can
     * also decide the user type per token request, through the getTokenType(OAuthTokenReqMessageContext) method of
     * {@link AbstractAuthorizationGrantHandler}. Such user types can be configured under the TokenUserTypes element.
     *
     * @param grantHandlers Grant handlers.
     * @return User types of the tokens issued by the grant handlers.
     */
    public static Set<String> getTokenUserTypes(Collection<AuthorizationGrantHandler> grantHandlers) {

        Set<String> userTypes = new LinkedHashSet<>();
        userTypes.add(OAuthConstants.UserType.APPLICATION);
        userTypes.add(OAuthConstants.UserType.APPLICATION_USER);
        for (AuthorizationGrantHandler grantHandler : grantHandlers) {
            if (!(grantHandler instanceof AbstractAuthorizationGrantHandler)) {
                continue;
            }
            try {
                String userType = ((AbstractAuthorizationGrantHandler) grantHandler).getTokenType();
                if (StringUtils.isNotBlank(userType)) {
                    userTypes.add(userType);
                }
            } catch (IdentityOAuth2Exception | RuntimeException e) {
                log.warn("Could not resolve the token user type of the grant handler: " +
                        grantHandler.getClass().getName() + ". The tokens it issues are cached without the user " +
                        "type, unless the user type is configured.", e);
            }
        }
        return Collections.unmodifiableSet(userTypes);
    }
}
