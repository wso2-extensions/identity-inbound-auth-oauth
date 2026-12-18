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

package org.wso2.carbon.identity.oauth2.token.handlers.grant.custom;

import org.wso2.carbon.identity.oauth2.token.handlers.grant.AbstractAuthorizationGrantHandler;

/**
 * Grant handler of another package that issues tokens of a custom user type, by overriding the protected
 * getTokenType().
 */
public class CustomUserTypeGrantHandler extends AbstractAuthorizationGrantHandler {

    public static final String CUSTOM_USER_TYPE = "CUSTOM_USER_TYPE";

    @Override
    protected String getTokenType() {

        return CUSTOM_USER_TYPE;
    }
}
