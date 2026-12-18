/*
 * Copyright (c) 2013-2026, WSO2 LLC. (http://www.wso2.com).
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

package org.wso2.carbon.identity.oauth2.model;

import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.oauth2.token.bindings.TokenBinding;

import java.sql.Timestamp;
import java.util.Properties;

/**
 * Results holder for refresh token validation query.
 */
public class RefreshTokenValidationDataDO {

    private String refreshToken;
    private String tokenId;

    private String accessToken;

    private AuthenticatedUser authorizedUser;

    private String[] scope;

    private String refreshTokenState;

    private String grantType;

    private Timestamp issuedTime;

    private long validityPeriodInMillis;

    private String tokenBindingReference;

    private TokenBinding tokenBinding;

    private Timestamp accessTokenIssuedTime;

    private long accessTokenValidityInMillis;
    // User type (Ex: APPLICATION, APPLICATION_USER) of the access token that is being refreshed.
    private String userType;

    private AccessTokenExtendedAttributes accessTokenExtendedAttributes;

    private boolean isConsented;
    private boolean isWithNotPersistedAT;
    private String authorizedOrganizationId;

    private Properties properties = new Properties();

    public String getAccessToken() {
        return accessToken;
    }

    public void setAccessToken(String accessToken) {
        this.accessToken = accessToken;
    }

    public AuthenticatedUser getAuthorizedUser() {
        return authorizedUser;
    }

    public void setAuthorizedUser(AuthenticatedUser authorizedUser) {
        this.authorizedUser = authorizedUser;
    }

    public String[] getScope() {
        return scope;
    }

    public void setScope(String[] scope) {
        this.scope = scope;
    }

    public String getRefreshTokenState() {
        return refreshTokenState;
    }

    public void setRefreshTokenState(String refreshTokenState) {
        this.refreshTokenState = refreshTokenState;
    }

    public long getValidityPeriodInMillis() {
        return validityPeriodInMillis;
    }

    public void setValidityPeriodInMillis(long validityPeriod) {
        this.validityPeriodInMillis = validityPeriod;
    }

    public Timestamp getIssuedTime() {
        return issuedTime;
    }

    public void setIssuedTime(Timestamp issuedTime) {
        this.issuedTime = issuedTime;
    }

    public String getTokenId() {
        return tokenId;
    }

    public void setTokenId(String tokenId) {
        this.tokenId = tokenId;
    }

    public String getGrantType() {
        return grantType;
    }

    public void setGrantType(String grantType) {
        this.grantType = grantType;
    }

    public String getTokenBindingReference() {

        return tokenBindingReference;
    }

    public void setTokenBindingReference(String tokenBindingReference) {

        this.tokenBindingReference = tokenBindingReference;
    }

    public TokenBinding getTokenBinding() {

        return tokenBinding;
    }

    public void setTokenBinding(TokenBinding tokenBinding) {

        this.tokenBinding = tokenBinding;
    }

    public Timestamp getAccessTokenIssuedTime() {
        return accessTokenIssuedTime;
    }

    public void setAccessTokenIssuedTime(Timestamp accessTokenIssuedTime) {
        this.accessTokenIssuedTime = accessTokenIssuedTime;
    }

    public long getAccessTokenValidityInMillis() {
        return accessTokenValidityInMillis;
    }

    public void setAccessTokenValidityInMillis(long accessTokenValidityInMillis) {
        this.accessTokenValidityInMillis = accessTokenValidityInMillis;
    }

    public AccessTokenExtendedAttributes getAccessTokenExtendedAttributes() {

        return accessTokenExtendedAttributes;
    }

    public void setAccessTokenExtendedAttributes(
            AccessTokenExtendedAttributes accessTokenExtendedAttributes) {

        this.accessTokenExtendedAttributes = accessTokenExtendedAttributes;
    }

    public boolean isConsented() {

        return isConsented;
    }

    public void setConsented(boolean consented) {

        isConsented = consented;
    }

    public String getRefreshToken() {

        return refreshToken;
    }

    public void setRefreshToken(String refreshToken) {

        this.refreshToken = refreshToken;
    }

    public Properties getProperties() {

        return properties;
    }

    public void addProperty(Object propName, Object propValue) {

        properties.put(propName, propValue);
    }

    public Object getProperty(Object propName) {

        return properties.get(propName);
    }

    /**
     * Get the user type of the access token that is being refreshed.
     *
     * @return User type (Ex: APPLICATION, APPLICATION_USER), or null if it is not known.
     */
    public String getUserType() {

        return userType;
    }

    /**
     * Set the user type of the access token that is being refreshed.
     *
     * @param userType User type (Ex: APPLICATION, APPLICATION_USER).
     */
    public void setUserType(String userType) {

        this.userType = userType;
    }

    public boolean isWithNotPersistedAT() {

        return isWithNotPersistedAT;
    }

    public void setWithNotPersistedAT(boolean withNotPersistedAT) {

        isWithNotPersistedAT = withNotPersistedAT;
    }

    public String getAuthorizedOrganizationId() {

        return authorizedOrganizationId;
    }

    public void setAuthorizedOrganizationId(String authorizedOrganizationId) {

        this.authorizedOrganizationId = authorizedOrganizationId;
    }
}
