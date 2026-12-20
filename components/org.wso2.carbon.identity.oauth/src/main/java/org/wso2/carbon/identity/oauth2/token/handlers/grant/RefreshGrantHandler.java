/*
 * Copyright (c) 2013-2026, Choreo Labs LLC. (https://choreolabs.com).
 *
 * Choreo Labs licenses this file to you under the Apache License,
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

import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.lang.ArrayUtils;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.apache.oltu.oauth2.common.exception.OAuthSystemException;
import org.wso2.carbon.identity.application.authentication.framework.context.SessionContext;
import org.wso2.carbon.identity.application.authentication.framework.exception.FrameworkException;
import org.wso2.carbon.identity.application.authentication.framework.exception.UserIdNotFoundException;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils;
import org.wso2.carbon.identity.base.IdentityConstants;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.handler.event.account.lock.exception.AccountLockServiceException;
import org.wso2.carbon.identity.handler.event.account.lock.service.AccountLockService;
import org.wso2.carbon.identity.oauth.OAuthUtil;
import org.wso2.carbon.identity.oauth.cache.OAuthCache;
import org.wso2.carbon.identity.oauth.cache.OAuthCacheKey;
import org.wso2.carbon.identity.oauth.common.OAuth2ErrorCodes;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.common.exception.InvalidOAuthClientException;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth.tokenprocessor.RefreshTokenGrantProcessor;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.OAuth2Constants;
import org.wso2.carbon.identity.oauth2.ResponseHeader;
import org.wso2.carbon.identity.oauth2.dao.OAuthTokenPersistenceFactory;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenRespDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuthRevocationRequestDTO;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.model.RefreshTokenValidationDataDO;
import org.wso2.carbon.identity.oauth2.token.AccessTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.token.OauthTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.bindings.TokenBinder;
import org.wso2.carbon.identity.oauth2.token.bindings.TokenBinding;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.identity.user.profile.mgt.association.federation.FederatedAssociationManager;
import org.wso2.carbon.identity.user.profile.mgt.association.federation.exception.FederatedAssociationManagerException;
import org.wso2.carbon.user.core.UserCoreConstants;
import org.wso2.carbon.user.core.util.UserCoreUtil;

import java.sql.Timestamp;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.wso2.carbon.identity.application.authentication.framework.util.FrameworkErrorConstants.ErrorMessages.
        ERROR_WHILE_CHECKING_ACCOUNT_LOCK_STATUS;
import static org.wso2.carbon.identity.application.authentication.framework.util.FrameworkErrorConstants.ErrorMessages.
        ERROR_WHILE_GETTING_USERNAME_ASSOCIATED_WITH_IDP;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.REQUEST_BINDING_TYPE;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.TokenBindings.NONE;
import static org.wso2.carbon.identity.oauth2.util.OAuth2Util.buildCacheKeyStringForTokenWithUserId;

/**
 * Grant Type handler for Grant Type refresh_token which is used to get a new access token.
 */
public class RefreshGrantHandler extends AbstractAuthorizationGrantHandler {

    public static final String PREV_ACCESS_TOKEN = "previousAccessToken";
    public static final int LAST_ACCESS_TOKEN_RETRIEVAL_LIMIT = 10;
    public static final int ALLOWED_MINIMUM_VALIDITY_PERIOD = 1000;
    public static final String DEACTIVATED_ACCESS_TOKEN = "DeactivatedAccessToken";
    private static final Log log = LogFactory.getLog(RefreshGrantHandler.class);
    private boolean isHashDisabled = OAuth2Util.isHashDisabled();
    private static final String ACCOUNT_LOCK_ERROR_MESSAGE = "Account is locked for user %s in tenant %s. Cannot" +
            " login until the account is unlocked.";
    private static final String REFRESH_TOKEN_IN_USE_ERROR_MESSAGE = "The refresh token is being used by another " +
            "request.";
    private static final String REFRESH_TOKEN_NOT_ACTIVE_ERROR_MESSAGE = "Refresh token is not active.";

    @Override
    public boolean validateGrant(OAuthTokenReqMessageContext tokReqMsgCtx)
            throws IdentityOAuth2Exception {

        super.validateGrant(tokReqMsgCtx);
        OAuth2AccessTokenReqDTO tokenReq = tokReqMsgCtx.getOauth2AccessTokenReqDTO();
        RefreshTokenValidationDataDO validationBean = getRefreshTokenGrantProcessor()
                .validateRefreshToken(tokReqMsgCtx);
        validateRefreshTokenInRequest(tokenReq, validationBean);

        TokenBinding tokenBinding = null;
        if (StringUtils.isNotBlank(validationBean.getTokenBindingReference()) && !NONE
                .equals(validationBean.getTokenBindingReference())) {
            Optional<TokenBinding> tokenBindingOptional = OAuthTokenPersistenceFactory.getInstance()
                    .getTokenBindingMgtDAO()
                    .getTokenBinding(validationBean.getTokenId());
            if (tokenBindingOptional.isPresent()) {
                tokenBinding = tokenBindingOptional.get();
                tokReqMsgCtx.setTokenBinding(tokenBinding);
            }
        }

        validateTokenBindingReference(tokenReq, validationBean, tokenBinding);
        validateAuthenticatedUser(validationBean, tokReqMsgCtx);

        if (log.isDebugEnabled()) {
            log.debug("Refresh token validation successful for Client id : " + tokenReq.getClientId() +
                    ", Authorized User : " + validationBean.getAuthorizedUser() +
                    ", Token Scope : " + OAuth2Util.buildScopeString(validationBean.getScope()));
        }
        setPropertiesForTokenGeneration(tokReqMsgCtx, validationBean);
        return true;
    }

    @Override
    public OAuth2AccessTokenRespDTO issue(OAuthTokenReqMessageContext tokReqMsgCtx)
            throws IdentityOAuth2Exception {

        OAuth2AccessTokenReqDTO tokenReq = tokReqMsgCtx.getOauth2AccessTokenReqDTO();
        // An active or expired token will be returned. Since we do the validation for active or expired token in
        // validateGrant() no need to do it here again also no need to read it from DB again. Simply get it from
        // context property.
        RefreshTokenValidationDataDO validationBean = (RefreshTokenValidationDataDO) tokReqMsgCtx
                .getProperty(PREV_ACCESS_TOKEN);

        if (isRefreshTokenExpired(validationBean)) {
            return handleError(OAuth2ErrorCodes.INVALID_GRANT, "Refresh token is expired.", tokenReq);
        }

        AccessTokenDO accessTokenBean;
        try {
            accessTokenBean = getRefreshTokenGrantProcessor()
                    .createAccessTokenBean(tokReqMsgCtx, tokenReq, validationBean, getTokenType());
        } catch (IllegalArgumentException e) {
            if (OAuth2Util.ACCESS_TOKEN_IS_NOT_ACTIVE_ERROR_MESSAGE.equals(e.getMessage())) {
                // The access token issued with this refresh token was replaced by a concurrent refresh grant request.
                if (log.isDebugEnabled()) {
                    log.debug("Access token issued with the refresh token is not active anymore. Client ID : " +
                            tokenReq.getClientId());
                }
                return handleError(OAuth2ErrorCodes.INVALID_GRANT, REFRESH_TOKEN_NOT_ACTIVE_ERROR_MESSAGE, tokenReq);
            }
            throw e;
        }

        // Only one request per refresh token can build and persist new tokens at a time.
        String userStoreDomain = getUserStoreDomain(tokReqMsgCtx.getAuthorizedUser());
        if (!getRefreshTokenGrantProcessor().lockRefreshToken(tokReqMsgCtx, validationBean, userStoreDomain)) {
            return handleError(OAuth2ErrorCodes.INVALID_GRANT, REFRESH_TOKEN_IN_USE_ERROR_MESSAGE, tokenReq);
        }
        boolean isNewTokenPersisted = false;
        try {
            // sets accessToken, refreshToken and validity data
            setTokenData(accessTokenBean, tokReqMsgCtx, validationBean, tokenReq, accessTokenBean.getIssuedTime());
            persistNewToken(tokReqMsgCtx, accessTokenBean, tokenReq.getClientId());
            isNewTokenPersisted = true;
        } finally {
            if (!isNewTokenPersisted) {
                getRefreshTokenGrantProcessor().unlockRefreshToken(tokReqMsgCtx, validationBean, userStoreDomain);
            }
        }
        if (log.isDebugEnabled()) {
            log.debug("Persisted an access token for the refresh token, " +
                    "Client ID : " + tokenReq.getClientId() +
                    ", Authorized user : " + tokReqMsgCtx.getAuthorizedUser() +
                    ", Timestamp : " + accessTokenBean.getIssuedTime() +
                    ", Validity period (s) : " + accessTokenBean.getValidityPeriod() +
                    ", Scope : " + OAuth2Util.buildScopeString(tokReqMsgCtx.getScope()) +
                    ", Token State : " + OAuthConstants.TokenStates.TOKEN_STATE_ACTIVE +
                    " and User Type : " + getTokenType());
        }

        setTokenDataToMessageContext(tokReqMsgCtx, accessTokenBean);
        getRefreshTokenGrantProcessor().addUserAttributesToCache(accessTokenBean, tokReqMsgCtx);
        return buildTokenResponse(tokReqMsgCtx, accessTokenBean);
    }

    @Override
    public boolean validateScope(OAuthTokenReqMessageContext tokReqMsgCtx)
            throws IdentityOAuth2Exception {

        if (!super.validateScope(tokReqMsgCtx)) {
            return false;
        }

        /*
          The requested scope MUST NOT include any scope
          not originally granted by the resource owner, and if omitted is
          treated as equal to the scope originally granted by the
          resource owner
         */
        String[] requestedScopes = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getScope();
        String[] grantedScopes = tokReqMsgCtx.getScope();
        String[] grantedInternalScopes = tokReqMsgCtx.getAuthorizedInternalScopes();
        if (ArrayUtils.isNotEmpty(requestedScopes)) {
            if (ArrayUtils.isEmpty(grantedScopes) && ArrayUtils.isEmpty(grantedInternalScopes)) {
                return false;
            }
            List<String> grantedScopeList = Stream
                    .concat(Arrays.stream(grantedScopes), Arrays.stream(grantedInternalScopes))
                    .collect(Collectors.toList());
            for (String scope : requestedScopes) {
                if (!grantedScopeList.contains(scope)) {
                    if (log.isDebugEnabled()) {
                        log.debug("scope: " + scope + "is not granted for this refresh token");
                    }
                    return false;
                }
            }
            tokReqMsgCtx.setScope(requestedScopes);
        }
        return true;
    }

    private void setPropertiesForTokenGeneration(OAuthTokenReqMessageContext tokReqMsgCtx,
                                                 RefreshTokenValidationDataDO validationBean)
            throws IdentityOAuth2Exception {

        tokReqMsgCtx.setAuthorizedUser(validationBean.getAuthorizedUser());
        tokReqMsgCtx.setScope(validationBean.getScope());
        // Store the old access token as a OAuthTokenReqMessageContext property, this is already
        // a preprocessed token.
        tokReqMsgCtx.addProperty(PREV_ACCESS_TOKEN, validationBean);
    }

    private boolean validateRefreshTokenInRequest(OAuth2AccessTokenReqDTO tokenReq,
                                                  RefreshTokenValidationDataDO validationBean)
            throws IdentityOAuth2Exception {

        validateRefreshTokenStatus(validationBean, tokenReq.getClientId());
        if (getRefreshTokenGrantProcessor().isLatestRefreshToken(tokenReq,
                validationBean, getUserStoreDomain(validationBean.getAuthorizedUser()))) {
            return true;
        } else {
            removeIfCached(tokenReq, validationBean);
            throw new IdentityOAuth2Exception("Invalid refresh token value in the request");
        }
    }

    private void removeIfCached(OAuth2AccessTokenReqDTO tokenReq, RefreshTokenValidationDataDO validationBean)
            throws IdentityOAuth2Exception {

        if (cacheEnabled) {
            String userId;
            try {
                userId = validationBean.getAuthorizedUser().getUserId();
            } catch (UserIdNotFoundException e) {
                throw new IdentityOAuth2Exception("User id not found for user:"
                        + validationBean.getAuthorizedUser().getLoggableUserId(), e);
            }
            clearCache(tokenReq.getClientId(), userId,
                    validationBean.getScope(), validationBean.getAccessToken(),
                    validationBean.getAuthorizedUser().getFederatedIdPName(),
                    validationBean.getTokenBindingReference(), validationBean.getAuthorizedUser().getTenantDomain());
        }
    }

    private boolean validateRefreshTokenStatus(RefreshTokenValidationDataDO validationBean, String clientId)
            throws IdentityOAuth2Exception {

        String tokenState = validationBean.getRefreshTokenState();
        if (tokenState != null && !OAuthConstants.TokenStates.TOKEN_STATE_ACTIVE.equals(tokenState) &&
                !OAuthConstants.TokenStates.TOKEN_STATE_EXPIRED.equals(tokenState)) {
            if (log.isDebugEnabled()) {
                log.debug("Refresh Token state is " + tokenState + " for client: " + clientId + ". Expected 'Active' " +
                        "or 'EXPIRED'");
            }
            throw new IdentityOAuth2Exception("Invalid refresh token state");
        }
        return true;
    }

    private boolean validateAuthenticatedUser(RefreshTokenValidationDataDO validationBean,
                                              OAuthTokenReqMessageContext oAuthTokenReqMessageContext)
            throws IdentityOAuth2Exception {

        if (!OAuthServerConfiguration.getInstance().isValidateAuthenticatedUserForRefreshGrantEnabled()) {
            return true;
        }

        AuthenticatedUser authenticatedUser = validationBean.getAuthorizedUser();
        if (authenticatedUser != null) {
            String username = null;
            String tenantDomain = null;

            if (authenticatedUser.isFederatedUser()) {
                try {
                    FederatedAssociationManager federatedAssociationManager =
                            FrameworkUtils.getFederatedAssociationManager();
                    OAuthAppDO oAuthAppDO =
                            (OAuthAppDO) oAuthTokenReqMessageContext.getProperty(AccessTokenIssuer.OAUTH_APP_DO);
                    String oAuthAppTenantDomain = OAuth2Util.getTenantDomainOfOauthApp(oAuthAppDO);
                    String associatedLocalUsername =
                            federatedAssociationManager.getUserForFederatedAssociation(oAuthAppTenantDomain,
                                    authenticatedUser.getFederatedIdPName(),
                                    authenticatedUser.getAuthenticatedSubjectIdentifier());
                    if (associatedLocalUsername != null) {
                        username = associatedLocalUsername;
                        tenantDomain = oAuthAppTenantDomain;
                    }
                } catch (FederatedAssociationManagerException | FrameworkException e) {
                    throw new IdentityOAuth2Exception(ERROR_WHILE_GETTING_USERNAME_ASSOCIATED_WITH_IDP.getCode(),
                            String.format(ERROR_WHILE_GETTING_USERNAME_ASSOCIATED_WITH_IDP.getMessage(),
                                    authenticatedUser.getFederatedIdPName()), e);
                }
            } else {
                username = UserCoreUtil.addDomainToName(authenticatedUser.getUserName(),
                        authenticatedUser.getUserStoreDomain());
                tenantDomain = authenticatedUser.getTenantDomain();
            }

            if (username != null && tenantDomain != null) {
                AccountLockService accountLockService = OAuth2ServiceComponentHolder.getAccountLockService();

                try {
                    boolean accountLockStatus = accountLockService.isAccountLocked(username, tenantDomain);
                    if (accountLockStatus) {
                        throw new IdentityOAuth2Exception(UserCoreConstants.ErrorCode.USER_IS_LOCKED,
                                String.format(ACCOUNT_LOCK_ERROR_MESSAGE, username, tenantDomain));
                    }
                } catch (AccountLockServiceException e) {
                    throw new IdentityOAuth2Exception(ERROR_WHILE_CHECKING_ACCOUNT_LOCK_STATUS.getCode(),
                            String.format(ERROR_WHILE_CHECKING_ACCOUNT_LOCK_STATUS.getMessage(), username), e);
                }
            }
        }

        return true;
    }

    private OAuth2AccessTokenRespDTO buildTokenResponse(OAuthTokenReqMessageContext tokReqMsgCtx,
                                                        AccessTokenDO accessTokenBean) {

        String scope = OAuth2Util.buildScopeString(tokReqMsgCtx.getScope());
        OAuth2AccessTokenRespDTO tokenResp = new OAuth2AccessTokenRespDTO();
        tokenResp.setAccessToken(accessTokenBean.getAccessToken());
        tokenResp.setTokenId(accessTokenBean.getTokenId());
        tokenResp.setRefreshToken(accessTokenBean.getRefreshToken());
        long expireTimeMillis = accessTokenBean.getValidityPeriodInMillis();
        if (expireTimeMillis > 0) {
            tokenResp.setExpiresIn(accessTokenBean.getValidityPeriod());
            tokenResp.setExpiresInMillis(expireTimeMillis);
            long refreshTokenExpiresInMillis = accessTokenBean.getRefreshTokenValidityPeriodInMillis();
            if (refreshTokenExpiresInMillis > 0) {
                tokenResp.setRefreshTokenExpiresInMillis(refreshTokenExpiresInMillis);
            } else {
                tokenResp.setRefreshTokenExpiresInMillis(Long.MAX_VALUE);
            }
        } else {
            tokenResp.setExpiresIn(Long.MAX_VALUE);
            tokenResp.setExpiresInMillis(Long.MAX_VALUE);
            tokenResp.setRefreshTokenExpiresInMillis(Long.MAX_VALUE);
        }
        tokenResp.setAuthorizedScopes(scope);
        tokenResp.setIsConsentedToken(accessTokenBean.isConsentedToken());
        return tokenResp;
    }

    private void persistNewToken(OAuthTokenReqMessageContext tokReqMsgCtx, AccessTokenDO accessTokenBean,
                                 String clientId) throws IdentityOAuth2Exception {

        String userStoreDomain = getUserStoreDomain(tokReqMsgCtx.getAuthorizedUser());
        RefreshTokenValidationDataDO oldAccessToken =
                (RefreshTokenValidationDataDO) tokReqMsgCtx.getProperty(PREV_ACCESS_TOKEN);
        if (log.isDebugEnabled()) {
            if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                log.debug("Previous access token (hashed): " + DigestUtils.sha256Hex(oldAccessToken.getAccessToken()));
            }
        }
        getRefreshTokenGrantProcessor().persistNewToken(tokReqMsgCtx,
                accessTokenBean, userStoreDomain, clientId);
        updateCacheIfEnabled(tokReqMsgCtx, accessTokenBean, clientId, oldAccessToken);
    }

    private void updateCacheIfEnabled(OAuthTokenReqMessageContext tokReqMsgCtx, AccessTokenDO accessTokenBean,
                                      String clientId, RefreshTokenValidationDataDO oldAccessToken)
            throws IdentityOAuth2Exception {

        if (isHashDisabled && cacheEnabled) {
            // Remove old access token from the OAuthCache
            String scope = OAuth2Util.buildScopeString(tokReqMsgCtx.getScope());
            String userId;
            try {
                userId = tokReqMsgCtx.getAuthorizedUser().getUserId();
            } catch (UserIdNotFoundException e) {
                throw new IdentityOAuth2Exception("User id is not available for user: "
                        + tokReqMsgCtx.getAuthorizedUser().getLoggableUserId(), e);
            }
            String authenticatedIDP = tokReqMsgCtx.getAuthorizedUser().getFederatedIdPName();
            String cacheKeyString = buildCacheKeyStringForTokenWithUserId(clientId, scope, userId,
                    authenticatedIDP, oldAccessToken.getTokenBindingReference());
            OAuthCacheKey oauthCacheKey = new OAuthCacheKey(cacheKeyString);
            OAuthCache.getInstance().clearCacheEntry(oauthCacheKey, accessTokenBean.getAuthzUser().getTenantDomain());

            // Remove old access token from the AccessTokenCache
            if (oldAccessToken.getAccessToken() != null) {
                OAuthCacheKey accessTokenCacheKey = new OAuthCacheKey(oldAccessToken.getAccessToken());
                OAuthCache.getInstance().clearCacheEntry(accessTokenCacheKey,
                        oldAccessToken.getAuthorizedUser().getTenantDomain());
            }
            /*
             * If no token persistence, the token will be not be cached against a cache key with userId, scope, client,
             * idp and binding reference. But, token will be cached and managed as an AccessTokenDO against the
             * token identifier.
             */
            if (OAuth2Util.isTokenPersistenceEnabled()) {
                AccessTokenDO tokenToCache = AccessTokenDO.clone(accessTokenBean);
                OauthTokenIssuer oauthTokenIssuer;
                try {
                    oauthTokenIssuer = OAuth2Util.getOAuthTokenIssuerForOAuthApp(
                            tokReqMsgCtx.getOauth2AccessTokenReqDTO().getClientId());
                } catch (InvalidOAuthClientException e) {
                    throw new IdentityOAuth2Exception(
                            "Error while retrieving oauth issuer for the app with clientId: " +
                                    tokReqMsgCtx.getOauth2AccessTokenReqDTO().getClientId(), e);
                }
                if (oauthTokenIssuer.usePersistedAccessTokenAlias()) {
                    try {
                        String persistedTokenIdentifier =
                                oauthTokenIssuer.getAccessTokenHash(accessTokenBean.getAccessToken());
                        tokenToCache.setAccessToken(persistedTokenIdentifier);
                    } catch (OAuthSystemException e) {
                        if (log.isDebugEnabled()) {
                            if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                                log.debug("Token issuer: " + oauthTokenIssuer.getClass() + " was tried and" +
                                        " failed to parse the received token " + tokenToCache.getAccessToken(), e);
                            } else {
                                log.debug("Token issuer: " + oauthTokenIssuer.getClass() + " was tried and" +
                                        " failed to parse the received token.", e);
                            }
                        }
                    }
                }
                // Add new access token to the OAuthCache
                OAuthCache.getInstance().addToCache(oauthCacheKey, tokenToCache);
            }
            // Add new access token to the AccessTokenCache
            OAuth2Util.addTokenDOtoCache(accessTokenBean);

            if (log.isDebugEnabled()) {
                log.debug("Access Token info for the refresh token was added to the cache for " +
                        "the client id : " + clientId + ". Old access token entry was " +
                        "also removed from the cache.");
            }
        }
    }

    private void setTokenDataToMessageContext(OAuthTokenReqMessageContext tokReqMsgCtx, AccessTokenDO accessTokenBean) {
        // set the validity period. this is needed by downstream handlers.
        // if this is set before - then this will override it by the calculated new value.
        tokReqMsgCtx.setValidityPeriod(accessTokenBean.getValidityPeriodInMillis());

        // set the refresh token validity period. this is needed by downstream handlers.
        // if this is set before - then this will override it by the calculated new value.
        tokReqMsgCtx.setRefreshTokenvalidityPeriod(accessTokenBean.getRefreshTokenValidityPeriodInMillis());

        // set access token issued time.this is needed by downstream handlers.
        tokReqMsgCtx.setAccessTokenIssuedTime(accessTokenBean.getIssuedTime().getTime());

        // set refresh token issued time.this is needed by downstream handlers.
        tokReqMsgCtx.setRefreshTokenIssuedTime(accessTokenBean.getRefreshTokenIssuedTime().getTime());

        tokReqMsgCtx.addProperty(OAuthConstants.RESPONSE_HEADERS_PROPERTY, getResponseHeaders(tokReqMsgCtx));
    }

    private ResponseHeader[] getResponseHeaders(OAuthTokenReqMessageContext tokReqMsgCtx) {

        ResponseHeader[] respHeaders = new ResponseHeader[1];
        ResponseHeader header = new ResponseHeader();
        header.setKey(DEACTIVATED_ACCESS_TOKEN);
        header.setValue(((RefreshTokenValidationDataDO) tokReqMsgCtx.getProperty(PREV_ACCESS_TOKEN)).getAccessToken());
        respHeaders[0] = header;
        return respHeaders;
    }

    private OAuthAppDO getOAuthApp(String clientId) throws IdentityOAuth2Exception {

        OAuthAppDO oAuthAppDO;
        try {
            oAuthAppDO = OAuth2Util.getAppInformationByClientId(clientId);
        } catch (InvalidOAuthClientException e) {
            throw new IdentityOAuth2Exception("Error while retrieving app information for clientId: "
                    + clientId, e);
        }
        if (log.isDebugEnabled()) {
            log.debug("Service Provider specific expiry time enabled for application : " +
                    clientId + ". Application access token expiry time : " +
                    oAuthAppDO.getApplicationAccessTokenExpiryTime() + ", User access token expiry time : " +
                    oAuthAppDO.getUserAccessTokenExpiryTime() + ", Refresh token expiry time : "
                    + oAuthAppDO.getRefreshTokenExpiryTime());
        }
        return oAuthAppDO;
    }

    private OAuth2AccessTokenRespDTO handleError(String errorCode, String errorMsg,
                                                 OAuth2AccessTokenReqDTO tokenReqDTO) {

        if (log.isDebugEnabled()) {
            log.debug("OAuth-Error-Code=" + errorCode + " client-id=" + tokenReqDTO.getClientId()
                    + " grant-type=" + tokenReqDTO.getGrantType()
                    + " scope=" + OAuth2Util.buildScopeString(tokenReqDTO.getScope()));
        }
        OAuth2AccessTokenRespDTO tokenRespDTO;
        tokenRespDTO = new OAuth2AccessTokenRespDTO();
        tokenRespDTO.setError(true);
        tokenRespDTO.setErrorCode(errorCode);
        tokenRespDTO.setErrorMsg(errorMsg);
        return tokenRespDTO;
    }

    private void clearCache(String clientId, String authorizedUserId, String[] scopes, String accessToken,
                            String authenticatedIDP, String tokenBindingReference, String tenantDomain) {

        String cacheKeyString = buildCacheKeyStringForTokenWithUserId(clientId, OAuth2Util.buildScopeString(scopes),
                authorizedUserId, authenticatedIDP, tokenBindingReference);

        // Remove the old access token from the OAuthCache
        OAuthCacheKey oauthCacheKey = new OAuthCacheKey(cacheKeyString);
        OAuthCache.getInstance().clearCacheEntry(oauthCacheKey, tenantDomain);

        // Remove the old access token from the AccessTokenCache
        if (accessToken != null) {
            OAuthCacheKey accessTokenCacheKey = new OAuthCacheKey(accessToken);
            OAuthCache.getInstance().clearCacheEntry(accessTokenCacheKey, tenantDomain);
        }
    }

    private boolean isRefreshTokenExpired(RefreshTokenValidationDataDO validationBean) {

        long issuedTime = validationBean.getIssuedTime().getTime();
        long refreshValidity = validationBean.getValidityPeriodInMillis();
        if (refreshValidity < 0) {
            return false;
        } else {
            return OAuth2Util.getTimeToExpire(issuedTime, refreshValidity) < ALLOWED_MINIMUM_VALIDITY_PERIOD;
        }
    }

    private void setTokenData(AccessTokenDO accessTokenDO, OAuthTokenReqMessageContext tokReqMsgCtx,
                              RefreshTokenValidationDataDO validationBean, OAuth2AccessTokenReqDTO tokenReq,
                              Timestamp timestamp) throws IdentityOAuth2Exception {

        OAuthAppDO oAuthAppDO = getOAuthApp(tokenReq.getClientId());
        createTokens(accessTokenDO, tokReqMsgCtx);
        setRefreshTokenData(accessTokenDO, tokenReq, validationBean, oAuthAppDO, accessTokenDO.getRefreshToken(),
                timestamp, tokReqMsgCtx);
        handleRequestBinding(accessTokenDO, tokReqMsgCtx);
        modifyTokensIfUsernameAssertionEnabled(accessTokenDO, tokReqMsgCtx);
        setValidityPeriod(accessTokenDO, tokReqMsgCtx, oAuthAppDO);
    }

    private void handleRequestBinding(AccessTokenDO accessTokenDO, OAuthTokenReqMessageContext tokReqMsgCtx) {

        if (accessTokenDO.getTokenBinding() != null) {
            // Another token binding type is already set.
            return;
        }

        if (tokReqMsgCtx.getTokenBinding() != null &&
                REQUEST_BINDING_TYPE.equals(tokReqMsgCtx.getTokenBinding().getBindingType())) {
            /* Request binding is only set to the context if renew_token_without_revoking_existing config
             * is enabled and refresh token grant is set as an allowed grant type.
             */
            accessTokenDO.setTokenBinding(tokReqMsgCtx.getTokenBinding());
        }
    }

    private void setValidityPeriod(AccessTokenDO accessTokenDO, OAuthTokenReqMessageContext tokReqMsgCtx,
                                   OAuthAppDO oAuthAppDO) {

        long validityPeriodInMillis = getValidityPeriodInMillis(tokReqMsgCtx, oAuthAppDO);
        accessTokenDO.setValidityPeriod(validityPeriodInMillis / SECONDS_TO_MILISECONDS_FACTOR);
        accessTokenDO.setValidityPeriodInMillis(validityPeriodInMillis);
    }

    private void createTokens(AccessTokenDO accessTokenDO, OAuthTokenReqMessageContext tokReqMsgCtx)
            throws IdentityOAuth2Exception {

        try {
            OauthTokenIssuer oauthTokenIssuer = OAuth2Util
                    .getOAuthTokenIssuerForOAuthApp(accessTokenDO.getConsumerKey());
            String accessToken = oauthTokenIssuer.accessToken(tokReqMsgCtx);
            String refreshToken = oauthTokenIssuer.refreshToken(tokReqMsgCtx);

            if (log.isDebugEnabled()) {
                if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                    log.debug("New access token (hashed): " + DigestUtils.sha256Hex(accessToken) +
                            " & new refresh token (hashed): " + DigestUtils.sha256Hex(refreshToken));
                } else {
                    log.debug("Access token and refresh token generated.");
                }
            }
            accessTokenDO.setAccessToken(accessToken);
            accessTokenDO.setRefreshToken(refreshToken);
        } catch (OAuthSystemException e) {
            throw new IdentityOAuth2Exception("Error when generating the tokens.", e);
        } catch (InvalidOAuthClientException e) {
            throw new IdentityOAuth2Exception("Error while retrieving oauth issuer for the app with clientId: " +
                    accessTokenDO.getConsumerKey(), e);
        }
    }

    private void modifyTokensIfUsernameAssertionEnabled(AccessTokenDO accessTokenDO,
                                                        OAuthTokenReqMessageContext tokReqMsgCtx) {

        if (OAuth2Util.checkUserNameAssertionEnabled()) {
            String accessToken = OAuth2Util.addUsernameToToken(
                    tokReqMsgCtx.getAuthorizedUser(), accessTokenDO.getAccessToken());
            String refreshToken = OAuth2Util.addUsernameToToken(
                    tokReqMsgCtx.getAuthorizedUser(), accessTokenDO.getRefreshToken());
            accessTokenDO.setAccessToken(accessToken);
            accessTokenDO.setRefreshToken(refreshToken);
            if (log.isDebugEnabled()) {
                if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                    log.debug("Encoded access token (hashed): " + DigestUtils.sha256Hex(accessToken) +
                            " & encoded refresh token (hashed): " + DigestUtils.sha256Hex(refreshToken));
                } else {
                    log.debug("Access token and refresh token encoded using Base64 encoding.");
                }
            }
        }
    }

    private long getValidityPeriodInMillis(OAuthTokenReqMessageContext tokReqMsgCtx, OAuthAppDO oAuthAppDO) {

        long validityPeriodInMillis;
        if (oAuthAppDO.getUserAccessTokenExpiryTime() != 0) {
            validityPeriodInMillis = oAuthAppDO.getUserAccessTokenExpiryTime() * SECONDS_TO_MILISECONDS_FACTOR;
        } else {
            validityPeriodInMillis = OAuthServerConfiguration.getInstance()
                    .getUserAccessTokenValidityPeriodInSeconds() * SECONDS_TO_MILISECONDS_FACTOR;
        }
        // if a VALID validity period is set through the callback, then use it
        long callbackValidityPeriod = tokReqMsgCtx.getValidityPeriod();
        if (callbackValidityPeriod != OAuthConstants.UNASSIGNED_VALIDITY_PERIOD) {
            validityPeriodInMillis = callbackValidityPeriod * SECONDS_TO_MILISECONDS_FACTOR;
        }
        return validityPeriodInMillis;
    }

    private void setRefreshTokenData(AccessTokenDO accessTokenDO,
                                     OAuth2AccessTokenReqDTO tokenReq,
                                     RefreshTokenValidationDataDO validationBean,
                                     OAuthAppDO oAuthAppDO,
                                     String refreshToken, Timestamp timestamp,
                                     OAuthTokenReqMessageContext tokenReqMessageContext) {

        Timestamp refreshTokenIssuedTime = null;
        long refreshTokenValidityPeriod = 0;
        if (!isRenewRefreshToken(oAuthAppDO.getRenewRefreshTokenEnabled())) {
            // if refresh token renewal not enabled, we use existing one else we issue a new refresh token
            refreshToken = tokenReq.getRefreshToken();
            refreshTokenIssuedTime = validationBean.getIssuedTime();
            refreshTokenValidityPeriod = validationBean.getValidityPeriodInMillis();
        } else if (!OAuthServerConfiguration.getInstance().isExtendRenewedTokenExpiryTimeEnabled()) {
            // If refresh token renewal enabled and extend token expiry disabled, set the old token issued and validity.
            refreshTokenIssuedTime = validationBean.getIssuedTime();
            refreshTokenValidityPeriod = validationBean.getValidityPeriodInMillis();
        }
        if (refreshTokenIssuedTime == null) {
            refreshTokenIssuedTime = timestamp;
        }
        accessTokenDO.setRefreshToken(refreshToken);
        accessTokenDO.setRefreshTokenIssuedTime(refreshTokenIssuedTime);
        accessTokenDO.setRefreshTokenValidityPeriodInMillis(
                getRefreshTokenValidityPeriod(refreshTokenValidityPeriod, oAuthAppDO, tokenReqMessageContext));
    }

    private long getRefreshTokenValidityPeriod(long refreshTokenValidityPeriod, OAuthAppDO oAuthAppDO,
                                               OAuthTokenReqMessageContext tokenReqMessageContext) {
        // If issuing new refresh token, use default refresh token validity Period
        // otherwise use existing refresh token's validity period
        long validityPeriodFromMsgContext = tokenReqMessageContext.getRefreshTokenvalidityPeriod();
        // Priority given to the validity period mentioned in the OAuthTokenReqMessageContext
        if (validityPeriodFromMsgContext != OAuthConstants.UNASSIGNED_VALIDITY_PERIOD
                && validityPeriodFromMsgContext > 0) {
            refreshTokenValidityPeriod = validityPeriodFromMsgContext *
                    SECONDS_TO_MILISECONDS_FACTOR;
            if (log.isDebugEnabled()) {
                log.debug("OAuth application id : " + oAuthAppDO.getOauthConsumerKey() + ", using refresh token " +
                        "validity period configured from OAuthTokenReqMessageContext: " +
                        refreshTokenValidityPeriod + " ms");
            }
        } else if (refreshTokenValidityPeriod == 0) {
            if (oAuthAppDO.getRefreshTokenExpiryTime() != 0) {
                refreshTokenValidityPeriod = oAuthAppDO.getRefreshTokenExpiryTime() * SECONDS_TO_MILISECONDS_FACTOR;
            } else {
                refreshTokenValidityPeriod = OAuthServerConfiguration.getInstance()
                        .getRefreshTokenValidityPeriodInSeconds() * SECONDS_TO_MILISECONDS_FACTOR;
            }
        }
        return refreshTokenValidityPeriod;
    }

    private boolean isRenewRefreshToken(String renewRefreshToken) {

        if (StringUtils.isNotBlank(renewRefreshToken)) {
            if (log.isDebugEnabled()) {
                log.debug("Reading the Oauth application specific renew " +
                        "refresh token value as " + renewRefreshToken + " from the IDN_OIDC_PROPERTY table");
            }
            return Boolean.parseBoolean(renewRefreshToken);
        } else {
            if (log.isDebugEnabled()) {
                log.debug("Reading the global renew refresh token value from the identity.xml");
            }
            return OAuthServerConfiguration.getInstance().isRefreshTokenRenewalEnabled();
        }
    }

    private void validateTokenBindingReference(OAuth2AccessTokenReqDTO tokenReqDTO,
                                               RefreshTokenValidationDataDO validationDataDO,
                                               TokenBinding tokenBinding)
            throws IdentityOAuth2Exception {

        if (StringUtils.isBlank(validationDataDO.getTokenBindingReference()) || NONE
                .equals(validationDataDO.getTokenBindingReference())) {
            return;
        }

        OAuthAppDO oAuthAppDO;
        try {
            oAuthAppDO = OAuth2Util.getAppInformationByClientId(tokenReqDTO.getClientId());
        } catch (InvalidOAuthClientException e) {
            throw new IdentityOAuth2Exception(
                    "Failed load the application with client id: " + tokenReqDTO.getClientId());
        }

        if (StringUtils.isBlank(oAuthAppDO.getTokenBindingType())) {
            return;
        }

        // Validate SSO session bound token.
        if (OAuth2Constants.TokenBinderType.SSO_SESSION_BASED_TOKEN_BINDER.equals(oAuthAppDO.getTokenBindingType())) {
            if (!OAuth2Util.isLegacySessionBoundTokenBehaviourEnabled()
                    || (oAuthAppDO.isTokenRevocationWithIDPSessionTerminationEnabled()
                    && !OAuth2Util.isSessionBoundTokensAllowedAfterSessionExpiry())) {
                if (!isTokenBoundToActiveSSOSession(tokenBinding.getBindingValue(),
                        validationDataDO.getAuthorizedUser())) {
                    // Revoke the SSO session bound access token if the session is invalid/terminated.
                    revokeSSOSessionBoundToken(validationDataDO.getAccessToken());
                    throw new IdentityOAuth2Exception("Token binding validation failed. Token is not bound to an " +
                            "active SSO session.");
                }
            }
        }

        Optional<TokenBinder> tokenBinderOptional = OAuth2ServiceComponentHolder.getInstance()
                .getTokenBinder(oAuthAppDO.getTokenBindingType());
        if (!tokenBinderOptional.isPresent()) {
            throw new IdentityOAuth2Exception(
                    "Token binder for the binding type: " + oAuthAppDO.getTokenBindingType() + " is not registered.");
        }

        TokenBinder tokenBinder = tokenBinderOptional.get();

        if ((oAuthAppDO.isTokenBindingValidationEnabled()) && !tokenBinder
                .isValidTokenBinding(tokenReqDTO, validationDataDO.getTokenBindingReference())) {
            throw new IdentityOAuth2Exception("Invalid token binding value is present in the request.");
        }
    }

    /**
     * Get the RefreshTokenGrantProcessor.
     *
     * @return RefreshTokenGrantProcessor
     */
    private RefreshTokenGrantProcessor getRefreshTokenGrantProcessor() {

        return OAuth2ServiceComponentHolder.getInstance().getRefreshTokenGrantProcessor();
    }

    /**
     * Check whether the SSO-session-bound access token is still tied to an active SSO session.
     *
     * @param sessionIdentifier Session identifier.
     * @param authenticatedUser Authenticated user.
     * @return True if the token is bound to an active SSO session, false otherwise.
     */
    private boolean isTokenBoundToActiveSSOSession(String sessionIdentifier, AuthenticatedUser authenticatedUser) {

        SessionContext sessionContext = FrameworkUtils.getSessionContextFromCache(sessionIdentifier);
        if (sessionContext == null) {
            if (log.isDebugEnabled()) {
                log.debug("Session context is not found corresponding to the session identifier: " + sessionIdentifier);
            }
            return false;
        }

        if (log.isDebugEnabled()) {
            log.debug("SSO session validation successful for the given session identifier: " + sessionIdentifier);
        }
        return true;
    }

    /**
     * Revoke the SSO session bound access token if the associated session is terminated. This is only applicable for
     * the applications that have enabled 'revokeTokensWhenIdPSessionTerminated'.
     *
     * @param accessTokenIdentifier Access token identifier.
     */
    private void revokeSSOSessionBoundToken(String accessTokenIdentifier) {

        try {
            AccessTokenDO accessTokenDO = OAuth2Util.getAccessTokenDOFromTokenIdentifier(accessTokenIdentifier, true);
            OAuthUtil.clearOAuthCache(accessTokenDO.getConsumerKey());
            OAuthRevocationRequestDTO revokeRequestDTO = new OAuthRevocationRequestDTO();
            revokeRequestDTO.setConsumerKey(accessTokenDO.getConsumerKey());
            revokeRequestDTO.setToken(accessTokenDO.getAccessToken());
            OAuth2ServiceComponentHolder.getInstance().getRevocationProcessor()
                    .revokeAccessToken(revokeRequestDTO, accessTokenDO);
        } catch (IdentityOAuth2Exception e) {
            log.error("Error while revoking SSO session bound access token.", e);
        } catch (UserIdNotFoundException e) {
            log.error("User id not found for the access token: " + accessTokenIdentifier, e);
        }
    }
}
