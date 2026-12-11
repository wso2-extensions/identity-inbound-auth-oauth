/*
 * Copyright (c) 2024, WSO2 LLC. (http://www.wso2.com).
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

import org.apache.commons.codec.digest.DigestUtils;
import org.apache.oltu.oauth2.common.exception.OAuthSystemException;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.action.execution.api.model.ActionType;
import org.wso2.carbon.identity.action.execution.api.service.ActionExecutorService;
import org.wso2.carbon.identity.application.authentication.framework.exception.FrameworkException;
import org.wso2.carbon.identity.application.authentication.framework.inbound.FrameworkClientException;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySetting;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySettingGroup;
import org.wso2.carbon.identity.compatibility.settings.core.service.CompatibilitySettingsService;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.handler.event.account.lock.exception.AccountLockServiceException;
import org.wso2.carbon.identity.handler.event.account.lock.service.AccountLockService;
import org.wso2.carbon.identity.oauth.OAuthUtil;
import org.wso2.carbon.identity.oauth.cache.AppInfoCache;
import org.wso2.carbon.identity.oauth.cache.AuthorizationGrantCache;
import org.wso2.carbon.identity.oauth.cache.AuthorizationGrantCacheEntry;
import org.wso2.carbon.identity.oauth.cache.OAuthCache;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDAO;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth.internal.OAuthComponentServiceHolder;
import org.wso2.carbon.identity.oauth.rar.model.AuthorizationDetails;
import org.wso2.carbon.identity.oauth.tokenprocessor.DefaultOAuth2RevocationProcessor;
import org.wso2.carbon.identity.oauth.tokenprocessor.DefaultRefreshTokenGrantProcessor;
import org.wso2.carbon.identity.oauth.tokenprocessor.RefreshTokenGrantProcessor;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.OAuth2Constants;
import org.wso2.carbon.identity.oauth2.dao.AccessTokenDAO;
import org.wso2.carbon.identity.oauth2.dao.OAuthTokenPersistenceFactory;
import org.wso2.carbon.identity.oauth2.dao.TokenBindingMgtDAO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenRespDTO;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.model.RefreshTokenValidationDataDO;
import org.wso2.carbon.identity.oauth2.rar.AuthorizationDetailsService;
import org.wso2.carbon.identity.oauth2.token.AccessTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.token.OauthTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.bindings.TokenBinding;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.identity.oauth2.util.Oauth2ScopeUtils;
import org.wso2.carbon.identity.test.common.testng.utils.MockAuthenticatedUser;
import org.wso2.carbon.identity.user.profile.mgt.association.federation.FederatedAssociationManager;
import org.wso2.carbon.identity.user.profile.mgt.association.federation.exception.FederatedAssociationManagerClientException;
import org.wso2.carbon.identity.user.profile.mgt.association.federation.exception.FederatedAssociationManagerException;
import org.wso2.carbon.user.core.UserCoreConstants;
import org.wso2.carbon.utils.DiagnosticLog;

import java.lang.reflect.Method;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Optional;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.fail;
import static org.wso2.carbon.identity.application.authentication.framework.util.FrameworkErrorConstants.ErrorMessages.ERROR_WHILE_CHECKING_ACCOUNT_LOCK_STATUS;
import static org.wso2.carbon.identity.application.authentication.framework.util.FrameworkErrorConstants.ErrorMessages.ERROR_WHILE_GETTING_USERNAME_ASSOCIATED_WITH_IDP;
import static org.wso2.carbon.identity.oauth2.TestConstants.TENANT_ID;
import static org.wso2.carbon.identity.oauth2.token.handlers.grant.RefreshGrantHandler.PREV_ACCESS_TOKEN;

/**
 * Unit tests for the RefreshGrantHandler class.
 */
@WithCarbonHome
public class RefreshGrantHandlerTest {

    private RefreshTokenGrantProcessor refreshTokenGrantProcessor;
    private OAuthTokenReqMessageContext oAuthTokenReqMessageContext;
    private RefreshTokenValidationDataDO refreshTokenValidationDataDO;
    private OAuthServerConfiguration oAuthServerConfiguration;
    private OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO;
    private OAuth2ServiceComponentHolder oAuth2ServiceComponentHolder;
    private AuthorizationDetailsService authorizationDetailsService;
    private RefreshTokenValidationDataDO mockValidationBean;
    private OAuthComponentServiceHolder mockOAuthComponentServiceHolder;
    private ActionExecutorService mockActionExecutorService;
    private OAuthAppDO mockOAuthApp;
    private AppInfoCache mockAppInfoCache;
    private OauthTokenIssuer mockTokenIssuer;
    private OAuthTokenPersistenceFactory oAuthTokenPersistenceFactory;
    private AccessTokenDAO mockAccessTokenDAO;
    private OAuthCache mockOAuthCache;
    private AuthorizationGrantCache mockAuthorizationGrantCache;
    private OAuthAppDO oAuthAppDO;
    private MockedStatic<LoggerUtils> loggerUtils;

    @BeforeMethod
    public void init() {

        loggerUtils = null;
        refreshTokenGrantProcessor = mock(DefaultRefreshTokenGrantProcessor.class);
        oAuthTokenReqMessageContext = mock(OAuthTokenReqMessageContext.class);
        refreshTokenValidationDataDO = mock(RefreshTokenValidationDataDO.class);
        oAuthServerConfiguration = mock(OAuthServerConfiguration.class);
        oAuth2AccessTokenReqDTO = mock(OAuth2AccessTokenReqDTO.class);
        oAuth2ServiceComponentHolder = mock(OAuth2ServiceComponentHolder.class);
        authorizationDetailsService = mock(AuthorizationDetailsService.class);
        mockOAuthComponentServiceHolder = mock(OAuthComponentServiceHolder.class);
        mockValidationBean = mock(RefreshTokenValidationDataDO.class);
        mockActionExecutorService = mock(ActionExecutorService.class);
        mockOAuthApp = mock(OAuthAppDO.class);
        mockAppInfoCache = mock(AppInfoCache.class);
        mockTokenIssuer = mock(OauthTokenIssuer.class);
        oAuthTokenPersistenceFactory = mock(OAuthTokenPersistenceFactory.class);
        mockAccessTokenDAO = mock(AccessTokenDAO.class);
        mockOAuthCache = mock(OAuthCache.class);
        mockAuthorizationGrantCache = mock(AuthorizationGrantCache.class);

        oAuthAppDO = mock(OAuthAppDO.class);
    }

    @AfterMethod
    public void tearDown() {

        if (loggerUtils != null) {
            loggerUtils.close();
            loggerUtils = null;
        }
    }

    /**
     * Opens the LoggerUtils static mock with diagnostic logging reported as enabled, for a single test. It is opened
     * per test rather than in the common setup so that the tests which do not assert diagnostic logs keep running
     * against the real LoggerUtils.
     */
    private void mockDiagnosticLogging() {

        loggerUtils = mockStatic(LoggerUtils.class);
        loggerUtils.when(LoggerUtils::isDiagnosticLogsEnabled).thenReturn(true);
    }

    @DataProvider(name = "validateGrantWhenUserIsLockedInUserStoreEnd")
    public Object[][] validateGrantWhenUserIsLockedInUserStoreEnd() {

        String userStoreDomain = "user-store-domain";
        String tenantDomain = "tenant-domain";
        String username = "user";
        MockAuthenticatedUser user1 = new MockAuthenticatedUser(username);
        user1.setUserStoreDomain(userStoreDomain);
        user1.setTenantDomain(tenantDomain);

        MockAuthenticatedUser user2 = new MockAuthenticatedUser(username);

        String subjectIdentifier = "subject-identifier";
        String federatedUserId = "federated-user-id";
        String federatedIDPName = "federated-idp";
        MockAuthenticatedUser federatedUser = new MockAuthenticatedUser(federatedUserId);
        federatedUser.setAuthenticatedSubjectIdentifier(subjectIdentifier);
        federatedUser.setFederatedUser(true);
        federatedUser.setFederatedIdPName(federatedIDPName);

        return new Object[][] {
                {user1, null, null, false, null, false},
                {user1, null, null, false, null, true},
                {user1, null, null, true, null, true},
                {federatedUser, null, null, false, null, true},
                {federatedUser, user1, null, false, null, true},
                {federatedUser, user1, null, true, null, true},
                {federatedUser, user1, new FederatedAssociationManagerClientException("test error"), true, null, true},
                {federatedUser, user1, new FrameworkClientException("test error"), true, null, true},
                {federatedUser, user1, new FederatedAssociationManagerException("test error"), true, null, true},
                {federatedUser, user1, new FrameworkException("test error"), true, null, true},
                {federatedUser, user1, null, true, new AccountLockServiceException("test error"), true},
                {null, null, null, false, null, true},
                {user2, null, null, false, null, true}
        };
    }

    /**
     * Test scenarios for the `validateGrant` method when the user, locked at the user store level,
     * attempts to use the refresh grant.
     *
     * @param user                                       The user attempts to use the refresh grant.
     * @param associatedUser                             Associated local user if the user is federated user.
     * @param federatedAssociationManagerException       Exception when resolving the local associated user.
     * @param isUserLocked                               Whether the user is locked from user store end.
     * @param accountLockServiceException                Exception when checking the account lock status.
     * @param isValidateAuthenticatedUserForRefreshGrant Whether the `ValidateAuthenticatedUserForRefreshGrant`
     *                                                   config is enabled in identity.xml.
     * @throws Exception Any uncaught exception thrown while running the test case.
     */
    @Test(dataProvider = "validateGrantWhenUserIsLockedInUserStoreEnd")
    public void testValidateGrantWhenUserIsLockedInUserStoreEnd(AuthenticatedUser user,
                                                                AuthenticatedUser associatedUser,
                                                                Throwable federatedAssociationManagerException,
                                                                boolean isUserLocked,
                                                                Throwable accountLockServiceException,
                                                                boolean isValidateAuthenticatedUserForRefreshGrant)
            throws Exception {

        when(refreshTokenGrantProcessor.validateRefreshToken(any())).thenReturn(refreshTokenValidationDataDO);
        when(refreshTokenValidationDataDO.getAuthorizedUser()).thenReturn(user);
        when(refreshTokenGrantProcessor.isLatestRefreshToken(any(), any(), any())).thenReturn(true);
        when(oAuthServerConfiguration.isValidateAuthenticatedUserForRefreshGrantEnabled()).thenReturn(
                isValidateAuthenticatedUserForRefreshGrant);
        when(oAuth2ServiceComponentHolder.getRefreshTokenGrantProcessor()).thenReturn(refreshTokenGrantProcessor);
        when(oAuthTokenReqMessageContext.getOauth2AccessTokenReqDTO()).thenReturn(oAuth2AccessTokenReqDTO);
        when(authorizationDetailsService
                .getUserConsentedAuthorizationDetails(any(AuthenticatedUser.class), anyString(), anyInt()))
                .thenReturn(new AuthorizationDetails());
        when(oAuth2ServiceComponentHolder.getAuthorizationDetailsService()).thenReturn(authorizationDetailsService);

        FederatedAssociationManager federatedAssociationManager = mock(FederatedAssociationManager.class);
        if (federatedAssociationManagerException instanceof FederatedAssociationManagerException) {
            when(federatedAssociationManager.getUserForFederatedAssociation(anyString(),
                    eq(user.getFederatedIdPName()), eq(user.getAuthenticatedSubjectIdentifier()))).thenThrow(
                    federatedAssociationManagerException);
        } else if (associatedUser != null) {
            when(federatedAssociationManager.getUserForFederatedAssociation(anyString(),
                    eq(user.getFederatedIdPName()), eq(user.getAuthenticatedSubjectIdentifier()))).thenReturn(
                    associatedUser.getUserName());
        }

        AccountLockService accountLockService = mock(AccountLockService.class);
        if (accountLockServiceException != null) {
            when(accountLockService.isAccountLocked(anyString(), anyString())).thenThrow(
                    accountLockServiceException);
        } else {
            when(accountLockService.isAccountLocked(anyString(), anyString())).thenReturn(isUserLocked);
        }

        refreshTokenValidationDataDO.setRefreshTokenState(OAuthConstants.TokenStates.TOKEN_STATE_ACTIVE);
        try {
            try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic = mockStatic(
                    OAuthServerConfiguration.class);
                 MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolderMockedStatic = mockStatic(
                         OAuth2ServiceComponentHolder.class);
                 MockedStatic<FrameworkUtils> frameworkUtilsMockedStatic = mockStatic(FrameworkUtils.class);
                 MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
                oAuth2Util.when(() -> OAuth2Util.getTenantId(anyString())).thenReturn(TENANT_ID);
                oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                        .thenReturn(oAuthServerConfiguration);
                oAuth2ServiceComponentHolderMockedStatic.when(OAuth2ServiceComponentHolder::getInstance)
                        .thenReturn(oAuth2ServiceComponentHolder);
                oAuth2ServiceComponentHolderMockedStatic.when(OAuth2ServiceComponentHolder::getAccountLockService)
                        .thenReturn(accountLockService);
                if (federatedAssociationManagerException instanceof FrameworkException) {
                    frameworkUtilsMockedStatic.when(FrameworkUtils::getFederatedAssociationManager)
                            .thenThrow(federatedAssociationManagerException);
                } else {
                    frameworkUtilsMockedStatic.when(FrameworkUtils::getFederatedAssociationManager)
                            .thenReturn(federatedAssociationManager);
                }

                RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
                refreshGrantHandler.init();
                boolean validateResult = refreshGrantHandler.validateGrant(oAuthTokenReqMessageContext);
                assertTrue(validateResult);
            }
        } catch (IdentityOAuth2Exception e) {
            if (federatedAssociationManagerException != null) {
                assertEquals(e.getErrorCode(), ERROR_WHILE_GETTING_USERNAME_ASSOCIATED_WITH_IDP.getCode());
            } else if (accountLockServiceException != null) {
                assertEquals(e.getErrorCode(), ERROR_WHILE_CHECKING_ACCOUNT_LOCK_STATUS.getCode());
            } else if (isUserLocked) {
                assertEquals(e.getErrorCode(), UserCoreConstants.ErrorCode.USER_IS_LOCKED);
            } else {
                fail("Unexpected exception is thrown.");
            }
        }
    }

    @DataProvider(name = "ssoSessionInactiveDataProvider")
    public Object[][] ssoSessionInactiveDataProvider() {

        return new Object[][]{
                {true,  true,  true},
                {true,  true,  false},
                {true,  false, true},
                {true,  false, false},
                {false, true,  true},
                {false, true,  false},
                {false, false, true},
                {false, false, false}
        };
    }

    @Test(dataProvider = "ssoSessionInactiveDataProvider",
            description = "Ensure the refresh grant flow fails for an SSO session-bound token if the corresponding " +
                    "session has expired, even with a valid refresh token.")
    public void testValidateGrantForSSOSessionBoundTokenWithInactiveSession(
            boolean isLegacySessionBoundTokenBehaviourEnabled,
            boolean isSessionBoundTokensAllowedAfterSessionExpiry,
            boolean isAppLevelTokenRevocationEnabled) throws Exception {

        when(refreshTokenGrantProcessor.validateRefreshToken(any())).thenReturn(refreshTokenValidationDataDO);
        when(refreshTokenValidationDataDO.getAuthorizedUser()).thenReturn(new MockAuthenticatedUser("test_user"));
        when(refreshTokenGrantProcessor.isLatestRefreshToken(any(), any(), any())).thenReturn(true);
        when(oAuthServerConfiguration.isValidateAuthenticatedUserForRefreshGrantEnabled()).thenReturn(false);
        when(oAuth2ServiceComponentHolder.getRefreshTokenGrantProcessor()).thenReturn(refreshTokenGrantProcessor);
        when(oAuthTokenReqMessageContext.getOauth2AccessTokenReqDTO()).thenReturn(oAuth2AccessTokenReqDTO);
        when(oAuth2AccessTokenReqDTO.getClientId()).thenReturn("test_client_id");
        when(refreshTokenValidationDataDO.getTokenBindingReference()).thenReturn("sso_binding_ref");
        when(refreshTokenValidationDataDO.getTokenId()).thenReturn("sso_token_id");
        when(refreshTokenValidationDataDO.getAccessToken()).thenReturn("test_access_token");
        when(refreshTokenValidationDataDO.getRefreshTokenState())
                .thenReturn(OAuthConstants.TokenStates.TOKEN_STATE_ACTIVE);

        TokenBinding tokenBinding = new TokenBinding();
        tokenBinding.setBindingReference("sso_binding_ref");
        tokenBinding.setBindingType(OAuth2Constants.TokenBinderType.SSO_SESSION_BASED_TOKEN_BINDER);
        tokenBinding.setBindingValue("sso_binding_value");

        TokenBindingMgtDAO tokenBindingMgtDAO = mock(TokenBindingMgtDAO.class);
        when(tokenBindingMgtDAO.getTokenBindingByBindingRef(anyString(), anyString()))
                .thenReturn(Optional.of(tokenBinding));

        OAuthTokenPersistenceFactory oAuthTokenPersistenceFactory = mock(OAuthTokenPersistenceFactory.class);
        when(oAuthTokenPersistenceFactory.getTokenBindingMgtDAO()).thenReturn(tokenBindingMgtDAO);

        when(oAuthAppDO.getTokenBindingType())
                .thenReturn(OAuth2Constants.TokenBinderType.SSO_SESSION_BASED_TOKEN_BINDER);
        when(oAuthAppDO.isTokenRevocationWithIDPSessionTerminationEnabled()).thenReturn(
                isAppLevelTokenRevocationEnabled);

        DefaultOAuth2RevocationProcessor revocationProcessor = mock(DefaultOAuth2RevocationProcessor.class);

        try (MockedStatic<OAuthTokenPersistenceFactory> oAuthTokenPersistenceFactoryMockedStatic =
                     mockStatic(OAuthTokenPersistenceFactory.class);
             MockedStatic<OAuth2Util> oAuth2UtilMockedStatic = mockStatic(OAuth2Util.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolderMockedStatic =
                     mockStatic(OAuth2ServiceComponentHolder.class);
             MockedStatic<FrameworkUtils> frameworkUtilsMockedStatic = mockStatic(FrameworkUtils.class);
             MockedStatic<OAuthUtil> oAuthUtilMockedStatic = mockStatic(OAuthUtil.class)) {

            oAuthTokenPersistenceFactoryMockedStatic.when(OAuthTokenPersistenceFactory::getInstance)
                    .thenReturn(oAuthTokenPersistenceFactory);

            oAuth2UtilMockedStatic.when(() -> OAuth2Util.getTenantId(anyString())).thenReturn(TENANT_ID);
            oAuth2UtilMockedStatic.when(() -> OAuth2Util.getAppInformationByClientId(anyString()))
                    .thenReturn(oAuthAppDO);
            oAuth2UtilMockedStatic.when(OAuth2Util::isSessionBoundTokensAllowedAfterSessionExpiry)
                    .thenReturn(isSessionBoundTokensAllowedAfterSessionExpiry);
            oAuth2UtilMockedStatic.when(OAuth2Util::isLegacySessionBoundTokenBehaviourEnabled)
                    .thenReturn(isLegacySessionBoundTokenBehaviourEnabled);
            oAuth2UtilMockedStatic.when(OAuth2Util::isAccessTokenPersistenceEnabled)
                    .thenReturn(true);

            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(oAuthServerConfiguration);

            oAuth2ServiceComponentHolderMockedStatic.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(oAuth2ServiceComponentHolder);

            frameworkUtilsMockedStatic.when(() -> FrameworkUtils.getSessionContextFromCache(anyString(), anyString()))
                    .thenReturn(null);
            if (!isLegacySessionBoundTokenBehaviourEnabled ||
                    !isSessionBoundTokensAllowedAfterSessionExpiry && isAppLevelTokenRevocationEnabled) {
                AccessTokenDO accessTokenDO = mock(AccessTokenDO.class);
                oAuth2UtilMockedStatic
                        .when(() -> OAuth2Util.getAccessTokenDOFromTokenIdentifier(anyString(), eq(true)))
                        .thenReturn(accessTokenDO);
                when(oAuth2ServiceComponentHolder.getRevocationProcessor()).thenReturn(revocationProcessor);
            }

            RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
            refreshGrantHandler.init();

            try {
                refreshGrantHandler.validateGrant(oAuthTokenReqMessageContext);
                fail("Expected exception was not thrown.");
            } catch (IdentityOAuth2Exception e) {
                if (!isLegacySessionBoundTokenBehaviourEnabled ||
                        !isSessionBoundTokensAllowedAfterSessionExpiry && isAppLevelTokenRevocationEnabled) {
                    verify(revocationProcessor, times(1)).revokeAccessToken(
                            any(), any(AccessTokenDO.class));
                } else {
                    verify(revocationProcessor, never()).revokeAccessToken(any(), any());
                }
            }
        }
    }

    @Test
    public void testValidateGrantRestoresTokenBindingForNonPersistentAccessToken() throws Exception {

        TokenBinding tokenBinding = new TokenBinding("cookie", "binding-ref", null);

        when(refreshTokenGrantProcessor.validateRefreshToken(any())).thenReturn(refreshTokenValidationDataDO);
        when(refreshTokenValidationDataDO.getAuthorizedUser()).thenReturn(new MockAuthenticatedUser("test_user"));
        when(refreshTokenValidationDataDO.getTokenBinding()).thenReturn(tokenBinding);
        when(refreshTokenValidationDataDO.isWithNotPersistedAT()).thenReturn(true);
        when(refreshTokenValidationDataDO.getRefreshTokenState())
                .thenReturn(OAuthConstants.TokenStates.TOKEN_STATE_ACTIVE);
        when(refreshTokenGrantProcessor.isLatestRefreshToken(any(), any(), any())).thenReturn(true);
        when(oAuthServerConfiguration.isValidateAuthenticatedUserForRefreshGrantEnabled()).thenReturn(false);
        when(oAuth2ServiceComponentHolder.getRefreshTokenGrantProcessor()).thenReturn(refreshTokenGrantProcessor);
        when(oAuth2ServiceComponentHolder.getAuthorizationDetailsService()).thenReturn(authorizationDetailsService);
        when(authorizationDetailsService.getAccessTokenAuthorizationDetails(anyString(), anyInt()))
                .thenReturn(new AuthorizationDetails());
        when(oAuthTokenReqMessageContext.getOauth2AccessTokenReqDTO()).thenReturn(oAuth2AccessTokenReqDTO);
        when(oAuth2AccessTokenReqDTO.getClientId()).thenReturn("test_client_id");
        when(oAuth2AccessTokenReqDTO.getRefreshToken()).thenReturn("test_refresh_token");

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolderMockedStatic =
                     mockStatic(OAuth2ServiceComponentHolder.class);
             MockedStatic<OAuth2Util> oAuth2UtilMockedStatic = mockStatic(OAuth2Util.class)) {

            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(oAuthServerConfiguration);
            oAuth2ServiceComponentHolderMockedStatic.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(oAuth2ServiceComponentHolder);
            oAuth2UtilMockedStatic.when(() -> OAuth2Util.getTenantId(anyString())).thenReturn(TENANT_ID);
            oAuth2UtilMockedStatic.when(() -> OAuth2Util.getAppInformationByClientId(anyString()))
                    .thenReturn(oAuthAppDO);

            RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
            refreshGrantHandler.init();
            assertTrue(refreshGrantHandler.validateGrant(oAuthTokenReqMessageContext));
            verify(oAuthTokenReqMessageContext).setTokenBinding(tokenBinding);
        }
    }

    @Test
    public void testValidateGrantLogsUnusableRefreshTokenState() throws Exception {

        mockDiagnosticLogging();

        Timestamp issuedTime = new Timestamp(System.currentTimeMillis());
        when(refreshTokenGrantProcessor.validateRefreshToken(any())).thenReturn(refreshTokenValidationDataDO);
        when(refreshTokenValidationDataDO.getAuthorizedUser()).thenReturn(new MockAuthenticatedUser("test_user"));
        when(refreshTokenValidationDataDO.getRefreshTokenState())
                .thenReturn(OAuthConstants.TokenStates.TOKEN_STATE_REVOKED);
        when(refreshTokenValidationDataDO.getTokenId()).thenReturn("token-id-1");
        when(refreshTokenValidationDataDO.getIssuedTime()).thenReturn(issuedTime);
        when(refreshTokenValidationDataDO.getValidityPeriodInMillis()).thenReturn(3600000L);
        when(oAuth2ServiceComponentHolder.getRefreshTokenGrantProcessor()).thenReturn(refreshTokenGrantProcessor);
        when(oAuthTokenReqMessageContext.getOauth2AccessTokenReqDTO()).thenReturn(oAuth2AccessTokenReqDTO);
        when(oAuth2AccessTokenReqDTO.getClientId()).thenReturn("test_client_id");
        when(oAuth2AccessTokenReqDTO.getRefreshToken()).thenReturn("test_refresh_token");

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolderMockedStatic =
                     mockStatic(OAuth2ServiceComponentHolder.class);
             MockedStatic<IdentityUtil> identityUtilMockedStatic = mockStatic(IdentityUtil.class)) {

            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(oAuthServerConfiguration);
            oAuth2ServiceComponentHolderMockedStatic.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(oAuth2ServiceComponentHolder);
            identityUtilMockedStatic.when(() -> IdentityUtil.isTokenLoggable(anyString())).thenReturn(false);

            RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
            refreshGrantHandler.init();
            try {
                refreshGrantHandler.validateGrant(oAuthTokenReqMessageContext);
                fail("Expected IdentityOAuth2Exception for a refresh token in REVOKED state");
            } catch (IdentityOAuth2Exception e) {
                assertEquals(e.getMessage(), "Invalid refresh token state");
            }

            DiagnosticLog diagnosticLog = captureLastDiagnosticLog();
            assertEquals(diagnosticLog.getResultStatus(), DiagnosticLog.ResultStatus.FAILED.name());
            assertEquals(diagnosticLog.getInput().get(OAuthConstants.LogConstants.InputKeys.REFRESH_TOKEN_STATE),
                    OAuthConstants.TokenStates.TOKEN_STATE_REVOKED,
                    "The state of the refresh token should be logged.");
            assertEquals(diagnosticLog.getInput().get(OAuthConstants.LogConstants.InputKeys.TOKEN_ID), "token-id-1");
            assertEquals(diagnosticLog.getInput()
                            .get(OAuthConstants.LogConstants.InputKeys.REFRESH_TOKEN_ISSUED_TIME),
                    issuedTime.toString(), "The issued time of the refresh token should be logged.");
            assertEquals(diagnosticLog.getInput()
                            .get(OAuthConstants.LogConstants.InputKeys.REFRESH_TOKEN_VALIDITY_PERIOD), 3600000L);
            assertNull(diagnosticLog.getInput().get(OAuthConstants.LogConstants.InputKeys.REFRESH_TOKEN_HASH),
                    "The refresh token hash must not be logged unless token logging is permitted.");
        }
    }

    @Test
    public void testValidateGrantSkipsDiagnosticLogWhenDiagnosticLogsDisabled() throws Exception {

        // No diagnostic log should be published when diagnostic logging is switched off for the tenant.
        loggerUtils = mockStatic(LoggerUtils.class);
        loggerUtils.when(LoggerUtils::isDiagnosticLogsEnabled).thenReturn(false);

        when(refreshTokenGrantProcessor.validateRefreshToken(any())).thenReturn(refreshTokenValidationDataDO);
        when(refreshTokenValidationDataDO.getAuthorizedUser()).thenReturn(new MockAuthenticatedUser("test_user"));
        when(refreshTokenValidationDataDO.getRefreshTokenState())
                .thenReturn(OAuthConstants.TokenStates.TOKEN_STATE_REVOKED);
        when(oAuth2ServiceComponentHolder.getRefreshTokenGrantProcessor()).thenReturn(refreshTokenGrantProcessor);
        when(oAuthTokenReqMessageContext.getOauth2AccessTokenReqDTO()).thenReturn(oAuth2AccessTokenReqDTO);
        when(oAuth2AccessTokenReqDTO.getClientId()).thenReturn("test_client_id");

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolderMockedStatic =
                     mockStatic(OAuth2ServiceComponentHolder.class)) {

            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(oAuthServerConfiguration);
            oAuth2ServiceComponentHolderMockedStatic.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(oAuth2ServiceComponentHolder);

            RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
            refreshGrantHandler.init();
            try {
                refreshGrantHandler.validateGrant(oAuthTokenReqMessageContext);
                fail("Expected IdentityOAuth2Exception for a refresh token in REVOKED state");
            } catch (IdentityOAuth2Exception e) {
                assertEquals(e.getMessage(), "Invalid refresh token state");
            }

            loggerUtils.verify(() -> LoggerUtils.triggerDiagnosticLogEvent(
                    any(DiagnosticLog.DiagnosticLogBuilder.class)), never());
        }
    }

    @Test
    public void testValidateGrantLogsRefreshTokenNotLatestAndTokenHashWhenLoggable() throws Exception {

        mockDiagnosticLogging();

        when(refreshTokenGrantProcessor.validateRefreshToken(any())).thenReturn(refreshTokenValidationDataDO);
        when(refreshTokenValidationDataDO.getAuthorizedUser()).thenReturn(new MockAuthenticatedUser("test_user"));
        when(refreshTokenValidationDataDO.getRefreshTokenState())
                .thenReturn(OAuthConstants.TokenStates.TOKEN_STATE_ACTIVE);
        when(refreshTokenGrantProcessor.isLatestRefreshToken(any(), any(), any())).thenReturn(false);
        when(oAuth2ServiceComponentHolder.getRefreshTokenGrantProcessor()).thenReturn(refreshTokenGrantProcessor);
        when(oAuthTokenReqMessageContext.getOauth2AccessTokenReqDTO()).thenReturn(oAuth2AccessTokenReqDTO);
        when(oAuth2AccessTokenReqDTO.getClientId()).thenReturn("test_client_id");
        when(oAuth2AccessTokenReqDTO.getRefreshToken()).thenReturn("test_refresh_token");

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolderMockedStatic =
                     mockStatic(OAuth2ServiceComponentHolder.class);
             MockedStatic<IdentityUtil> identityUtilMockedStatic = mockStatic(IdentityUtil.class)) {

            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(oAuthServerConfiguration);
            oAuth2ServiceComponentHolderMockedStatic.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(oAuth2ServiceComponentHolder);
            // Token logging is permitted, so the hash of the refresh token is expected in the log.
            identityUtilMockedStatic.when(() -> IdentityUtil.isTokenLoggable(anyString())).thenReturn(true);

            RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
            refreshGrantHandler.init();
            /* The grant is rejected for a refresh token which is not the latest. The diagnostic log is written
             before the cached token entries are cleared, so only the rejection itself is asserted here. */
            try {
                refreshGrantHandler.validateGrant(oAuthTokenReqMessageContext);
                fail("Expected IdentityOAuth2Exception when the refresh token is not the latest");
            } catch (IdentityOAuth2Exception e) {
                assertNotNull(e.getMessage());
            }

            DiagnosticLog diagnosticLog = captureLastDiagnosticLog();
            assertEquals(diagnosticLog.getResultStatus(), DiagnosticLog.ResultStatus.FAILED.name());
            assertTrue(diagnosticLog.getResultMessage().contains("not the currently valid refresh token"),
                    "The log should state that the refresh token is not the currently valid one.");
            /* Rotation is only one of the reasons this branch is reached, so it must not be stated as the cause. */
            assertTrue(diagnosticLog.getResultMessage().contains("no longer active"),
                    "The log should also offer the non rotation reason for the failure.");
            assertEquals(diagnosticLog.getInput().get(OAuthConstants.LogConstants.InputKeys.REFRESH_TOKEN_HASH),
                    DigestUtils.sha256Hex("test_refresh_token"),
                    "The hash of the refresh token should be logged when token logging is permitted.");
        }
    }

    /**
     * Test that a missing previous access token in the request context is reported as missing validation data
     * rather than as an expired refresh token, since the two have different causes.
     */
    @Test
    public void testIssueLogsMissingValidationDataSeparatelyFromExpiry() throws Exception {

        mockDiagnosticLogging();

        when(oAuthTokenReqMessageContext.getOauth2AccessTokenReqDTO()).thenReturn(oAuth2AccessTokenReqDTO);
        when(oAuthTokenReqMessageContext.getProperty(PREV_ACCESS_TOKEN)).thenReturn(null);
        when(oAuth2AccessTokenReqDTO.getClientId()).thenReturn("test_client_id");
        when(oAuth2AccessTokenReqDTO.getRefreshToken()).thenReturn("test_refresh_token");

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<IdentityUtil> identityUtilMockedStatic = mockStatic(IdentityUtil.class)) {

            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(oAuthServerConfiguration);
            identityUtilMockedStatic.when(() -> IdentityUtil.isTokenLoggable(anyString())).thenReturn(false);

            RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
            refreshGrantHandler.init();
            OAuth2AccessTokenRespDTO respDTO = refreshGrantHandler.issue(oAuthTokenReqMessageContext);

            assertTrue(respDTO.isError(), "An expired refresh token should produce an error response");
            assertEquals(respDTO.getErrorMsg(), "Refresh token is expired.");

            DiagnosticLog diagnosticLog = captureLastDiagnosticLog();
            assertEquals(diagnosticLog.getResultStatus(), DiagnosticLog.ResultStatus.FAILED.name());
            assertTrue(diagnosticLog.getResultMessage().contains("validation data of the refresh token is not "
                            + "available"),
                    "The log should state that the validation data of the refresh token is unavailable.");
            assertFalse(diagnosticLog.getResultMessage().contains("expired"),
                    "Missing validation data should not be reported as an expired refresh token.");
        }
    }

    /**
     * Test that an inactive access token behind a refresh token is reported, since this path returns the same
     * "Refresh token is expired." error as the expiry check but is reached from the token creation instead.
     */
    @Test
    public void testIssueLogsInactiveAccessTokenBehindTheRefreshToken() throws Exception {

        mockDiagnosticLogging();

        String clientId = "app1";
        String tenantDomain = "carbon.super";
        MockAuthenticatedUser user = new MockAuthenticatedUser("user");
        user.setTenantDomain(tenantDomain);

        when(mockOAuthApp.getTokenType()).thenReturn("JWT");
        when(mockOAuthApp.getOauthConsumerKey()).thenReturn(clientId);

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolderMockedStatic =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolderMockedStatic =
                     mockStatic(OAuth2ServiceComponentHolder.class);
             MockedStatic<AppInfoCache> appInfoCacheMockedStatic = mockStatic(AppInfoCache.class);
             MockedStatic<IdentityUtil> identityUtilMockedStatic = mockStatic(IdentityUtil.class)) {

            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(oAuthServerConfiguration);
            appInfoCacheMockedStatic.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(anyString(), anyString())).thenReturn(mockOAuthApp);
            oAuth2ServiceComponentHolderMockedStatic.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(oAuth2ServiceComponentHolder);
            oAuthComponentServiceHolderMockedStatic.when(OAuthComponentServiceHolder::getInstance)
                    .thenReturn(mockOAuthComponentServiceHolder);
            identityUtilMockedStatic.when(() -> IdentityUtil.isTokenLoggable(anyString())).thenReturn(false);

            when(mockOAuthComponentServiceHolder.getActionExecutorService()).thenReturn(mockActionExecutorService);
            when(mockActionExecutorService.isExecutionEnabled(any())).thenReturn(false);
            when(oAuth2ServiceComponentHolder.getRefreshTokenGrantProcessor()).thenReturn(refreshTokenGrantProcessor);

            when(oAuthTokenReqMessageContext.getOauth2AccessTokenReqDTO()).thenReturn(oAuth2AccessTokenReqDTO);
            when(oAuthTokenReqMessageContext.getProperty(PREV_ACCESS_TOKEN)).thenReturn(mockValidationBean);
            when(oAuthTokenReqMessageContext.getProperty(AccessTokenIssuer.OAUTH_APP_DO)).thenReturn(mockOAuthApp);
            when(oAuthTokenReqMessageContext.getAuthorizedUser()).thenReturn(user);
            when(oAuth2AccessTokenReqDTO.getClientId()).thenReturn(clientId);
            when(oAuth2AccessTokenReqDTO.getTenantDomain()).thenReturn(tenantDomain);

            // The refresh token itself is within its validity period, so the expiry check above is not the one hit.
            when(mockValidationBean.getIssuedTime()).thenReturn(Timestamp.from(Instant.now()));
            when(mockValidationBean.getValidityPeriodInMillis()).thenReturn(3600000L);
            when(mockValidationBean.getAccessTokenValidityInMillis()).thenReturn(10000L);
            when(mockValidationBean.getTokenId()).thenReturn("token-id-1");
            when(mockValidationBean.getAuthorizedUser()).thenReturn(user);
            when(refreshTokenGrantProcessor.createAccessTokenBean(any(), any(), any(), anyString()))
                    .thenThrow(new IllegalArgumentException(OAuth2Util.ACCESS_TOKEN_IS_NOT_ACTIVE_ERROR_MESSAGE));

            RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
            refreshGrantHandler.init();
            OAuth2AccessTokenRespDTO respDTO = refreshGrantHandler.issue(oAuthTokenReqMessageContext);

            assertTrue(respDTO.isError(), "An inactive access token should produce an error response");
            assertEquals(respDTO.getErrorMsg(), "Refresh token is expired.");

            DiagnosticLog diagnosticLog = captureLastDiagnosticLog();
            assertEquals(diagnosticLog.getResultStatus(), DiagnosticLog.ResultStatus.FAILED.name());
            assertEquals(diagnosticLog.getActionId(),
                    OAuthConstants.LogConstants.ActionIDs.VALIDATE_REFRESH_TOKEN);
            assertTrue(diagnosticLog.getResultMessage().contains("no longer active"),
                    "The log should state that the access token behind the refresh token is no longer active.");
            assertEquals(diagnosticLog.getInput().get(OAuthConstants.LogConstants.InputKeys.TOKEN_ID), "token-id-1");
        }
    }

    @DataProvider(name = "preIssueAccessTokenActionRefreshGrantTypeDataProvider")
    public Object[][] preIssueAccessTokenActionRefreshGrantTypeDataProvider() {

        // Grant type of the token being refreshed, the organization's token exchange setting, expected result.
        return new Object[][]{
                {OAuthConstants.GrantTypes.AUTHORIZATION_CODE, "false", true},
                {OAuthConstants.GrantTypes.PASSWORD, "false", true},
                {OAuthConstants.GrantTypes.REFRESH_TOKEN, "false", true},
                {OAuthConstants.GrantTypes.TOKEN_EXCHANGE, "true", true},
                {OAuthConstants.GrantTypes.TOKEN_EXCHANGE, "false", false},
                {OAuthConstants.GrantTypes.ORGANIZATION_SWITCH, "true", false}
        };
    }

    @Test(dataProvider = "preIssueAccessTokenActionRefreshGrantTypeDataProvider")
    public void testCheckExecutePreIssueAccessTokenActionsForRefreshedGrantType(String grantType,
                                                                               String tokenExchangeSetting,
                                                                               boolean expected) throws Exception {

        CompatibilitySettingGroup group = new CompatibilitySettingGroup();
        group.setSettingGroup("preIssueAccessTokenAction");
        group.addSetting("enableForTokenExchangeGrant", tokenExchangeSetting);
        CompatibilitySetting setting = new CompatibilitySetting();
        setting.addCompatibilitySetting(group);
        CompatibilitySettingsService compatibilitySettingsService = mock(CompatibilitySettingsService.class);
        when(compatibilitySettingsService.getCompatibilitySettingsByGroupAndSetting(
                "carbon.super", "preIssueAccessTokenAction", "enableForTokenExchangeGrant")).thenReturn(setting);

        OAuthComponentServiceHolder serviceHolder = OAuthComponentServiceHolder.getInstance();
        ActionExecutorService existingActionExecutorService = serviceHolder.getActionExecutorService();
        CompatibilitySettingsService existingCompatibilitySettingsService =
                serviceHolder.getCompatibilitySettingsService();
        serviceHolder.setActionExecutorService(mockActionExecutorService);
        serviceHolder.setCompatibilitySettingsService(compatibilitySettingsService);
        when(mockActionExecutorService.isExecutionEnabled(ActionType.PRE_ISSUE_ACCESS_TOKEN)).thenReturn(true);

        try (MockedStatic<OAuth2Util> oAuth2UtilMockedStatic = mockStatic(OAuth2Util.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtilMockedStatic = mockStatic(IdentityTenantUtil.class)) {
            OAuthAppDO jwtApp = new OAuthAppDO();
            jwtApp.setTokenType("JWT");
            oAuth2UtilMockedStatic.when(() -> OAuth2Util.getAppInformationByClientId("client-id", "carbon.super"))
                    .thenReturn(jwtApp);
            identityTenantUtilMockedStatic.when(IdentityTenantUtil::getLoginTenantId).thenReturn(-1234);
            identityTenantUtilMockedStatic.when(() -> IdentityTenantUtil.getTenantDomain(-1234))
                    .thenReturn("carbon.super");

            OAuth2AccessTokenReqDTO tokenReqDTO = new OAuth2AccessTokenReqDTO();
            tokenReqDTO.setClientId("client-id");
            tokenReqDTO.setTenantDomain("carbon.super");
            tokenReqDTO.setGrantType(OAuthConstants.GrantTypes.REFRESH_TOKEN);
            RefreshTokenValidationDataDO validationDataDO = new RefreshTokenValidationDataDO();
            validationDataDO.setGrantType(grantType);

            Method method = RefreshGrantHandler.class.getDeclaredMethod("checkExecutePreIssueAccessTokensActions",
                    RefreshTokenValidationDataDO.class, OAuthTokenReqMessageContext.class);
            method.setAccessible(true);
            assertEquals(method.invoke(new RefreshGrantHandler(), validationDataDO,
                    new OAuthTokenReqMessageContext(tokenReqDTO)), expected);
            if (!OAuthConstants.GrantTypes.TOKEN_EXCHANGE.equals(grantType)) {
                verify(compatibilitySettingsService, never())
                        .getCompatibilitySettingsByGroupAndSetting(anyString(), anyString(), anyString());
            }
        } finally {
            serviceHolder.setActionExecutorService(existingActionExecutorService);
            serviceHolder.setCompatibilitySettingsService(existingCompatibilitySettingsService);
        }
    }

    /**
     * Returns the diagnostic log built by the most recent triggerDiagnosticLogEvent invocation.
     */
    private DiagnosticLog captureLastDiagnosticLog() {

        ArgumentCaptor<DiagnosticLog.DiagnosticLogBuilder> captor =
                ArgumentCaptor.forClass(DiagnosticLog.DiagnosticLogBuilder.class);
        loggerUtils.verify(() -> LoggerUtils.triggerDiagnosticLogEvent(captor.capture()), atLeastOnce());
        return captor.getValue().build();
    }

    @Test
    public void testIssueToken() throws IdentityOAuth2Exception, OAuthSystemException {

        String userStoreDomain = "user-store-domain";
        String tenantDomain = "tenant-domain";
        String username = "user";
        String clientId = "app1";
        String userId = "user-id";
        MockAuthenticatedUser user1 = new MockAuthenticatedUser(username);
        user1.setUserStoreDomain(userStoreDomain);
        user1.setTenantDomain(tenantDomain);
        user1.setUserId(userId);
        user1.setFederatedUser(true);

        when(mockOAuthApp.getApplicationAccessTokenExpiryTime()).thenReturn(1000L);
        when(mockOAuthApp.getUserAccessTokenExpiryTime()).thenReturn(1000L);
        when(mockOAuthApp.getRefreshTokenExpiryTime()).thenReturn(1000L);
        when(mockOAuthApp.getTokenType()).thenReturn("JWT");
        when(mockOAuthApp.getOauthConsumerKey()).thenReturn(clientId);

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic = mockStatic(
                OAuthServerConfiguration.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolderMockedStatic = mockStatic(
                     OAuthComponentServiceHolder.class);

             MockedStatic<AppInfoCache> appInfoCacheMockedStatic = mockStatic(AppInfoCache.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtilMockedStatic = mockStatic(IdentityTenantUtil.class);
             MockedStatic<PrivilegedCarbonContext> privilegedCarbonContextMockedStatic = mockStatic(
                     PrivilegedCarbonContext.class);
             MockedStatic<OAuthTokenPersistenceFactory> oAuthTokenPersistenceFactoryMockedStatic = mockStatic(
                     OAuthTokenPersistenceFactory.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolderMockedStatic = mockStatic(
                     OAuth2ServiceComponentHolder.class);
             MockedConstruction<OAuthAppDAO> mocked = mockConstruction(OAuthAppDAO.class, (mock, context) -> {
                 // mock the method you want
                 when(mock.getAppInformation(anyString(), anyInt())).thenReturn(mockOAuthApp);
             }); MockedStatic<OAuthCache> oAuthCacheMockedStatic = mockStatic(OAuthCache.class);
             MockedStatic<AuthorizationGrantCache> authorizationGrantCacheMockedStatic = mockStatic(
                     AuthorizationGrantCache.class)) {
            oAuth2ServiceComponentHolderMockedStatic.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(oAuth2ServiceComponentHolder);
            oAuthCacheMockedStatic.when(OAuthCache::getInstance).thenReturn(mockOAuthCache);
            doNothing().when(mockOAuthCache).clearCacheEntry(any(), anyString());
            when(oAuth2ServiceComponentHolder.getAuthorizationDetailsService()).thenReturn(authorizationDetailsService);
            when(oAuth2ServiceComponentHolder.getRefreshTokenGrantProcessor()).thenReturn(refreshTokenGrantProcessor);
            authorizationGrantCacheMockedStatic.when(AuthorizationGrantCache::getInstance)
                    .thenReturn(mockAuthorizationGrantCache);
            when(mockAuthorizationGrantCache.getValueFromCacheByTokenId(any(), anyString())).thenReturn(null);
            when(mockAuthorizationGrantCache.getValueFromCacheByTokenId(any(), anyString(), anyString())).thenReturn(
                    new AuthorizationGrantCacheEntry());

            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(oAuthServerConfiguration);
            oAuthTokenPersistenceFactoryMockedStatic.when(OAuthTokenPersistenceFactory::getInstance)
                    .thenReturn(oAuthTokenPersistenceFactory);
            when(oAuthTokenPersistenceFactory.getAccessTokenDAOImpl(anyString())).thenReturn(mockAccessTokenDAO);
            PrivilegedCarbonContext carbonContext = mock(PrivilegedCarbonContext.class);
            privilegedCarbonContextMockedStatic.when(PrivilegedCarbonContext::getThreadLocalCarbonContext)
                    .thenReturn(carbonContext);
            when(carbonContext.getTenantDomain()).thenReturn("carbon.super");
            when(carbonContext.getTenantId()).thenReturn(-1234);

            identityTenantUtilMockedStatic.when((IdentityTenantUtil::resolveTenantDomain)).thenReturn(tenantDomain);
            when(oAuthServerConfiguration.getTimeStampSkewInSeconds()).thenReturn(10L);
            when(oAuthServerConfiguration.addAndReturnTokenIssuerInstance(anyString())).thenReturn(mockTokenIssuer);
            oAuthComponentServiceHolderMockedStatic.when(OAuthComponentServiceHolder::getInstance)
                    .thenReturn(mockOAuthComponentServiceHolder);
            appInfoCacheMockedStatic.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(anyString(), anyString())).thenReturn(mockOAuthApp);

            when(mockOAuthComponentServiceHolder.getActionExecutorService()).thenReturn(mockActionExecutorService);
            when(mockActionExecutorService.isExecutionEnabled(any())).thenReturn(false);

            when(oAuthTokenReqMessageContext.getProperty(PREV_ACCESS_TOKEN)).thenReturn(mockValidationBean);
            when(oAuthTokenReqMessageContext.getProperty(AccessTokenIssuer.OAUTH_APP_DO)).thenReturn(mockOAuthApp);
            when(oAuthTokenReqMessageContext.getAuthorizedUser()).thenReturn(user1);
            when(oAuthTokenReqMessageContext.getOauth2AccessTokenReqDTO()).thenReturn(oAuth2AccessTokenReqDTO);
            when(oAuth2AccessTokenReqDTO.getClientId()).thenReturn(clientId);
            when(oAuth2AccessTokenReqDTO.getTenantDomain()).thenReturn(tenantDomain);
            when(mockValidationBean.getAccessTokenValidityInMillis()).thenReturn(10000L);
            Timestamp currentTime = Timestamp.from(Instant.now());
            when(mockValidationBean.getIssuedTime()).thenReturn(currentTime);
            when(mockValidationBean.getAccessToken()).thenReturn("token0");
            when(mockValidationBean.getValidityPeriodInMillis()).thenReturn(currentTime.getTime() + 500);
            when(refreshTokenGrantProcessor.validateRefreshToken(any())).thenReturn(refreshTokenValidationDataDO);
            when(refreshTokenGrantProcessor.isLatestRefreshToken(any(), any(), any())).thenReturn(true);
            AccessTokenDO accessTokenDO = new AccessTokenDO();
            accessTokenDO.setIssuedTime(currentTime);
            accessTokenDO.setConsumerKey(clientId);
            accessTokenDO.setAccessToken("token");
            when(refreshTokenGrantProcessor.createAccessTokenBean(any(), any(), any(), anyString())).thenReturn(
                    accessTokenDO);
            when(mockTokenIssuer.getAccessTokenType()).thenReturn("JWT");
            doReturn("token").when(mockTokenIssuer).accessToken(any(OAuthTokenReqMessageContext.class));

            doNothing().when(mockAccessTokenDAO)
                    .invalidateAndCreateNewAccessToken(anyString(), anyString(), anyString(), anyString(), any(),
                            anyString(), anyString());

            when(mockValidationBean.getAuthorizedUser()).thenReturn(user1);
            when(mockValidationBean.getTokenId()).thenReturn("token_id_1");
            RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
            refreshGrantHandler.init();
            OAuth2AccessTokenRespDTO oAuth2AccessTokenRespDTO = refreshGrantHandler.issue(oAuthTokenReqMessageContext);

            doNothing().when(authorizationDetailsService)
                    .replaceAccessTokenAuthorizationDetails(anyString(), any(), any());
            assertEquals(oAuth2AccessTokenRespDTO.getAccessToken(), "token");

        }
    }

    @DataProvider(name = "appScopeValidatorsForRefreshGrantDataProvider")
    public Object[][] appScopeValidatorsForRefreshGrantDataProvider() {

        String[] granted = {"openid", "profile", "role_scope"};
        String[] requested = {"openid", "profile"};
        return new Object[][]{
                // config enabled, requested scopes, validator result, adds role scope, granted scopes,
                // expected result, expected scopes, expected validator invocations.
                // Config disabled: stock behaviour, validators are not executed.
                {false, requested, true, true, granted, true, requested, 0},
                // Config enabled with scope param: validators are executed and the added scope is kept.
                {true, requested, true, true, granted, true, new String[]{"openid", "profile", "role_scope"}, 1},
                // Config enabled without scope param: validators are executed and the granted scopes are kept.
                {true, null, true, false, granted, true, granted, 1},
                // Config enabled without scope param, validator rejects the request.
                {true, null, false, false, granted, false, null, 1},
                // Config enabled, validator rejects the request.
                {true, requested, false, false, granted, false, null, 1},
                // Config enabled, a scope that was never granted is still rejected.
                {true, new String[]{"openid", "address"}, true, true, granted, false, null, 1},
        };
    }

    @Test(dataProvider = "appScopeValidatorsForRefreshGrantDataProvider")
    public void testValidateScopeWithAppScopeValidators(boolean configEnabled, String[] requestedScopes,
                                                        boolean validatorResult, boolean validatorAddsScope,
                                                        String[] grantedScopes, boolean expectedResult,
                                                        String[] expectedScopes, int expectedValidatorCalls)
            throws Exception {

        OAuth2AccessTokenReqDTO tokenReqDTO = new OAuth2AccessTokenReqDTO();
        tokenReqDTO.setClientId("client-id");
        tokenReqDTO.setScope(requestedScopes);
        OAuthTokenReqMessageContext tokReqMsgCtx = new OAuthTokenReqMessageContext(tokenReqDTO);
        tokReqMsgCtx.setScope(grantedScopes);

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<Oauth2ScopeUtils> oauth2ScopeUtilsMockedStatic = mockStatic(Oauth2ScopeUtils.class)) {
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(oAuthServerConfiguration);
            when(oAuthServerConfiguration.isAppScopeValidatorsForRefreshGrantEnabled()).thenReturn(configEnabled);
            oauth2ScopeUtilsMockedStatic.when(() -> Oauth2ScopeUtils.validateByApplicationScopeValidator(
                    any(OAuthTokenReqMessageContext.class), any())).thenAnswer(invocation -> {
                if (validatorAddsScope) {
                    // Mimic a custom validator that adds a role based scope to the request.
                    OAuthTokenReqMessageContext ctx = invocation.getArgument(0);
                    String[] scopes = ctx.getOauth2AccessTokenReqDTO().getScope();
                    String[] withRoleScope = Arrays.copyOf(scopes, scopes.length + 1);
                    withRoleScope[scopes.length] = "role_scope";
                    ctx.getOauth2AccessTokenReqDTO().setScope(withRoleScope);
                }
                return validatorResult;
            });

            RefreshGrantHandler refreshGrantHandler = new RefreshGrantHandler();
            boolean result = refreshGrantHandler.validateScope(tokReqMsgCtx);

            assertEquals(result, expectedResult);
            if (expectedResult) {
                assertEquals(new HashSet<>(Arrays.asList(tokReqMsgCtx.getScope())),
                        new HashSet<>(Arrays.asList(expectedScopes)));
            }
            oauth2ScopeUtilsMockedStatic.verify(() -> Oauth2ScopeUtils.validateByApplicationScopeValidator(
                    any(OAuthTokenReqMessageContext.class), any()), times(expectedValidatorCalls));
        }
    }
}
