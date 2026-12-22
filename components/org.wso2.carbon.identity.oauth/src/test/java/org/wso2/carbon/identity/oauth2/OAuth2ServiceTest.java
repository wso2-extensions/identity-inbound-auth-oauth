/*
 * Copyright (c) 2017-2025, WSO2 LLC. (http://www.wso2.com).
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

package org.wso2.carbon.identity.oauth2;

import org.mockito.Mock;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.stubbing.Answer;
import org.mockito.testng.MockitoTestNGListener;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Listeners;
import org.testng.annotations.Test;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.action.execution.api.constant.ActionExecutionError;
import org.wso2.carbon.identity.action.execution.api.exception.ActionExecutionException;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils;
import org.wso2.carbon.identity.application.common.model.User;
import org.wso2.carbon.identity.base.IdentityException;
import org.wso2.carbon.identity.central.log.mgt.utils.LogConstants;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.event.services.IdentityEventService;
import org.wso2.carbon.identity.oauth.OAuthUtil;
import org.wso2.carbon.identity.oauth.cache.AppInfoCache;
import org.wso2.carbon.identity.oauth.cache.OAuthCache;
import org.wso2.carbon.identity.oauth.cache.OAuthCacheKey;
import org.wso2.carbon.identity.oauth.common.GrantType;
import org.wso2.carbon.identity.oauth.common.OAuth2ErrorCodes;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.common.exception.InvalidOAuthClientException;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDAO;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth.event.OAuthEventInterceptor;
import org.wso2.carbon.identity.oauth.internal.OAuthComponentServiceHolder;
import org.wso2.carbon.identity.oauth2.authz.AuthorizationHandlerManager;
import org.wso2.carbon.identity.oauth2.authz.handlers.ResponseTypeHandler;
import org.wso2.carbon.identity.oauth2.bean.OAuthClientAuthnContext;
import org.wso2.carbon.identity.oauth2.dao.AccessTokenDAO;
import org.wso2.carbon.identity.oauth2.dao.AccessTokenDAOImpl;
import org.wso2.carbon.identity.oauth2.dao.OAuthTokenPersistenceFactory;
import org.wso2.carbon.identity.oauth2.dao.TokenManagementDAOImpl;
import org.wso2.carbon.identity.oauth2.device.response.DeviceFlowResponseTypeRequestValidator;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenRespDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AuthorizeReqDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AuthorizeRespDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2ClientValidationResponseDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2TokenValidationRequestDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2TokenValidationResponseDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuthRevocationRequestDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuthRevocationResponseDTO;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.model.OAuth2Parameters;
import org.wso2.carbon.identity.oauth2.model.RefreshTokenValidationDataDO;
import org.wso2.carbon.identity.oauth2.token.AccessTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.bindings.TokenBinding;
import org.wso2.carbon.identity.oauth2.util.AuthzUtil;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.identity.openidconnect.internal.OpenIDConnectServiceComponentHolder;
import org.wso2.carbon.user.core.UserRealm;
import org.wso2.carbon.user.core.UserStoreManager;
import org.wso2.carbon.utils.multitenancy.MultitenantConstants;
import org.wso2.carbon.utils.multitenancy.MultitenantUtils;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import javax.servlet.http.HttpServletRequest;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.AssertJUnit.assertTrue;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Params.CLIENT_ID;
import static org.wso2.carbon.identity.oauth2.device.constants.Constants.RESPONSE_TYPE_DEVICE;
import static org.wso2.carbon.identity.openidconnect.model.Constants.REDIRECT_URI;
import static org.wso2.carbon.identity.openidconnect.model.Constants.RESPONSE_TYPE;

/**
 * This class tests the OAuth2Service class.
 */
@Listeners(MockitoTestNGListener.class)
@WithCarbonHome
public class OAuth2ServiceTest {

    @Mock
    private OAuth2AuthorizeReqDTO oAuth2AuthorizeReqDTO;

    @Mock
    private AuthorizationHandlerManager mockAuthorizationHandlerManager;

    @Mock
    private OAuth2AuthorizeRespDTO mockedOAuth2AuthorizeRespDTO;

    @Mock
    private OAuthAppDAO oAuthAppDAO;

    @Mock
    private AuthenticatedUser authenticatedUser;

    @Mock
    private OAuthEventInterceptor oAuthEventInterceptorProxy;

    @Mock
    private OAuthServerConfiguration oAuthServerConfiguration;

    @Mock
    private OAuthComponentServiceHolder mockOAuthComponentServiceHolder;

    @Mock
    private OAuthCache mockOAuthCache;

    @Mock
    private HttpServletRequest mockHttpServletRequest;

    @Mock
    private IdentityEventService mockIdentityEventService;

    private OAuth2Service oAuth2Service;
    private static final String clientId = "IbWwXLf5MnKSY6x6gnR_7gd7f1wa";
    private MockedStatic<LoggerUtils> loggerUtils;

    @BeforeMethod
    public void setUp() throws Exception {

        oAuth2Service = new OAuth2Service();
        setPrivateField(OAuthServerConfiguration.getInstance(), "timeStampSkewInSeconds", 3600L);
        loggerUtils = mockStatic(LoggerUtils.class);
        loggerUtils.when(LoggerUtils::isDiagnosticLogsEnabled).thenReturn(true);
        OpenIDConnectServiceComponentHolder.setIdentityEventService(mockIdentityEventService);
    }

    @AfterMethod
    public void tearDown() {

        loggerUtils.close();
    }

    /**
     * DataProvider: grantType, callbackUrl, tenantDomain, callbackURI
     */
    @DataProvider(name = "ValidateClientInfoDataProvider")
    public Object[][] validateClientDataProvider() {

        return new Object[][]{
                {UUID.randomUUID().toString(), "dummyGrantType", "dummyCallBackUrl", "carbon.super", -1234, null},
                {UUID.randomUUID().toString(), "dummyGrantType", "regexp=dummyCallBackUrl", "carbon.super", -1234,
                        "dummyCallBackUrl"},
                {UUID.randomUUID().toString(), "dummyGrantType", "dummyCallBackUrl", "carbon.super", -1234,
                        "dummyCallBackUrl"}
        };
    }

    @Test
    public void testAuthorize() throws Exception {

        try (MockedStatic<AuthorizationHandlerManager> authorizationHandlerManager = mockStatic(
                AuthorizationHandlerManager.class)) {
            authorizationHandlerManager.when(
                    AuthorizationHandlerManager::getInstance).thenReturn(this.mockAuthorizationHandlerManager);
            when(this.mockAuthorizationHandlerManager.handleAuthorization((OAuth2AuthorizeReqDTO) any())).
                    thenReturn(mockedOAuth2AuthorizeRespDTO);
            OAuth2AuthorizeRespDTO oAuth2AuthorizeRespDTO = oAuth2Service.authorize(oAuth2AuthorizeReqDTO);
            assertNotNull(oAuth2AuthorizeRespDTO);
        }
    }

    @Test
    public void testAuthorizeWithException() throws IdentityOAuth2Exception {

        try (MockedStatic<AuthorizationHandlerManager> authorizationHandlerManager = mockStatic(
                AuthorizationHandlerManager.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(-1234);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(-1234)).thenReturn("carbon.super");
            String callbackUrl = "dummyCallBackUrl";
            when(oAuth2AuthorizeReqDTO.getCallbackUrl()).thenReturn(callbackUrl);
            authorizationHandlerManager.when(AuthorizationHandlerManager::getInstance)
                    .thenThrow(new IdentityOAuth2Exception
                            ("Error while creating AuthorizationHandlerManager instance"));
            OAuth2AuthorizeRespDTO oAuth2AuthorizeRespDTO = oAuth2Service.authorize(oAuth2AuthorizeReqDTO);
            assertNotNull(oAuth2AuthorizeRespDTO);
        }
    }

    @Test(dataProvider = "ValidateClientInfoDataProvider")
    public void testValidateClientInfo(String clientId, String grantType, String callbackUrl, String tenantDomain,
                                       int tenantId, String callbackURI) throws Exception {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            getOAuthAppDO(clientId, grantType, callbackUrl, tenantDomain, tenantId, identityTenantUtil, oAuth2Util);
            when(mockHttpServletRequest.getParameter(CLIENT_ID)).thenReturn(clientId);
            when(mockHttpServletRequest.getParameter(REDIRECT_URI)).thenReturn(callbackURI);
            when(mockHttpServletRequest.getParameter(RESPONSE_TYPE)).thenReturn("code");
            OAuth2ClientValidationResponseDTO oAuth2ClientValidationResponseDTO = oAuth2Service.
                    validateClientInfo(mockHttpServletRequest);
            assertNotNull(oAuth2ClientValidationResponseDTO);
            assertTrue(oAuth2ClientValidationResponseDTO.isValidClient());
        }
    }

    @Test
    public void testValidateClientInfoWithInvalidCallbackURL() throws Exception {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            String clientId = UUID.randomUUID().toString();
            getOAuthAppDO(clientId, "dummyGrantType", "dummyCallBackUrl", "carbon.super", -1234, identityTenantUtil,
                    oAuth2Util);
            when(mockHttpServletRequest.getParameter(CLIENT_ID)).thenReturn(clientId);
            when(mockHttpServletRequest.getParameter(REDIRECT_URI)).thenReturn("dummyCallBackURI");
            when(mockHttpServletRequest.getParameter(RESPONSE_TYPE)).thenReturn("code");
            OAuth2ClientValidationResponseDTO oAuth2ClientValidationResponseDTO = oAuth2Service.
                    validateClientInfo(mockHttpServletRequest);
            assertEquals(oAuth2ClientValidationResponseDTO.getErrorCode(), OAuth2ErrorCodes.INVALID_CALLBACK);
        }
    }

    /**
     * DataProvider: registered callback URI, callback URI, valid
     */
    @DataProvider(name = "ValidateCallbackURIDataProvider")
    public Object[][] validateCallbackURIDataProvider() {

        return new Object[][]{
                // Regular redirect URL registered.
                {"https://sampleapp.com/callback", "https://sampleapp.com/callback", true},
                {"https://sampleapp.com/callback", "https://127.0.0.1:8080/callback", false},

                // Simple regex based registered callback URI.
                {"regexp=(https://((sampleapp.com)|(127.0.0.1:8000))(/callback))",
                        "https://sampleapp.com/callback", true},
                {"regexp=(https://((sampleapp.com)|(sampleapp2.com))(/callback))",
                        "https://sampleapp2.com/callback", true},
        };
    }

    @Test(dataProvider = "ValidateCallbackURIDataProvider")
    public void testValidateCallbackURI(String registeredCallbackURI, String callbackURI, boolean valid)
            throws Exception {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            String clientId = UUID.randomUUID().toString();
            getOAuthAppDO(clientId, "dummyGrantType", registeredCallbackURI, "carbon.super", -1234, identityTenantUtil,
                    oAuth2Util);
            when(mockHttpServletRequest.getParameter(CLIENT_ID)).thenReturn(clientId);
            when(mockHttpServletRequest.getParameter(REDIRECT_URI)).thenReturn(callbackURI);
            when(mockHttpServletRequest.getParameter(RESPONSE_TYPE)).thenReturn("code");
            OAuth2ClientValidationResponseDTO oAuth2ClientValidationResponseDTO = oAuth2Service.
                    validateClientInfo(mockHttpServletRequest);
            if (!valid) {
                assertEquals(oAuth2ClientValidationResponseDTO.getErrorCode(), OAuth2ErrorCodes.INVALID_CALLBACK);
            } else {
                assertNotEquals(oAuth2ClientValidationResponseDTO.getErrorCode(), OAuth2ErrorCodes.INVALID_CALLBACK);
            }
        }
    }

    @Test
    public void testValidateClientInfoWithDeviceResponseType() throws Exception {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            String clientId = UUID.randomUUID().toString();
            getOAuthAppDO(clientId, "dummyGrantType", null, "carbon.super", -1234, identityTenantUtil, oAuth2Util);
            OAuth2ServiceComponentHolder.getInstance().addResponseTypeRequestValidator(
                    new DeviceFlowResponseTypeRequestValidator());
            when(mockHttpServletRequest.getParameter(CLIENT_ID)).thenReturn(clientId);
            when(mockHttpServletRequest.getParameter(REDIRECT_URI)).thenReturn(null);
            when(mockHttpServletRequest.getParameter(RESPONSE_TYPE)).thenReturn(RESPONSE_TYPE_DEVICE);
            OAuth2ClientValidationResponseDTO oAuth2ClientValidationResponseDTO = oAuth2Service.
                    validateClientInfo(mockHttpServletRequest);
            assertNotNull(oAuth2ClientValidationResponseDTO);
            assertTrue(oAuth2ClientValidationResponseDTO.isValidClient());
        }
    }

    @Test
    public void testValidateClientInfoWithEmptyGrantTypes() throws Exception {

        try (MockedStatic<FrameworkUtils> frameworkUtils = mockStatic(FrameworkUtils.class)) {
            try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
                 MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
                frameworkUtils.when(FrameworkUtils::getLoginTenantDomainFromContext).thenReturn("dummyTenantDomain");
                getOAuthAppDO(clientId, null, "dummyCallbackUrl", "dummyTenantDomain", 1, identityTenantUtil,
                        oAuth2Util);
                when(mockHttpServletRequest.getParameter(CLIENT_ID)).thenReturn(clientId);
                when(mockHttpServletRequest.getParameter(REDIRECT_URI)).thenReturn("dummyCallBackUrl");
                when(mockHttpServletRequest.getParameter(RESPONSE_TYPE)).thenReturn("code");
                OAuth2ClientValidationResponseDTO oAuth2ClientValidationResponseDTO = oAuth2Service.
                        validateClientInfo(mockHttpServletRequest);
                ;
                assertEquals(oAuth2ClientValidationResponseDTO.getErrorCode(), OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
            }
        }
    }

    @DataProvider(name = "HybridFlowValidationDataProvider")
    public Object[][] hybridFlowValidationDataProvider() {

        return new Object[][]{
                // Valid hybrid flow
                {true, "code token", "code token",
                        true, null, null},

                // Valid hybrid flow
                {true, "code token,code id_token", "code token",
                        true, null, null},

                // Hybrid flow disabled
                {false, "code token", "code token",
                        false, OAuth2ErrorCodes.INVALID_CLIENT, "Hybrid flow is not enabled for the application."},

                // Hybrid flow enabled but configured response type is null.
                {true, null, "code id_token token",
                        false, OAuth2ErrorCodes.INVALID_CLIENT, "No hybrid flow response types are configured " +
                        "for the application with client ID: testClient."},

                // Hybrid flow enabled but configured response type is empty.
                {true, "", "code id_token token",
                        false, OAuth2ErrorCodes.INVALID_CLIENT, "No hybrid flow response types are configured " +
                        "for the application with client ID: testClient."},

                // Hybrid flow enabled but configured response type is different than requested.
                {true, "code id_token token", "code token",
                        false, OAuth2ErrorCodes.INVALID_CLIENT, "invalid.response.type.for.hybrid.flow"},

                {true, "code id_token token, code id_token", "code token",
                        false, OAuth2ErrorCodes.INVALID_CLIENT, "invalid.response.type.for.hybrid.flow"}
        };
    }

    @Test(dataProvider = "HybridFlowValidationDataProvider")
    public void testValidateHybridFlow(boolean hybridFlowEnabled, String hybridFlowResponseType, String responseType,
                                       boolean expectedValidClient, String expectedErrorCode,
                                       String expectedErrorMsg) throws Exception {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {

            String clientId = "testClient";
            String callbackUrl = "dummyCallBackUrl";

            // Set up the mocked OAuthAppDO
            OAuthAppDO oAuthAppDO = getOAuthAppDO(clientId, "dummyGrantType",
                    callbackUrl, "carbon.super", -1234, identityTenantUtil, oAuth2Util);
            oAuthAppDO.setHybridFlowEnabled(hybridFlowEnabled);
            oAuthAppDO.setHybridFlowResponseType(hybridFlowResponseType);
            oAuthAppDO.setOauthConsumerKey(clientId);

            // Mock static utility methods
            identityUtil.when(() -> IdentityUtil.getProperty(OAuthConstants
                    .ENABLE_HYBRID_FLOW_APPLICATION_LEVEL_VALIDATION)).thenReturn("true");
            oAuth2Util.when(() -> OAuth2Util.isHybridResponseType(anyString())).thenCallRealMethod();

            // Mock request parameters
            when(mockHttpServletRequest.getParameter(CLIENT_ID)).thenReturn(clientId);
            when(mockHttpServletRequest.getParameter(REDIRECT_URI)).thenReturn(callbackUrl);
            when(mockHttpServletRequest.getParameter(RESPONSE_TYPE)).thenReturn(responseType);

            // Call the service
            OAuth2ClientValidationResponseDTO oAuth2ClientValidationResponseDTO = oAuth2Service
                    .validateClientInfo(mockHttpServletRequest);

            // Assert results
            assertNotNull(oAuth2ClientValidationResponseDTO);
            assertEquals(oAuth2ClientValidationResponseDTO.isValidClient(), expectedValidClient);

            if (!expectedValidClient) {
                assertEquals(oAuth2ClientValidationResponseDTO.getErrorCode(), expectedErrorCode);
                assertEquals(oAuth2ClientValidationResponseDTO.getErrorMsg(), expectedErrorMsg);
            }
        }
    }

    private OAuthAppDO getOAuthAppDO(String clientId, String grantType, String callbackUrl, String tenantDomain,
                                     int tenantId, MockedStatic<IdentityTenantUtil> identityTenantUtil,
                                     MockedStatic<OAuth2Util> oAuth2Util)
            throws Exception {

        identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(tenantDomain)).thenReturn(tenantId);
        identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(tenantId)).thenReturn(tenantDomain);
        identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(tenantId);
        lenient().when(authenticatedUser.getTenantDomain()).thenReturn(tenantDomain);

        OAuthAppDO oAuthAppDO = new OAuthAppDO();
        oAuthAppDO.setGrantTypes(grantType);
        oAuthAppDO.setApplicationName("dummyName");
        oAuthAppDO.setState("ACTIVE");
        oAuthAppDO.setCallbackUrl(callbackUrl);
        oAuthAppDO.setAppOwner(new AuthenticatedUser());
        oAuth2Util.when(() -> OAuth2Util.getTenantDomainOfOauthApp(clientId, tenantDomain)).thenReturn(tenantDomain);
        oAuth2Util.when(() -> OAuth2Util.getAppInformationByClientId(clientId, tenantDomain)).thenReturn(oAuthAppDO);
        return oAuthAppDO;
    }

    @Test
    public void testValidateClientInfoWithInvalidClientId() throws Exception {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(
                    OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(null, -1234)).thenReturn(null);
                    })) {
                identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(-1234);
                identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(-1234)).thenReturn("carbon.super");
                identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(-1234);
                when(mockHttpServletRequest.getParameter(CLIENT_ID)).thenReturn(null);
                when(mockHttpServletRequest.getParameter(REDIRECT_URI)).thenReturn("dummyCallbackUrI");
                when(mockHttpServletRequest.getParameter(RESPONSE_TYPE)).thenReturn("code");
                OAuth2ClientValidationResponseDTO oAuth2ClientValidationResponseDTO = oAuth2Service.
                        validateClientInfo(mockHttpServletRequest);
                assertNotNull(oAuth2ClientValidationResponseDTO);
                assertEquals(oAuth2ClientValidationResponseDTO.getErrorCode(), "invalid_client");
                assertFalse(oAuth2ClientValidationResponseDTO.isValidClient());
            }
        }
    }

    @DataProvider(name = "InvalidAppStatDataProvider")
    public Object[][] invalidAppStateDataProvider() {

        return new Object[][]{
                {null},
                {"dummyAppState"}
        };
    }

    @Test(dataProvider = "InvalidAppStatDataProvider")
    public void testValidateClientInfoWithInvalidAppState(String appState) throws Exception {

        try (MockedStatic<FrameworkUtils> frameworkUtils = mockStatic(FrameworkUtils.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            frameworkUtils.when(FrameworkUtils::getLoginTenantDomainFromContext).thenReturn("dummyTenantDomain");
            try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
                OAuthAppDO oAuthAppDO =
                        getOAuthAppDO(clientId, "dummyGrantType", "dummyCallbackUrl", "dummyTenantDomain", 1,
                                identityTenantUtil, oAuth2Util);
                oAuthAppDO.setState(appState);
                AppInfoCache.getInstance().addToCache(clientId, oAuthAppDO);
                when(mockHttpServletRequest.getParameter(CLIENT_ID)).thenReturn(clientId);
                when(mockHttpServletRequest.getParameter(REDIRECT_URI)).thenReturn("dummyCallbackUrI");
                when(mockHttpServletRequest.getParameter(RESPONSE_TYPE)).thenReturn("code");
                OAuth2ClientValidationResponseDTO oAuth2ClientValidationResponseDTO = oAuth2Service.
                        validateClientInfo(mockHttpServletRequest);
                assertNotNull(oAuth2ClientValidationResponseDTO);
                assertEquals(oAuth2ClientValidationResponseDTO.getErrorCode(), OAuth2ErrorCodes.INVALID_CLIENT);
                assertFalse(oAuth2ClientValidationResponseDTO.isValidClient());
            }
        }
    }

    @Test
    public void testInvalidOAuthClientException() throws Exception {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(
                    OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(clientId, 1)).thenThrow
                                (new InvalidOAuthClientException(
                                        "Cannot find an application associated with the given consumer key"));
                    })) {
                String callbackUrI = "dummyCallBackURI";

                identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(1);
                identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(1)).thenReturn("test.tenant");
                identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(1);

                when(mockHttpServletRequest.getParameter(CLIENT_ID)).thenReturn(clientId);
                when(mockHttpServletRequest.getParameter(REDIRECT_URI)).thenReturn(callbackUrI);
                when(mockHttpServletRequest.getParameter(RESPONSE_TYPE)).thenReturn("code");
                OAuth2ClientValidationResponseDTO oAuth2ClientValidationResponseDTO = oAuth2Service.
                        validateClientInfo(mockHttpServletRequest);
                assertNotNull(oAuth2ClientValidationResponseDTO);
                assertEquals(oAuth2ClientValidationResponseDTO.getErrorCode(), OAuth2ErrorCodes.INVALID_CLIENT);
                assertFalse(oAuth2ClientValidationResponseDTO.isValidClient());
            }
        }
    }

    @Test
    public void testIdentityOAuth2Exception() throws Exception {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(
                    OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(clientId, 1)).thenThrow
                                (new IdentityOAuth2Exception("Error while retrieving the app information"));
                    })) {
                String callbackUrI = "dummyCallBackURI";
                identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(1);
                identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(1)).thenReturn("test.tenant");
                identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(1);

                when(mockHttpServletRequest.getParameter(CLIENT_ID)).thenReturn(clientId);
                when(mockHttpServletRequest.getParameter(REDIRECT_URI)).thenReturn(callbackUrI);
                when(mockHttpServletRequest.getParameter(RESPONSE_TYPE)).thenReturn("code");
                OAuth2ClientValidationResponseDTO oAuth2ClientValidationResponseDTO = oAuth2Service.
                        validateClientInfo(mockHttpServletRequest);
                assertNotNull(oAuth2ClientValidationResponseDTO);
                assertEquals(oAuth2ClientValidationResponseDTO.getErrorCode(), OAuth2ErrorCodes.SERVER_ERROR);
                assertFalse(oAuth2ClientValidationResponseDTO.isValidClient());
            }
        }
    }

    @Test
    public void testIssueAccessToken() throws IdentityException {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setOauthConsumerKey(clientId);

        try (MockedStatic<AccessTokenIssuer> accessTokenIssuer = mockStatic(AccessTokenIssuer.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ComponentServiceHolder =
                     mockStatic(OAuth2ServiceComponentHolder.class)) {
            OAuth2AccessTokenRespDTO tokenRespDTO = new OAuth2AccessTokenRespDTO();
            AccessTokenIssuer mockAccessTokenIssuer = mock(AccessTokenIssuer.class);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(-1234)).thenReturn("carbon.super");
            oAuth2Util.when(() -> OAuth2Util.getAppInformationByClientId(clientId))
                    .thenReturn(appDO);
            oAuth2ComponentServiceHolder.when(OAuth2ServiceComponentHolder::getIdentityEventService)
                    .thenReturn(mockIdentityEventService);
            accessTokenIssuer.when(AccessTokenIssuer::getInstance).thenReturn(mockAccessTokenIssuer);
            when(mockAccessTokenIssuer.issue(any(OAuth2AccessTokenReqDTO.class))).thenReturn(tokenRespDTO);
            assertNotNull(oAuth2Service.issueAccessToken(new OAuth2AccessTokenReqDTO()));
        }
    }

    /**
     * DataProvider: Exceptions,ErrorMsg
     */
    @DataProvider(name = "ExceptionForIssueAccessToken")
    public Object[][] createExceptions() {

        return new Object[][]{
                {new IdentityOAuth2Exception(""), "server_error"},
                {new InvalidOAuthClientException(""), "invalid_client"},
                {new IdentityOAuth2ClientException("access_denied", ""), "access_denied"}
        };
    }

    @Test(dataProvider = "ExceptionForIssueAccessToken")
    public void testExceptionForIssueAccesstoken(Object exception, String errorMsg) throws IdentityException {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<AccessTokenIssuer> accessTokenIssuer = mockStatic(AccessTokenIssuer.class)) {
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(-1234);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(-1234)).thenReturn("carbon.super");
            AccessTokenIssuer mockAccessTokenIssuer = mock(AccessTokenIssuer.class);
            accessTokenIssuer.when(AccessTokenIssuer::getInstance).thenReturn(mockAccessTokenIssuer);
            when(mockAccessTokenIssuer.issue(any(OAuth2AccessTokenReqDTO.class)))
                    .thenThrow((Exception) exception);
            assertEquals(oAuth2Service.issueAccessToken(new OAuth2AccessTokenReqDTO())
                    .getErrorCode(), errorMsg);
        }
    }

    @DataProvider(name = "TenantActionFailureDataProvider")
    public Object[][] tenantActionFailureDataProvider() {

        Exception endpointFailure = new IdentityOAuth2Exception("Error occurred while executing pre issue access " +
                "token actions.", new ActionExecutionException("Received an invalid or unexpected response.",
                ActionExecutionError.ENDPOINT_FAILURE));
        Exception otherActionFailure = new IdentityOAuth2Exception("Error occurred while executing pre issue " +
                "access token actions.", new ActionExecutionException("Error occurred while retrieving actions."));
        return new Object[][]{
                {true, endpointFailure, true},
                {false, endpointFailure, false},
                {true, otherActionFailure, false},
                {true, new IdentityOAuth2Exception("Server error."), false}
        };
    }

    @Test(dataProvider = "TenantActionFailureDataProvider")
    public void testIsTenantActionFailure(boolean skipServerLog, Exception exception, boolean expected)
            throws Exception {

        loggerUtils.when(() -> LoggerUtils.isServerLogSkipped(LogConstants.TENANT_CONNECTION_ACTION))
                .thenReturn(skipServerLog);
        Method method = OAuth2Service.class.getDeclaredMethod("isTenantActionFailure", Throwable.class);
        method.setAccessible(true);
        assertEquals(method.invoke(null, exception), expected);
    }

    @Test
    public void testIssueAccessTokenWithSkippedActionFailure() throws IdentityException {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<AccessTokenIssuer> accessTokenIssuer = mockStatic(AccessTokenIssuer.class)) {
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(-1234);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(-1234)).thenReturn("carbon.super");
            loggerUtils.when(() -> LoggerUtils.isServerLogSkipped(LogConstants.TENANT_CONNECTION_ACTION))
                    .thenReturn(true);
            AccessTokenIssuer mockAccessTokenIssuer = mock(AccessTokenIssuer.class);
            accessTokenIssuer.when(AccessTokenIssuer::getInstance).thenReturn(mockAccessTokenIssuer);
            when(mockAccessTokenIssuer.issue(any(OAuth2AccessTokenReqDTO.class))).thenThrow(
                    new IdentityOAuth2Exception("Error occurred while executing pre issue access token actions.",
                            new ActionExecutionException("Received an invalid or unexpected response.",
                                    ActionExecutionError.ENDPOINT_FAILURE)));
            // The request still fails as a server error; only the server log level changes.
            assertEquals(oAuth2Service.issueAccessToken(new OAuth2AccessTokenReqDTO()).getErrorCode(),
                    "server_error");
        }
    }

    @Test
    public void testIsPKCESupportEnabled() {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            oAuth2Util.when(OAuth2Util::isPKCESupportEnabled).thenReturn(true);
            assertTrue(oAuth2Service.isPKCESupportEnabled());
        }
    }

    /**
     * DataProvider: grantType, token state
     */
    @DataProvider(name = "RefreshTokenWithDifferentFlows")
    public Object[][] createRefreshtoken() {

        return new Object[][]{
                {GrantType.REFRESH_TOKEN.toString(), OAuthConstants.TokenStates.TOKEN_STATE_ACTIVE},
                {GrantType.REFRESH_TOKEN.toString(), null},
                {null, null},
                {GrantType.REFRESH_TOKEN.toString(), OAuthConstants.TokenStates.TOKEN_STATE_EXPIRED},
        };
    }

    @Test(dataProvider = "RefreshTokenWithDifferentFlows")
    public void testRevokeTokenByOAuthClientWithRefreshToken(String grantType, String tokenState) throws Exception {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class);) {
            setUpRevokeToken(oAuthComponentServiceHolder, oAuth2Util, oAuthUtil);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(-1234);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(-1234)).thenReturn("carbon.super");
            RefreshTokenValidationDataDO refreshTokenValidationDataDO = new RefreshTokenValidationDataDO();
            refreshTokenValidationDataDO.setGrantType(GrantType.REFRESH_TOKEN.toString());
            refreshTokenValidationDataDO.setAccessToken("testAccessToken");
            refreshTokenValidationDataDO.setAuthorizedUser(authenticatedUser);
            refreshTokenValidationDataDO.setScope(new String[]{"test"});
            refreshTokenValidationDataDO.setRefreshTokenState(tokenState);
            refreshTokenValidationDataDO.setTokenBindingReference("dummyReference");
            refreshTokenValidationDataDO.setUserType(OAuthConstants.UserType.APPLICATION_USER);

            OAuthTokenPersistenceFactory oAuthTokenPersistenceFactory = OAuthTokenPersistenceFactory.getInstance();
            TokenManagementDAOImpl mockTokenManagementDAOImpl = mock(TokenManagementDAOImpl.class);
            setPrivateField(oAuthTokenPersistenceFactory, "managementDAO", mockTokenManagementDAOImpl);
            AccessTokenDAOImpl mockAccessTokenDAOImpl = mock(AccessTokenDAOImpl.class);
            setPrivateField(oAuthTokenPersistenceFactory, "tokenDAO", mockAccessTokenDAOImpl);
            when(mockTokenManagementDAOImpl.validateRefreshToken(any(), any()))
                    .thenReturn(refreshTokenValidationDataDO);

            OAuthRevocationRequestDTO revokeRequestDTO = new OAuthRevocationRequestDTO();
            revokeRequestDTO.setConsumerKey("testConsumerKey");
            revokeRequestDTO.setToken("testToken");
            revokeRequestDTO.setTokenType(grantType);
            OAuthClientAuthnContext oAuthClientAuthnContext = new OAuthClientAuthnContext();
            oAuthClientAuthnContext.setAuthenticated(true);
            oAuthClientAuthnContext.setErrorCode("dummyErrorCode");
            revokeRequestDTO.setOauthClientAuthnContext(oAuthClientAuthnContext);
            assertFalse(oAuth2Service.revokeTokenByOAuthClient(revokeRequestDTO).isError());
            if (GrantType.REFRESH_TOKEN.toString().equals(grantType) &&
                    OAuthConstants.TokenStates.TOKEN_STATE_ACTIVE.equals(tokenState)) {
                // The cache entry of the user type of the revoked token is cleared.
                oAuthUtil.verify(() -> OAuthUtil.clearOAuthCacheWithUserType(eq("testConsumerKey"),
                        eq(authenticatedUser), any(), eq("dummyReference"),
                        eq(OAuthConstants.UserType.APPLICATION_USER)));
            }
        }
    }

    @Test
    public void testRevokeTokenByOAuthClientWithAccessToken() throws Exception {

        try (MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            setUpRevokeToken(oAuthComponentServiceHolder, oAuth2Util, oAuthUtil);
            AccessTokenDO accessTokenDO = getAccessToken();
            TokenBinding tokenBinding = new TokenBinding();
            tokenBinding.setBindingReference("dummyReference");
            accessTokenDO.setTokenBinding(tokenBinding);
            accessTokenDO.setTokenType(OAuthConstants.UserType.APPLICATION_USER);
            when(OAuth2Util.findAccessToken(anyString(), anyBoolean())).thenReturn(accessTokenDO);

            OAuthTokenPersistenceFactory oAuthTokenPersistenceFactory = OAuthTokenPersistenceFactory.getInstance();
            TokenManagementDAOImpl mockTokenManagementDAOImpl = mock(TokenManagementDAOImpl.class);
            setPrivateField(oAuthTokenPersistenceFactory, "managementDAO", mockTokenManagementDAOImpl);
            AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
            setPrivateField(oAuthTokenPersistenceFactory, "tokenDAO", mockAccessTokenDAO);
            identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(3);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(3)).thenReturn("myorg");

            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            when(OAuth2Util.getAppInformationByClientId(anyString(), anyString())).thenReturn(oAuthAppDO);

            OAuthRevocationRequestDTO revokeRequestDTO = getOAuthRevocationRequestDTO();
            oAuth2Service.revokeTokenByOAuthClient(revokeRequestDTO);
            assertFalse(oAuth2Service.revokeTokenByOAuthClient(revokeRequestDTO).isError());
            // The cache entries of the user type of the revoked token are cleared.
            oAuthUtil.verify(() -> OAuthUtil.clearOAuthCacheWithUserType(any(), eq(accessTokenDO.getAuthzUser()),
                    any(), eq("dummyReference"), eq(OAuthConstants.UserType.APPLICATION_USER)), atLeastOnce());
            oAuthUtil.verify(() -> OAuthUtil.clearOAuthCacheWithUserType(any(), eq(accessTokenDO.getAuthzUser()),
                    any(), eq(OAuthConstants.UserType.APPLICATION_USER)), atLeastOnce());
        }
    }

    @Test
    public void testRevokeTokenByOAuthClientWithAccessTokenAndAppResidentOrgId() throws Exception {

        try (MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            setUpRevokeToken(oAuthComponentServiceHolder, oAuth2Util, oAuthUtil);
            AccessTokenDO accessTokenDO = getAccessToken();
            TokenBinding tokenBinding = new TokenBinding();
            tokenBinding.setBindingReference("dummyReference");
            accessTokenDO.setTokenBinding(tokenBinding);
            accessTokenDO.setTenantID(3);
            when(OAuth2Util.findAccessToken(anyString(), anyBoolean())).thenReturn(accessTokenDO);

            OAuthTokenPersistenceFactory oAuthTokenPersistenceFactory = OAuthTokenPersistenceFactory.getInstance();
            TokenManagementDAOImpl mockTokenManagementDAOImpl = mock(TokenManagementDAOImpl.class);
            setPrivateField(oAuthTokenPersistenceFactory, "managementDAO", mockTokenManagementDAOImpl);
            AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
            setPrivateField(oAuthTokenPersistenceFactory, "tokenDAO", mockAccessTokenDAO);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(3)).thenReturn("myorg");

            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            when(OAuth2Util.getAppInformationByClientId(anyString(), anyString())).thenReturn(oAuthAppDO);

            PrivilegedCarbonContext.getThreadLocalCarbonContext().setApplicationResidentOrganizationId("1234");

            OAuthRevocationRequestDTO revokeRequestDTO = getOAuthRevocationRequestDTO();
            oAuth2Service.revokeTokenByOAuthClient(revokeRequestDTO);
            assertFalse(oAuth2Service.revokeTokenByOAuthClient(revokeRequestDTO).isError());
        } finally {
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setApplicationResidentOrganizationId(null);
        }
    }

    @Test
    public void testRevokeTokenByOAuthClientWithAccessTokenForSubOrgFederatedLogin() throws Exception {

        try (MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            setUpRevokeToken(oAuthComponentServiceHolder, oAuth2Util, oAuthUtil);
            AccessTokenDO accessTokenDO = getAccessToken();
            TokenBinding tokenBinding = new TokenBinding();
            tokenBinding.setBindingReference("dummyReference");
            accessTokenDO.setTokenBinding(tokenBinding);
            // Access token has the sub org tenant id.
            accessTokenDO.setTenantID(5);
            when(OAuth2Util.findAccessToken(anyString(), anyBoolean())).thenReturn(accessTokenDO);

            OAuthTokenPersistenceFactory oAuthTokenPersistenceFactory = OAuthTokenPersistenceFactory.getInstance();
            TokenManagementDAOImpl mockTokenManagementDAOImpl = mock(TokenManagementDAOImpl.class);
            setPrivateField(oAuthTokenPersistenceFactory, "managementDAO", mockTokenManagementDAOImpl);
            AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
            setPrivateField(oAuthTokenPersistenceFactory, "tokenDAO", mockAccessTokenDAO);
            // Login tenant should be set to parent org tenant id.
            identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(3);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(3)).thenReturn("myorg");

            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            when(OAuth2Util.getAppInformationByClientId(anyString(), anyString())).thenReturn(oAuthAppDO);

            OAuthRevocationRequestDTO revokeRequestDTO = getOAuthRevocationRequestDTO();
            oAuth2Service.revokeTokenByOAuthClient(revokeRequestDTO);
            assertFalse(oAuth2Service.revokeTokenByOAuthClient(revokeRequestDTO).isError());
        }
    }

    private OAuthRevocationRequestDTO getOAuthRevocationRequestDTO() {

        OAuthRevocationRequestDTO revokeRequestDTO = new OAuthRevocationRequestDTO();
        revokeRequestDTO.setConsumerKey("testConsumerKey");
        revokeRequestDTO.setToken("testToken");
        revokeRequestDTO.setTokenType(GrantType.CLIENT_CREDENTIALS.toString());

        OAuthClientAuthnContext oAuthClientAuthnContext = new OAuthClientAuthnContext();
        oAuthClientAuthnContext.setAuthenticated(true);
        oAuthClientAuthnContext.setErrorCode("dummyErrorCode");
        revokeRequestDTO.setOauthClientAuthnContext(oAuthClientAuthnContext);
        return revokeRequestDTO;
    }

    @Test
    public void testRevokeTokenByOAuthClientWithAccessTokenWithInvalidBinding() throws Exception {

        try (MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            setUpRevokeToken(oAuthComponentServiceHolder, oAuth2Util, oAuthUtil);
            AccessTokenDO accessTokenDO = getAccessToken();
            when(OAuth2Util.findAccessToken(anyString(), anyBoolean())).thenReturn(accessTokenDO);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(anyInt())).thenReturn(
                    MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);

            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            oAuthAppDO.setTokenBindingValidationEnabled(true);
            when(OAuth2Util.getAppInformationByClientId(anyString(), anyString())).thenReturn(oAuthAppDO);

            OAuthRevocationRequestDTO revokeRequestDTO = getOAuthRevocationRequestDTO();
            OAuthRevocationResponseDTO oAuthRevocationResponseDTO = oAuth2Service
                    .revokeTokenByOAuthClient(revokeRequestDTO);
            assertNotNull(oAuthRevocationResponseDTO);
            assertEquals(oAuthRevocationResponseDTO.getErrorMsg(),
                    "Valid token binding value not present in the request.");
        }
    }

    @Test
    public void testRevokeTokenByOAuthClientWithEmptyConsumerKeyAndToken() throws Exception {

        try (MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class)) {
            setUpRevokeToken(oAuthComponentServiceHolder, oAuth2Util, oAuthUtil);
            OAuthRevocationRequestDTO revokeRequestDTO = new OAuthRevocationRequestDTO();
            revokeRequestDTO.setOauthClientAuthnContext(new OAuthClientAuthnContext());
            assertTrue(oAuth2Service.revokeTokenByOAuthClient(revokeRequestDTO).isError());
        }
    }

    private AccessTokenDO getAccessToken() {

        AccessTokenDO accessTokenDO = new AccessTokenDO();
        accessTokenDO.setConsumerKey("testConsumerKey");
        accessTokenDO.setAuthzUser(authenticatedUser);
        accessTokenDO.setAccessToken("dummyAccessToken");
        return accessTokenDO;
    }

    /**
     * DataProvider: ErrorMsg, Enable to set Details on revokeRequest,
     * Enable to throw Identity Exception,
     * Enable to throw InvalidOAuthClientException.
     * Enable unauthorized client error
     */
    @DataProvider(name = "ExceptionforRevokeTokenByOAuthClient")
    public Object[][] createRevokeTokenException() {

        return new Object[][]{
                {"Error occurred while revoking authorization grant for applications", true, true, false, false},
                {"Invalid revocation request", false, false, false, false},
                {"Unauthorized Client", true, false, true, false},
                {"Unauthorized Client", true, false, false, true},
        };
    }

    @Test(dataProvider = "ExceptionforRevokeTokenByOAuthClient")
    public void testIdentityOAuth2ExceptionForRevokeTokenByOAuthClient(
            String errorMsg, boolean setDetails, boolean throwIdentityException,
            boolean throwInvalidOAuthClientException, boolean failClientAuthentication) throws Exception {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class);
             MockedStatic<OAuthCache> oAuthCache = mockStatic(OAuthCache.class)) {
            setUpRevokeToken(oAuthComponentServiceHolder, oAuth2Util, oAuthUtil);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(-1234);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(-1234)).thenReturn("carbon.super");
            AccessTokenDO accessTokenDO = new AccessTokenDO();
            accessTokenDO.setConsumerKey("testConsumerKey");
            accessTokenDO.setAuthzUser(authenticatedUser);
            accessTokenDO.setGrantType(GrantType.CLIENT_CREDENTIALS.toString());

            OAuthRevocationRequestDTO revokeRequestDTO = new OAuthRevocationRequestDTO();

            if (setDetails) {
                revokeRequestDTO.setConsumerKey("testConsumerKey");
                revokeRequestDTO.setToken("testToken");
            }
            revokeRequestDTO.setTokenType(GrantType.CLIENT_CREDENTIALS.toString());
            if (throwIdentityException) {
                lenient().doThrow(new IdentityOAuth2Exception("")).when(oAuthEventInterceptorProxy)
                        .onPreTokenRevocationByClient(any(OAuthRevocationRequestDTO.class), anyMap());
            }
            if (throwInvalidOAuthClientException) {
                when(OAuth2Util.findAccessToken(any(), anyBoolean())).
                        thenAnswer(invocation -> {
                            throw new InvalidOAuthClientException("InvalidOAuthClientException");
                        });
            }
            if (failClientAuthentication) {
                when(OAuth2Util.findAccessToken(any(), anyBoolean()))
                        .thenReturn(new AccessTokenDO());
            } else {
                OAuthClientAuthnContext oAuthClientAuthnContext = new OAuthClientAuthnContext();
                oAuthClientAuthnContext.setErrorMessage(errorMsg);
                oAuthClientAuthnContext.setErrorCode(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);

                revokeRequestDTO.setOauthClientAuthnContext(oAuthClientAuthnContext);
            }
            lenient().when(mockOAuthCache.getValueFromCache(any(OAuthCacheKey.class))).thenReturn(accessTokenDO);
            oAuthCache.when(OAuthCache::getInstance).thenReturn(this.mockOAuthCache);
            assertEquals(oAuth2Service.revokeTokenByOAuthClient(revokeRequestDTO).getErrorMsg(), errorMsg);
        }
    }

    @Test
    public void testIdentityExceptionForRevokeTokenByOAuthClient() throws Exception {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class);) {
            setUpRevokeToken(oAuthComponentServiceHolder, oAuth2Util, oAuthUtil);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(-1234);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(-1234)).thenReturn("carbon.super");
            AccessTokenDO accessTokenDO = getAccessToken();
            TokenBinding tokenBinding = new TokenBinding();
            tokenBinding.setBindingReference("dummyReference");
            accessTokenDO.setTokenBinding(tokenBinding);
            when(OAuth2Util.findAccessToken(anyString(), anyBoolean())).
                    thenAnswer(invocation -> {
                        throw new IdentityException("IdentityException");
                    });
            OAuthRevocationRequestDTO revokeRequestDTO = getOAuthRevocationRequestDTO();

            OAuthRevocationResponseDTO oAuthRevocationResponseDTO = oAuth2Service
                    .revokeTokenByOAuthClient(revokeRequestDTO);
            assertEquals(oAuthRevocationResponseDTO.getErrorMsg(),
                    "Error occurred while revoking authorization grant for applications");
        }
    }

    /**
     * DataProvider: map,claims array,supported claim array, size of expected out put,username
     */
    @DataProvider(name = "provideUserClaims")
    public Object[][] createUserClaims() {

        Map<String, String> testMap1 = new HashMap<>();
        testMap1.put("http://wso2.org/claims/emailaddress", "test@wso2.com");
        testMap1.put("http://wso2.org/claims/givenname", "testFirstName");
        testMap1.put("http://wso2.org/claims/lastname", "testLastName");

        Map<String, String> testMap2 = new HashMap<>();
        return new Object[][]{
                {testMap1, new String[]{"openid"}, new String[]{"test"}, 9, "testUser"},
                {testMap1, new String[]{"openid"}, new String[]{"test"}, 0, null},
                {testMap2, new String[]{"openid"}, new String[]{}, 1, "testUser"},
                {testMap2, new String[]{}, new String[]{"test"}, 0, "testUser"},
        };
    }

    @Test(dataProvider = "provideUserClaims")
    public void testGetUserClaims(Object map, String[] claims, String[] supClaims,
                                  int arraySize, String username) throws Exception {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<MultitenantUtils> multitenantUtils = mockStatic(MultitenantUtils.class)) {
            OAuth2TokenValidationResponseDTO respDTO = mock(OAuth2TokenValidationResponseDTO.class);
            when(respDTO.getAuthorizedUser()).thenReturn(username);
            lenient().when(respDTO.getScope()).thenReturn(claims);

            try (MockedConstruction<OAuth2TokenValidationService> mockedConstruction = Mockito.mockConstruction(
                    OAuth2TokenValidationService.class,
                    (mock, context) -> {
                        when(mock.validate(any(OAuth2TokenValidationRequestDTO.class))).thenReturn(respDTO);
                    })) {
                multitenantUtils.when(() -> MultitenantUtils.getTenantDomain(anyString())).thenReturn("testTenant");
                multitenantUtils.when(() -> MultitenantUtils.getTenantAwareUsername(anyString()))
                        .thenReturn("testUser");

                UserStoreManager userStoreManager = mock(UserStoreManager.class);
                lenient().when(userStoreManager.getUserClaimValues(anyString(), any(String[].class), anyString()))
                        .thenReturn((Map) map);
                UserRealm testRealm = mock(UserRealm.class);
                lenient().when(testRealm.getUserStoreManager()).thenReturn(userStoreManager);
                identityTenantUtil.when(() -> IdentityTenantUtil.getRealm(anyString(), anyString()))
                        .thenReturn(testRealm);

                setPrivateField(OAuthServerConfiguration.getInstance(), "supportedClaims", supClaims);
                assertEquals(oAuth2Service.getUserClaims("test").length, arraySize);
            }

        }
    }

    @Test
    public void testExceptionForGetUserClaims() throws Exception {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<MultitenantUtils> multitenantUtils = mockStatic(MultitenantUtils.class)) {
            OAuth2TokenValidationResponseDTO respDTO = mock(OAuth2TokenValidationResponseDTO.class);
            when(respDTO.getAuthorizedUser()).thenReturn("testUser");
            when(respDTO.getScope()).thenReturn(new String[]{"openid"});

            try (MockedConstruction<OAuth2TokenValidationService> mockedConstruction = Mockito.mockConstruction(
                    OAuth2TokenValidationService.class,
                    (mock, context) -> {
                        when(mock.validate(any(OAuth2TokenValidationRequestDTO.class))).thenReturn(respDTO);
                    })) {

                multitenantUtils.when(() -> MultitenantUtils.getTenantDomain(anyString())).thenReturn("testTenant");
                multitenantUtils.when(() -> MultitenantUtils.getTenantAwareUsername(anyString()))
                        .thenReturn("testUser");

                identityTenantUtil.when(() -> IdentityTenantUtil.getRealm(anyString(), anyString()))
                        .thenThrow(new IdentityException(""));
                assertEquals(oAuth2Service.getUserClaims("test").length, 1);
            }
        }
    }

    private void setUpRevokeToken(MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder,
                                  MockedStatic<OAuth2Util> oAuth2Util, MockedStatic<OAuthUtil> oAuthUtil)
            throws Exception {

        lenient().when(oAuthEventInterceptorProxy.isEnabled()).thenReturn(true);
        lenient().doNothing().when(oAuthEventInterceptorProxy).onPostTokenRevocationByClient
                (nullable(OAuthRevocationRequestDTO.class), nullable(OAuthRevocationResponseDTO.class),
                        nullable(AccessTokenDO.class), nullable(RefreshTokenValidationDataDO.class),
                        nullable(HashMap.class));

        when(mockOAuthComponentServiceHolder.getOAuthEventInterceptorProxy()).thenReturn(oAuthEventInterceptorProxy);
        oAuthComponentServiceHolder.when(
                OAuthComponentServiceHolder::getInstance).thenReturn(mockOAuthComponentServiceHolder);
        lenient().when(authenticatedUser.toString()).thenReturn("testAuthenticatedUser");

        oAuth2Util.when(() -> OAuth2Util.authenticateClient(anyString(), anyString())).thenReturn(true);
        oAuth2Util.when(() -> OAuth2Util.buildScopeString(any(String[].class))).thenReturn("test");

        oAuthUtil.when(() -> OAuthUtil.clearOAuthCache(anyString())).thenAnswer((Answer<Void>) invocation -> null);
        oAuthUtil.when(() -> OAuthUtil.clearOAuthCache(anyString(), any(User.class)))
                .thenAnswer((Answer<Void>) invocation -> null);
        oAuthUtil.when(() -> OAuthUtil.clearOAuthCache(anyString(), any(User.class), anyString()))
                .thenAnswer((Answer<Void>) invocation -> null);
        oAuthUtil.when(() -> OAuthUtil.clearOAuthCache(anyString(), any(User.class), anyString(), anyString()))
                .thenAnswer((Answer<Void>) invocation -> null);
    }

    @Test
    public void testGetOauthApplicationState() throws Exception {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<AuthzUtil> authzUtil = mockStatic(AuthzUtil.class)) {

            authzUtil.when(AuthzUtil::isLegacyAuthzRuntime).thenReturn(false);
            String id = "clientId1";
            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            oAuthAppDO.setState("ACTIVE");
            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(
                    OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(id, 1)).thenReturn(oAuthAppDO);
                    })) {
                identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(1);
                identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(1)).thenReturn("test.tenant");
                identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(1);
                assertEquals(oAuth2Service.getOauthApplicationState(id), "ACTIVE");
            }
        }
    }

    @Test
    public void testGetOauthApplicationStateWithIdentityOAuth2Exception() throws Exception {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(1);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(1);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(1)).thenReturn("test.tenant");

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(
                    OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(anyString(), anyInt())).thenThrow(IdentityOAuth2Exception.class);
                    })) {

                assertNull(oAuth2Service.getOauthApplicationState(clientId));
            }

        }
    }

    @Test
    public void testGetOauthApplicationStateWithInvalidOAuthClientException() throws Exception {

        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(1);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(anyString())).thenReturn(1);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(1)).thenReturn("test.tenant");

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(
                    OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(anyString(), anyInt())).thenThrow(
                                InvalidOAuthClientException.class);
                    })) {

                assertNull(oAuth2Service.getOauthApplicationState(clientId));
            }
        }
    }

    @Test
    public void testGetSupportedTokenBinders() throws Exception {

        setPrivateField(OAuth2ServiceComponentHolder.getInstance(), "tokenBinders", new ArrayList<>());
        assertNotNull(oAuth2Service.getSupportedTokenBinders());
    }

    @Test
    public void testHandleUserConsentDenial() throws Exception {

        OAuth2Parameters oAuth2Parameters = new OAuth2Parameters();
        when(getResponseHander(oAuth2Parameters).handleUserConsentDenial(oAuth2Parameters)).thenReturn(null);
        assertNull(oAuth2Service.handleUserConsentDenial(oAuth2Parameters));
    }

    @Test
    public void testHandleUserConsentDenialWithException() throws Exception {

        OAuth2Parameters oAuth2Parameters = new OAuth2Parameters();
        when(getResponseHander(oAuth2Parameters).handleUserConsentDenial(oAuth2Parameters)).
                thenAnswer(invocation -> {
                    throw new IdentityOAuth2Exception("IdentityOAuth2Exception");
                });

        assertNull(oAuth2Service.handleUserConsentDenial(oAuth2Parameters));
    }

    @Test
    public void testHandleAuthenticationFailure() throws Exception {

        OAuth2Parameters oAuth2Parameters = new OAuth2Parameters();
        when(getResponseHander(oAuth2Parameters).handleAuthenticationFailure(oAuth2Parameters)).thenReturn(null);
        assertNull(oAuth2Service.handleAuthenticationFailure(oAuth2Parameters));
    }

    @Test
    public void testHandleAuthenticationFailureWithException() throws Exception {

        OAuth2Parameters oAuth2Parameters = new OAuth2Parameters();
        when(getResponseHander(oAuth2Parameters).handleAuthenticationFailure(oAuth2Parameters)).
                thenAnswer(invocation -> {
                    throw new IdentityOAuth2Exception("IdentityOAuth2Exception");
                });

        assertNull(oAuth2Service.handleAuthenticationFailure(oAuth2Parameters));
    }

    private ResponseTypeHandler getResponseHander(OAuth2Parameters oAuth2Parameters) throws Exception {

        oAuth2Parameters.setResponseType("dummyResponseType");
        Map<String, ResponseTypeHandler> testMap = new HashMap<>();
        ResponseTypeHandler mockResponseTypeHander = mock(ResponseTypeHandler.class);
        testMap.put("dummyResponseType", mockResponseTypeHander);
        setPrivateField(AuthorizationHandlerManager.getInstance(), "responseHandlers", testMap);
        return mockResponseTypeHander;
    }

    private void setPrivateField(Object object, String fieldName, Object value) throws Exception {

        Field field = object.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(object, value);
    }

}
