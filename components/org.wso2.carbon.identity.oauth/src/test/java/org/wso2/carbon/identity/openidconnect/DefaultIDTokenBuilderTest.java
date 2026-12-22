/*
 * Copyright (c) 2017-2026, WSO2 LLC. (http://www.wso2.com).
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
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.openidconnect;

import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.crypto.ECDHDecrypter;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.json.JSONObject;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testng.Assert;
import org.testng.annotations.AfterClass;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.base.MultitenantConstants;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.action.execution.api.model.ActionExecutionStatus;
import org.wso2.carbon.identity.action.execution.api.model.ActionType;
import org.wso2.carbon.identity.action.execution.api.service.ActionExecutorService;
import org.wso2.carbon.identity.application.authentication.framework.AuthenticationMethodNameTranslator;
import org.wso2.carbon.identity.application.authentication.framework.internal.impl.AuthenticationMethodNameTranslatorImpl;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.common.model.ClaimMapping;
import org.wso2.carbon.identity.application.common.model.IdentityProvider;
import org.wso2.carbon.identity.application.common.model.ServiceProvider;
import org.wso2.carbon.identity.application.common.model.ServiceProviderProperty;
import org.wso2.carbon.identity.application.mgt.ApplicationManagementService;
import org.wso2.carbon.identity.application.mgt.internal.ApplicationManagementServiceComponent;
import org.wso2.carbon.identity.common.testng.WithAxisConfiguration;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.common.testng.WithH2Database;
import org.wso2.carbon.identity.common.testng.WithKeyStore;
import org.wso2.carbon.identity.common.testng.WithRealmService;
import org.wso2.carbon.identity.compatibility.settings.core.exception.CompatibilitySettingServerException;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySetting;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySettingGroup;
import org.wso2.carbon.identity.compatibility.settings.core.service.CompatibilitySettingsService;
import org.wso2.carbon.identity.core.IdentityKeyStoreResolver;
import org.wso2.carbon.identity.core.persistence.JDBCPersistenceManager;
import org.wso2.carbon.identity.core.util.IdentityCoreConstants;
import org.wso2.carbon.identity.core.util.IdentityKeyStoreResolverConstants;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.oauth.cache.AppInfoCache;
import org.wso2.carbon.identity.oauth.cache.AuthorizationGrantCache;
import org.wso2.carbon.identity.oauth.cache.AuthorizationGrantCacheEntry;
import org.wso2.carbon.identity.oauth.cache.AuthorizationGrantCacheKey;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth.internal.OAuthComponentServiceHolder;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.TestConstants;
import org.wso2.carbon.identity.oauth2.TestUtil;
import org.wso2.carbon.identity.oauth2.authz.OAuthAuthzReqMessageContext;
import org.wso2.carbon.identity.oauth2.dao.AccessTokenDAO;
import org.wso2.carbon.identity.oauth2.dao.OAuthTokenPersistenceFactory;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenRespDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AuthorizeReqDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AuthorizeRespDTO;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.keyidprovider.DefaultKeyIDProviderImpl;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.model.AccessTokenExtendedAttributes;
import org.wso2.carbon.identity.oauth2.test.utils.CommonTestUtils;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.token.handlers.grant.saml.SAML2BearerGrantHandlerTest;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.identity.openidconnect.action.preissueidtoken.dto.IDTokenDTO;
import org.wso2.carbon.identity.openidconnect.dao.ScopeClaimMappingDAOImpl;
import org.wso2.carbon.identity.openidconnect.internal.OpenIDConnectServiceComponentHolder;
import org.wso2.carbon.identity.openidconnect.model.RequestedClaim;
import org.wso2.carbon.identity.openidconnect.util.TestUtils;
import org.wso2.carbon.identity.organization.management.service.OrganizationManager;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementException;
import org.wso2.carbon.identity.organization.management.service.util.OrganizationManagementUtil;
import org.wso2.carbon.identity.organization.management.service.util.Utils;
import org.wso2.carbon.identity.testutil.ReadCertStoreSampleUtil;
import org.wso2.carbon.idp.mgt.internal.IdpMgtServiceComponentHolder;
import org.wso2.carbon.idp.mgt.util.IdPSecretsProcessor;
import org.wso2.carbon.user.core.service.RealmService;

import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

import javax.servlet.http.HttpServletRequestWrapper;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OIDCClaims.PHONE_NUMBER_VERIFIED;
import static org.wso2.carbon.identity.oauth2.device.constants.Constants.DEVICE_FLOW_GRANT_TYPE;
import static org.wso2.carbon.identity.oauth2.test.utils.CommonTestUtils.setFinalStatic;
import static org.wso2.carbon.identity.oauth2.token.handlers.grant.RefreshGrantHandler.SESSION_IDENTIFIER;
import static org.wso2.carbon.utils.multitenancy.MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;
import static org.wso2.carbon.utils.multitenancy.MultitenantConstants.SUPER_TENANT_ID;

@WithCarbonHome
@WithAxisConfiguration
@WithH2Database(files = {"dbScripts/identity.sql", "dbScripts/insert_application_and_token.sql",
        "dbScripts/insert_consumer_app.sql", "dbScripts/insert_local_idp.sql"})
@WithRealmService
@WithKeyStore
public class DefaultIDTokenBuilderTest {

    public static final String TEST_APPLICATION_NAME = "DefaultIDTokenBuilderTest";
    private static final String AUTHORIZATION_CODE = "AuthorizationCode";
    private static final String AUTHORIZATION_CODE_VALUE = "55fe926f-3b43-3681-aecc-dc3ed7938325";
    private static final String CLIENT_ID = TestConstants.CLIENT_ID;
    private static final String EC_CLIENT_ID  = TestConstants.EC_CLIENT_ID;
    private static final String ACCESS_TOKEN = TestConstants.ACCESS_TOKEN;
    private static final String ISK_CLAIM_VALUE = TestConstants.ISK_CLAIM_VALUE;
    private static final String DUMMY_TOKEN_ENDPOINT = "https://localhost:9443/oauth2/token";
    private DefaultIDTokenBuilder defaultIDTokenBuilder;
    private OAuthTokenReqMessageContext messageContext;
    private OAuth2AccessTokenRespDTO tokenRespDTO;
    private AuthenticatedUser user;

    private MockedStatic<OrganizationManagementUtil> organizationManagementUtil;
    private MockedStatic<IdentityKeyStoreResolver> identityKeyStoreResolverMockedStatic;

    private MockedStatic<Utils> utilsStaticMock;

    public DefaultIDTokenBuilderTest() {

        OAuth2ServiceComponentHolder.getInstance().setScopeClaimMappingDAO(new ScopeClaimMappingDAOImpl());
    }

    @BeforeMethod
    public void init() {

        organizationManagementUtil = mockStatic(OrganizationManagementUtil.class);
    }

    @AfterMethod
    public void tear() {

        organizationManagementUtil.close();
    }

    @BeforeClass
    public void setUp() throws Exception {

        user = getDefaultAuthenticatedLocalUser();
        messageContext = getTokenReqMessageContextForUser(user, CLIENT_ID);
        messageContext.addProperty(AUTHORIZATION_CODE, AUTHORIZATION_CODE_VALUE);
        tokenRespDTO = new OAuth2AccessTokenRespDTO();
        tokenRespDTO.setAccessToken(ACCESS_TOKEN);

        IdentityProvider idp = new IdentityProvider();
        idp.setIdentityProviderName("LOCAL");
        idp.setEnable(true);

        Map<String, Object> configuration = new HashMap<>();
        configuration.put("SSOService.EntityId", "LOCAL");
        configuration.put("SSOService.SAMLECPEndpoint", "https://localhost:9443/samlecp");
        configuration.put("SSOService.ArtifactResolutionEndpoint", "https://localhost:9443/samlartresolve");
        configuration.put("OAuth.OpenIDConnect.IDTokenIssuerID", "https://localhost:9443/oauth2/token");
        configuration.put(OAuthConstants.MTLS_HOSTNAME, "https://mtls.localhost:9443/");
        setPrivateStaticField(IdentityUtil.class, "configuration", configuration);
        IdPSecretsProcessor identityProviderSecretsProcessor = mock(IdPSecretsProcessor.class);
        when(identityProviderSecretsProcessor.encryptAssociatedSecrets(any())).thenAnswer(
                invocation -> invocation.getArguments()[0]);
        when(identityProviderSecretsProcessor.decryptAssociatedSecrets(any())).thenAnswer(
                invocation -> invocation.getArguments()[0]);
        defaultIDTokenBuilder =  new DefaultIDTokenBuilder();

        Map<ClaimMapping, String> userAttributes = new HashMap<>();
        userAttributes.put(SAML2BearerGrantHandlerTest.buildClaimMapping("username"), "username");
        userAttributes.put(SAML2BearerGrantHandlerTest.buildClaimMapping("email"), "email");
        userAttributes
                .put(SAML2BearerGrantHandlerTest.buildClaimMapping(PHONE_NUMBER_VERIFIED), "phone");
        LinkedHashSet acrValuesHashSet = new LinkedHashSet<>();
        acrValuesHashSet.add(new Object());

        OAuthServerConfiguration.getInstance().populateOAuthTokenIssuerMap();

        AccessTokenDO accessTokenDO = new AccessTokenDO();
        accessTokenDO.setConsumerKey(CLIENT_ID);
        accessTokenDO.setAuthzUser(user);
        accessTokenDO.setScope(new String[]{"openid"});
        accessTokenDO.setAccessToken(ACCESS_TOKEN);

        AccessTokenDAO accessTokenDAO = mock(AccessTokenDAO.class);
        setPrivateField(OAuthTokenPersistenceFactory.getInstance(), "tokenDAO", accessTokenDAO);
        when(accessTokenDAO.getAccessToken(eq(AUTHORIZATION_CODE_VALUE), anyBoolean())).thenReturn(null);
        when(accessTokenDAO.getAccessToken(eq(ACCESS_TOKEN), anyBoolean())).thenReturn(accessTokenDO);

        AuthorizationGrantCacheEntry authorizationGrantCacheEntry = new AuthorizationGrantCacheEntry(userAttributes);
        authorizationGrantCacheEntry.setSubjectClaim(messageContext.getAuthorizedUser().getUserName());
        authorizationGrantCacheEntry.setNonceValue("nonce");
        authorizationGrantCacheEntry.addAmr("amr");
        authorizationGrantCacheEntry.setSessionContextIdentifier("idp");
        authorizationGrantCacheEntry.setAuthTime(1000);
        authorizationGrantCacheEntry.setSelectedAcrValue("acr");
        authorizationGrantCacheEntry.setSubjectClaim("user@carbon.super");
        authorizationGrantCacheEntry.setEssentialClaims(getEssentialClaims());
        AuthorizationGrantCacheKey authorizationGrantCacheKey =
                new AuthorizationGrantCacheKey(AUTHORIZATION_CODE_VALUE);
        AuthorizationGrantCacheKey authorizationGrantCacheKeyForAccessToken =
                new AuthorizationGrantCacheKey("2sa9a678f890877856y66e75f605d456");
        AuthorizationGrantCache.getInstance()
                .addToCacheByToken(authorizationGrantCacheKey, authorizationGrantCacheEntry);
        AuthorizationGrantCache.getInstance()
                .addToCacheByToken(authorizationGrantCacheKeyForAccessToken, authorizationGrantCacheEntry);

        ServiceProviderProperty serviceProviderProperty = new ServiceProviderProperty();
        ServiceProviderProperty[] serviceProviders = new ServiceProviderProperty[]{serviceProviderProperty};
        ServiceProvider serviceProvider = new ServiceProvider();
        serviceProvider.setSpProperties(serviceProviders);
        serviceProvider.setCertificateContent("MIIDWTCCAkGgAwIBAgIEcZgeVDANBgkqhkiG9w0BAQsFADBcMQswCQYDVQQGEwJG\n" +
                "UjEMMAoGA1UECBMDTVBMMQwwCgYDVQQHEwNNUEwxDTALBgNVBAoTBHRlc3QxDTAL\n" +
                "BgNVBAsTBHRlc3QxEzARBgNVBAMMCioudGVzdC5jb20wIBcNMjEwNTEwMTcwODU4\n" +
                "WhgPMjA1MTA1MDMxNzA4NThaMFwxCzAJBgNVBAYTAkZSMQwwCgYDVQQIEwNNUEwx\n" +
                "DDAKBgNVBAcTA01QTDENMAsGA1UEChMEdGVzdDENMAsGA1UECxMEdGVzdDETMBEG\n" +
                "A1UEAwwKKi50ZXN0LmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\n" +
                "AIkuoEuR/or5oL4h6TZ7r90Qyb1xAK6qrAHGCGWz5k1dnmCdvM39zBZF5EDGVKKe\n" +
                "p+BQWNgG+FST19Z2l71YJllKxVsI0syw3r9PXcAfVLahs3fn8HEa5uJqIdHRsVzz\n" +
                "uO+rEWYn7kx4jmwwqtb8HBnhlVgn32OWQ6X4mLll/1n87cWGMsNouVP5TCySFNyD\n" +
                "BFPzC3+gYiVVy7Aj1NBw6Ft4i4r0UIOZ8BPGfHrd7zB4Zmnc9KwyRNj+S3bvJECm\n" +
                "D1/9hMiHcIj46qnvLJw69f/HmL3LTmp1oQJUnFlA0hykrUcwjVjUEptcBMu627j4\n" +
                "kfY2xsI613k5NLi6eHlwx7cCAwEAAaMhMB8wHQYDVR0OBBYEFIg+fWViskGrce5K\n" +
                "48Oy9x1Mh0GTMA0GCSqGSIb3DQEBCwUAA4IBAQB76yS+Wkt2RBh4XEihiMsrgn9L\n" +
                "2RkxAvDldfVEZTtQHm0uOkjT53AG8RSK5tedWdETJnEa0cq9SGLBjuTB5ojjP18g\n" +
                "R3fT2HXiP2QDfqnEhj7SYOEPp+QjcgW7rPBpMVOe9qKU6BWw0/ufEFq/SgSb9/xV\n" +
                "dZa4puEYDVEJ4pu6uJuh/oXgvwcIcL6xURDav1gqTDuMrLnJrKui+FsabnWeC+XB\n" +
                "1mRWtpZPay9xB5kVWAEVdMtGePP0/wz2zxQU9uCmjwvIsIfx307CpBI54sjomXPU\n" +
                "DldsCG6l8QRJ3NvijWa/0olA/7BpaOtbNS6S5dBSfPScpUvVQiBYFFvMXbmd\n");

        // SP for EC algorithm test. Load EC cert from EC keystore
        ServiceProvider ecServiceProvider = new ServiceProvider();
        ecServiceProvider.setSpProperties(serviceProviders);
        ecServiceProvider.setCertificateContent(TestUtils.getEcCertificateContentBase64());

        ApplicationManagementService applicationMgtService = mock(ApplicationManagementService.class);
        OAuth2ServiceComponentHolder.setApplicationMgtService(applicationMgtService);
        Map<String, ServiceProvider> fileBasedSPs = CommonTestUtils.getFileBasedSPs();
        setFinalStatic(ApplicationManagementServiceComponent.class.getDeclaredField("fileBasedSPs"),
                                       fileBasedSPs);
        when(applicationMgtService
                     .getApplicationExcludingFileBasedSPs(TEST_APPLICATION_NAME, SUPER_TENANT_DOMAIN_NAME))
                .thenReturn(fileBasedSPs.get(TEST_APPLICATION_NAME));
        when(applicationMgtService
                .getServiceProviderNameByClientId(anyString(), anyString(), anyString()))
                .thenReturn(TEST_APPLICATION_NAME);
        when(applicationMgtService
                .getServiceProviderByClientId(anyString(), anyString(), anyString()))
                .thenAnswer(invocation -> {
                    String clientId = (String) invocation.getArguments()[0];
                    if (EC_CLIENT_ID.equals(clientId)) {
                        return ecServiceProvider;
                    } else {
                        return serviceProvider;
                    }
                });
        AuthenticationMethodNameTranslator authenticationMethodNameTranslator =
                new AuthenticationMethodNameTranslatorImpl();
        OAuth2ServiceComponentHolder.setAuthenticationMethodNameTranslator(authenticationMethodNameTranslator);
        RealmService realmService = IdentityTenantUtil.getRealmService();
        HashMap<String, String> claims = new HashMap<>();
        claims.put("http://wso2.org/claims/username", TestConstants.USER_NAME);
        realmService.getTenantUserRealm(SUPER_TENANT_ID).getUserStoreManager()
                    .addUser(TestConstants.USER_NAME, TestConstants.PASSWORD, new String[0], claims,
                             TestConstants.DEFAULT_PROFILE);

        OpenIDConnectServiceComponentHolder.getInstance()
                .getOpenIDConnectClaimFilters().add(new OpenIDConnectClaimFilterImpl());

        RequestObjectService requestObjectService = Mockito.mock(RequestObjectService.class);
        List<RequestedClaim> requestedClaims =  Collections.EMPTY_LIST;
        when(requestObjectService.getRequestedClaimsForIDToken(anyString())).
                thenReturn(requestedClaims);
        when(requestObjectService.getRequestedClaimsForUserInfo(anyString())).
                thenReturn(requestedClaims);
        OpenIDConnectServiceComponentHolder.getInstance()
                .getOpenIDConnectClaimFilters()
                .add(new OpenIDConnectClaimFilterImpl());
        OpenIDConnectServiceComponentHolder.setRequestObjectService(requestObjectService);
        OAuth2ServiceComponentHolder.setKeyIDProvider(new DefaultKeyIDProviderImpl());
        ClaimProvider claimProvider = new OpenIDConnectSystemClaimImpl();
        List claimProviders = new ArrayList();
        claimProviders.add(claimProvider);
        setPrivateField(OpenIDConnectServiceComponentHolder.getInstance(), "claimProviders", claimProviders);
        invokePrivateMethod(JDBCPersistenceManager.getInstance(), "initDataSource");
        mockKeystores();

        utilsStaticMock = mockStatic(Utils.class);
        utilsStaticMock.when(() -> Utils.isClaimAndOIDCScopeInheritanceEnabled(anyString())).thenReturn(false);
    }

    @AfterClass
    public void tearDown() throws Exception {

        identityKeyStoreResolverMockedStatic.close();
    }

    @Test
    public void testBuildIDToken() throws Exception {

        when(OrganizationManagementUtil.isOrganization(anyString())).thenReturn(false);

        String clientId = "dabfba9390aa423f8b04332794d83614";
        OAuth2AccessTokenRespDTO tokenRespDTO = new OAuth2AccessTokenRespDTO();
        tokenRespDTO.setAccessToken("2sa9a678f890877856y66e75f605d456");
        AuthenticatedUser user = getDefaultAuthenticatedUserFederatedUser();
        OAuthTokenReqMessageContext messageContext = getTokenReqMessageContextForUser(user, clientId);

        OAuthAppDO entry = getOAuthAppDO(CLIENT_ID);
        AppInfoCache.getInstance().addToCache(clientId, entry);

        mockRealmService();
        String idToken = defaultIDTokenBuilder.buildIDToken(messageContext, tokenRespDTO);
        JWTClaimsSet claims = SignedJWT.parse(idToken).getJWTClaimsSet();
        Assert.assertEquals(claims.getAudience().get(0), clientId);
        Assert.assertEquals(claims.getIssuer(), "https://localhost:9443/oauth2/token");
        Assert.assertNotNull(claims.getJWTID());
        Assert.assertEquals(claims.getSubject(), "user1");
        Assert.assertEquals(claims.getClaim("isk"), "idp");
        Assert.assertEquals(claims.getClaim("email"), "email");
        Assert.assertEquals(claims.getClaim("username"), "username");
        Assert.assertNotNull(claims.getClaim("nbf"));
        Long expirationTime = ((Date) claims.getClaim("exp")).getTime();
        Assert.assertTrue(expirationTime > (new Date()).getTime());
        Long issueTime = ((Date) claims.getClaim("iat")).getTime();
        Assert.assertTrue(issueTime <= (new Date()).getTime());
        Assert.assertNull(IdentityUtil.threadLocalProperties.get().get(IdentityCoreConstants.IS_SYSTEM_APPLICATION),
                "Thread local should be cleaned up after ID token building.");
    }

    @Test
    public void testCheckExecutePreIssueIdTokensActionsSkippedWhenIdTokenSuppressed() throws Exception {

        OAuth2AccessTokenReqDTO tokenReqDTO = new OAuth2AccessTokenReqDTO();
        tokenReqDTO.setClientId(CLIENT_ID);
        tokenReqDTO.setGrantType(OAuthConstants.GrantTypes.AUTHORIZATION_CODE);
        tokenReqDTO.setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
        OAuthTokenReqMessageContext tokenReqMessageContext = new OAuthTokenReqMessageContext(tokenReqDTO);
        tokenReqMessageContext.setSuppressedTokenResponseParams(Collections.singleton(OAuthConstants.ID_TOKEN));

        Method method = DefaultIDTokenBuilder.class.getDeclaredMethod(
                "checkExecutePreIssueIdTokensActions", OAuthTokenReqMessageContext.class);
        method.setAccessible(true);
        boolean result = (boolean) method.invoke(defaultIDTokenBuilder, tokenReqMessageContext);

        Assert.assertFalse(result, "Pre issue ID token action execution should be skipped when the ID token is " +
                "suppressed by the pre issue access token action.");
    }

    @DataProvider(name = "preIssueIdTokenActionGrantTypeProvider")
    public Object[][] preIssueIdTokenActionGrantTypeProvider() {

        return new Object[][]{
                {OAuthConstants.GrantTypes.AUTHORIZATION_CODE, true},
                {OAuthConstants.GrantTypes.REFRESH_TOKEN, true},
                {OAuthConstants.GrantTypes.TOKEN_EXCHANGE, true},
                {OAuthConstants.GrantTypes.CLIENT_CREDENTIALS, false}
        };
    }

    @Test(dataProvider = "preIssueIdTokenActionGrantTypeProvider")
    public void testCheckExecutePreIssueIdTokensActionsForGrantType(String grantType, boolean expected)
            throws Exception {

        OAuth2AccessTokenReqDTO tokenReqDTO = new OAuth2AccessTokenReqDTO();
        tokenReqDTO.setClientId(CLIENT_ID);
        tokenReqDTO.setGrantType(grantType);
        tokenReqDTO.setTenantDomain(SUPER_TENANT_DOMAIN_NAME);

        ActionExecutorService actionExecutorService = mock(ActionExecutorService.class);
        when(actionExecutorService.isExecutionEnabled(ActionType.PRE_ISSUE_ID_TOKEN)).thenReturn(true);
        ActionExecutorService existing = OAuthComponentServiceHolder.getInstance().getActionExecutorService();
        OAuthComponentServiceHolder.getInstance().setActionExecutorService(actionExecutorService);
        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            identityTenantUtil.when(() -> IdentityTenantUtil.isSystemApplication(SUPER_TENANT_DOMAIN_NAME, CLIENT_ID))
                    .thenReturn(false);
            oAuth2Util.when(() -> OAuth2Util.isFragmentApp(CLIENT_ID, SUPER_TENANT_DOMAIN_NAME)).thenReturn(false);

            Method method = DefaultIDTokenBuilder.class.getDeclaredMethod(
                    "checkExecutePreIssueIdTokensActions", OAuthTokenReqMessageContext.class);
            method.setAccessible(true);
            Assert.assertEquals(method.invoke(defaultIDTokenBuilder, new OAuthTokenReqMessageContext(tokenReqDTO)),
                    expected);
        } finally {
            OAuthComponentServiceHolder.getInstance().setActionExecutorService(existing);
        }
    }

    @DataProvider(name = "tokenExchangeSettingProvider")
    public Object[][] tokenExchangeSettingProvider() {

        return new Object[][]{
                {OAuthConstants.GrantTypes.TOKEN_EXCHANGE, "true", true},
                {OAuthConstants.GrantTypes.TOKEN_EXCHANGE, "false", false},
                {OAuthConstants.GrantTypes.TOKEN_EXCHANGE, null, false},
                {OAuthConstants.GrantTypes.AUTHORIZATION_CODE, "false", true}
        };
    }

    @Test(dataProvider = "tokenExchangeSettingProvider")
    public void testExecutePreIssueIdTokenActionsForTokenExchangeSetting(String grantType, String settingValue,
                                                                         boolean expectExecution) throws Exception {

        CompatibilitySettingsService compatibilitySettingsService = mock(CompatibilitySettingsService.class);
        if (settingValue != null) {
            CompatibilitySettingGroup group = new CompatibilitySettingGroup();
            group.setSettingGroup("preIssueIdTokenAction");
            group.addSetting("enableForTokenExchangeGrant", settingValue);
            CompatibilitySetting setting = new CompatibilitySetting();
            setting.addCompatibilitySetting(group);
            when(compatibilitySettingsService.getCompatibilitySettingsByGroupAndSetting(SUPER_TENANT_DOMAIN_NAME,
                    "preIssueIdTokenAction", "enableForTokenExchangeGrant")).thenReturn(setting);
        } else {
            when(compatibilitySettingsService.getCompatibilitySettingsByGroupAndSetting(anyString(), anyString(),
                    anyString())).thenThrow(new CompatibilitySettingServerException("error"));
        }
        ActionExecutorService actionExecutorService = mock(ActionExecutorService.class);
        ActionExecutionStatus<?> successStatus = mock(ActionExecutionStatus.class);
        doReturn(successStatus).when(actionExecutorService).execute(any(ActionType.class), any(), any());

        OAuthComponentServiceHolder serviceHolder = OAuthComponentServiceHolder.getInstance();
        ActionExecutorService existingActionExecutorService = serviceHolder.getActionExecutorService();
        CompatibilitySettingsService existingSettingsService = serviceHolder.getCompatibilitySettingsService();
        serviceHolder.setActionExecutorService(actionExecutorService);
        serviceHolder.setCompatibilitySettingsService(compatibilitySettingsService);
        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(SUPER_TENANT_ID);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(SUPER_TENANT_ID))
                    .thenReturn(SUPER_TENANT_DOMAIN_NAME);

            Object status = invokeExecutePreIssueIdTokenActions(grantType, new OAuthAppDO());

            if (expectExecution) {
                Assert.assertSame(status, successStatus);
                verify(actionExecutorService).execute(eq(ActionType.PRE_ISSUE_ID_TOKEN), any(),
                        eq(SUPER_TENANT_DOMAIN_NAME));
            } else {
                Assert.assertNull(status);
                verify(actionExecutorService, never()).execute(any(ActionType.class), any(), any());
            }
            if (!OAuthConstants.GrantTypes.TOKEN_EXCHANGE.equals(grantType)) {
                verify(compatibilitySettingsService, never()).getCompatibilitySettingsByGroupAndSetting(anyString(),
                        anyString(), anyString());
            }
        } finally {
            serviceHolder.setActionExecutorService(existingActionExecutorService);
            serviceHolder.setCompatibilitySettingsService(existingSettingsService);
        }
    }

    @DataProvider(name = "issuerOrgGrantProvider")
    public Object[][] issuerOrgGrantProvider() {

        return new Object[][]{
                {OAuthConstants.GrantTypes.TOKEN_EXCHANGE},
                {OAuthConstants.GrantTypes.AUTHORIZATION_CODE}
        };
    }

    @Test(dataProvider = "issuerOrgGrantProvider")
    public void testExecutePreIssueIdTokenActionsFailsWhenIssuerOrgUnresolved(String grantType) throws Exception {

        OrganizationManager organizationManager = mock(OrganizationManager.class);
        when(organizationManager.resolveTenantDomain("issuer-org-id"))
                .thenThrow(new OrganizationManagementException("error"));
        ActionExecutorService actionExecutorService = mock(ActionExecutorService.class);
        CompatibilitySettingsService compatibilitySettingsService = mock(CompatibilitySettingsService.class);

        OAuthComponentServiceHolder serviceHolder = OAuthComponentServiceHolder.getInstance();
        ActionExecutorService existingActionExecutorService = serviceHolder.getActionExecutorService();
        CompatibilitySettingsService existingSettingsService = serviceHolder.getCompatibilitySettingsService();
        OrganizationManager existingOrganizationManager =
                OAuth2ServiceComponentHolder.getInstance().getOrganizationManager();
        serviceHolder.setActionExecutorService(actionExecutorService);
        serviceHolder.setCompatibilitySettingsService(compatibilitySettingsService);
        OAuth2ServiceComponentHolder.getInstance().setOrganizationManager(organizationManager);
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setApplicationResidentOrganizationId("resident-org-id");
        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(SUPER_TENANT_ID);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(SUPER_TENANT_ID))
                    .thenReturn(SUPER_TENANT_DOMAIN_NAME);
            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            oAuthAppDO.setIssuerOrg("issuer-org-id");

            // Token exchange fails the request like every other grant when the issuer organization can't be resolved.
            try {
                invokeExecutePreIssueIdTokenActions(grantType, oAuthAppDO);
                Assert.fail("Expected the issuer organization lookup failure to fail the request.");
            } catch (InvocationTargetException e) {
                Assert.assertTrue(e.getCause() instanceof IdentityOAuth2Exception);
            }
            verify(actionExecutorService, never()).execute(any(ActionType.class), any(), any());
            verify(compatibilitySettingsService, never()).getCompatibilitySettingsByGroupAndSetting(anyString(),
                    anyString(), anyString());
        } finally {
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setApplicationResidentOrganizationId(null);
            serviceHolder.setActionExecutorService(existingActionExecutorService);
            serviceHolder.setCompatibilitySettingsService(existingSettingsService);
            OAuth2ServiceComponentHolder.getInstance().setOrganizationManager(existingOrganizationManager);
        }
    }

    @Test
    public void testExecutePreIssueIdTokenActionsReadsTokenExchangeSettingInIssuerOrgTenant() throws Exception {

        String issuerTenantDomain = "issuer.tenant";
        OrganizationManager organizationManager = mock(OrganizationManager.class);
        when(organizationManager.resolveTenantDomain("issuer-org-id")).thenReturn(issuerTenantDomain);
        CompatibilitySettingGroup group = new CompatibilitySettingGroup();
        group.setSettingGroup("preIssueIdTokenAction");
        group.addSetting("enableForTokenExchangeGrant", "true");
        CompatibilitySetting setting = new CompatibilitySetting();
        setting.addCompatibilitySetting(group);
        CompatibilitySettingsService compatibilitySettingsService = mock(CompatibilitySettingsService.class);
        when(compatibilitySettingsService.getCompatibilitySettingsByGroupAndSetting(issuerTenantDomain,
                "preIssueIdTokenAction", "enableForTokenExchangeGrant")).thenReturn(setting);
        ActionExecutorService actionExecutorService = mock(ActionExecutorService.class);
        ActionExecutionStatus<?> successStatus = mock(ActionExecutionStatus.class);
        doReturn(successStatus).when(actionExecutorService).execute(any(ActionType.class), any(), any());

        OAuthComponentServiceHolder serviceHolder = OAuthComponentServiceHolder.getInstance();
        ActionExecutorService existingActionExecutorService = serviceHolder.getActionExecutorService();
        CompatibilitySettingsService existingSettingsService = serviceHolder.getCompatibilitySettingsService();
        OrganizationManager existingOrganizationManager =
                OAuth2ServiceComponentHolder.getInstance().getOrganizationManager();
        serviceHolder.setActionExecutorService(actionExecutorService);
        serviceHolder.setCompatibilitySettingsService(compatibilitySettingsService);
        OAuth2ServiceComponentHolder.getInstance().setOrganizationManager(organizationManager);
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setApplicationResidentOrganizationId("resident-org-id");
        try (MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class)) {
            identityTenantUtil.when(IdentityTenantUtil::getLoginTenantId).thenReturn(SUPER_TENANT_ID);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(SUPER_TENANT_ID))
                    .thenReturn(SUPER_TENANT_DOMAIN_NAME);
            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            oAuthAppDO.setIssuerOrg("issuer-org-id");

            Assert.assertSame(invokeExecutePreIssueIdTokenActions(OAuthConstants.GrantTypes.TOKEN_EXCHANGE,
                    oAuthAppDO), successStatus);
            verify(actionExecutorService).execute(eq(ActionType.PRE_ISSUE_ID_TOKEN), any(), eq(issuerTenantDomain));
        } finally {
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setApplicationResidentOrganizationId(null);
            serviceHolder.setActionExecutorService(existingActionExecutorService);
            serviceHolder.setCompatibilitySettingsService(existingSettingsService);
            OAuth2ServiceComponentHolder.getInstance().setOrganizationManager(existingOrganizationManager);
        }
    }

    private Object invokeExecutePreIssueIdTokenActions(String grantType, OAuthAppDO oAuthAppDO) throws Exception {

        OAuth2AccessTokenReqDTO tokenReqDTO = new OAuth2AccessTokenReqDTO();
        tokenReqDTO.setClientId(CLIENT_ID);
        tokenReqDTO.setGrantType(grantType);
        tokenReqDTO.setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
        Method method = DefaultIDTokenBuilder.class.getDeclaredMethod("executePreIssueIdTokenActions",
                OAuthTokenReqMessageContext.class, IDTokenDTO.class, OAuthAppDO.class);
        method.setAccessible(true);
        return method.invoke(defaultIDTokenBuilder, new OAuthTokenReqMessageContext(tokenReqDTO), new IDTokenDTO(),
                oAuthAppDO);
    }

    @Test
    public void testBuildIDTokenFiltersSharedUserAttribute() throws Exception {

        when(OrganizationManagementUtil.isOrganization(anyString())).thenReturn(false);

        String clientId = "dabfba9390aa423f8b04332794d83614";
        OAuth2AccessTokenRespDTO tokenRespDTO = new OAuth2AccessTokenRespDTO();
        tokenRespDTO.setAccessToken("2sa9a678f890877856y66e75f605d456");
        AuthenticatedUser user = getDefaultAuthenticatedUserFederatedUser();
        OAuthTokenReqMessageContext messageContext = getTokenReqMessageContextForUser(user, clientId);

        // Populate extended attributes with both IS_SHARED_USER (must be filtered) and a regular custom claim.
        Map<String, String> extendedParams = new HashMap<>();
        extendedParams.put(OAuthConstants.IS_SHARED_USER, "true");
        extendedParams.put("custom_claim_key", "custom_claim_value");
        AccessTokenExtendedAttributes extendedAttributes = new AccessTokenExtendedAttributes(extendedParams);
        messageContext.getOauth2AccessTokenReqDTO().setAccessTokenExtendedAttributes(extendedAttributes);

        OAuthAppDO entry = getOAuthAppDO(CLIENT_ID);
        AppInfoCache.getInstance().addToCache(clientId, entry);

        mockRealmService();
        String idToken = defaultIDTokenBuilder.buildIDToken(messageContext, tokenRespDTO);
        JWTClaimsSet claims = SignedJWT.parse(idToken).getJWTClaimsSet();

        Assert.assertNull(claims.getClaim(OAuthConstants.IS_SHARED_USER),
                "IS_SHARED_USER must not appear in the issued ID token.");
        Assert.assertEquals(claims.getClaim("custom_claim_key"), "custom_claim_value",
                "Other extended attribute claims should still be propagated to the ID token.");
    }

    @Test
    public void testBuildIDTokenForDeviceCodeGrantWithSessionIdentifier() throws Exception {

        when(OrganizationManagementUtil.isOrganization(anyString())).thenReturn(false);

        OAuth2AccessTokenRespDTO deviceTokenRespDTO = new OAuth2AccessTokenRespDTO();
        deviceTokenRespDTO.setAccessToken(ACCESS_TOKEN);

        AuthenticatedUser deviceUser = getDefaultAuthenticatedUserFederatedUser();
        OAuthTokenReqMessageContext deviceMessageContext = getTokenReqMessageContextForUser(deviceUser, CLIENT_ID);
        deviceMessageContext.getOauth2AccessTokenReqDTO().setGrantType(DEVICE_FLOW_GRANT_TYPE);
        deviceMessageContext.addProperty(SESSION_IDENTIFIER, ISK_CLAIM_VALUE);

        OAuthAppDO entry = getOAuthAppDO(CLIENT_ID);
        AppInfoCache.getInstance().addToCache(CLIENT_ID, entry);

        mockRealmService();
        String idToken = defaultIDTokenBuilder.buildIDToken(deviceMessageContext, deviceTokenRespDTO);
        JWTClaimsSet claims = SignedJWT.parse(idToken).getJWTClaimsSet();
        Assert.assertEquals(claims.getAudience().get(0), CLIENT_ID);
        Assert.assertEquals(claims.getClaim("isk"), ISK_CLAIM_VALUE,
                "isk claim should be present in ID token for device code grant when SESSION_IDENTIFIER is set.");
    }

    @Test
    public void testBuildIDTokenForAuthorization() throws Exception {

        String clientId = "dabfba9390aa423f8b04332794d83614";
        OAuth2AuthorizeRespDTO oAuth2AuthorizeRespDTO = new OAuth2AuthorizeRespDTO();
        AuthenticatedUser user = getDefaultAuthenticatedUserFederatedUser();
        OAuthAuthzReqMessageContext oAuthAuthzReqMessageContext = getOAuthAuthzReqMessageContextForUser(user, clientId);
        oAuth2AuthorizeRespDTO.setAccessToken("2sa9a678f890877856y66e75f605d456");

        OAuthAppDO entry = getOAuthAppDO(CLIENT_ID);
        AppInfoCache.getInstance().addToCache(clientId, entry);

        mockRealmService();
        String idToken = defaultIDTokenBuilder.buildIDToken(oAuthAuthzReqMessageContext, oAuth2AuthorizeRespDTO);
        JWTClaimsSet claims = SignedJWT.parse(idToken).getJWTClaimsSet();
        Assert.assertNotNull(claims.getJWTID());
        Assert.assertEquals(claims.getAudience().get(0), clientId);
        Assert.assertEquals(claims.getIssuer(), "https://localhost:9443/oauth2/token");
        Assert.assertEquals(claims.getSubject(), "user1");
        Assert.assertEquals(claims.getClaim("isk"), "wso2.is.com");
        Long expirationTime = ((Date) claims.getClaim("exp")).getTime();
        Assert.assertTrue(expirationTime > (new Date()).getTime());
        Long issueTime = ((Date) claims.getClaim("iat")).getTime();
        Assert.assertTrue(issueTime <= (new Date()).getTime());
    }

    @DataProvider(name = "testBuildEncryptedIDTokenForSupportedAlgorithm")
    public Object[][] testBuildEncryptedIDTokenForSupportedAlgorithm() {

        return new Object[][] {
                {"RSA-OAEP-256"}, {"RSA-OAEP"}, {"RSA1_5"}, {"RSA-OAEP-384"}, {"RSA-OAEP-512"}
        };
    }

    @Test(dataProvider = "testBuildEncryptedIDTokenForSupportedAlgorithm")
    public void testBuildEncryptedIDTokenForSupportedAlgorithm(String algorithm) throws Exception {

        mockRealmService();
        OAuthAppDO entry = getOAuthAppDO(algorithm, CLIENT_ID);
        AppInfoCache.getInstance().addToCache(CLIENT_ID, entry);

        String idToken = defaultIDTokenBuilder.buildIDToken(messageContext, tokenRespDTO);
        EncryptedJWT encryptedJWT = decryptToken(idToken, algorithm);
        JWTClaimsSet claims = encryptedJWT.getPayload().toSignedJWT().getJWTClaimsSet();
        Assert.assertNotNull(claims.getJWTID());
        Assert.assertEquals(claims.getAudience().get(0), CLIENT_ID);
        Assert.assertEquals(claims.getIssuer(), "https://localhost:9443/oauth2/token");
        Assert.assertEquals(claims.getSubject(), "user1");
        Assert.assertEquals(claims.getClaim("acr"),  "acr");
        Assert.assertEquals(claims.getClaim("isk"), "idp");
        Assert.assertEquals(claims.getClaim("nonce"), "nonce");
        Assert.assertNotNull(claims.getClaim("nbf"));
        long expirationTime = ((Date) claims.getClaim("exp")).getTime();
        Assert.assertTrue(expirationTime > (new Date()).getTime());
        long issueTime = ((Date) claims.getClaim("iat")).getTime();
        Assert.assertTrue(issueTime <= (new Date()).getTime());
    }

    @DataProvider(name = "testBuildEncryptedIDTokenForSupportedECAlgorithm")
    public Object[][] testBuildEncryptedIDTokenForSupportedECAlgorithm() {

        return new Object[][] {
                {"ECDH-ES+A128KW"}, {"ECDH-ES+A192KW"}, {"ECDH-ES+A256KW"}
        };
    }

    @Test(dataProvider = "testBuildEncryptedIDTokenForSupportedECAlgorithm")
    public void testBuildEncryptedIDTokenForSupportedECAlgorithm(String algorithm) throws Exception {

        mockRealmService();
        // Message context for the EC client
        OAuthTokenReqMessageContext ecMessageContext =
                getTokenReqMessageContextForUser(getDefaultAuthenticatedLocalUser(), EC_CLIENT_ID);
        ecMessageContext.addProperty(AUTHORIZATION_CODE, AUTHORIZATION_CODE_VALUE);
        OAuth2AccessTokenRespDTO ecTokenRespDTO = new OAuth2AccessTokenRespDTO();
        ecTokenRespDTO.setAccessToken(ACCESS_TOKEN);
        OAuthAppDO entry = getOAuthAppDO(algorithm, EC_CLIENT_ID);
        AppInfoCache.getInstance().addToCache(EC_CLIENT_ID, entry);

        String idToken = defaultIDTokenBuilder.buildIDToken(ecMessageContext, ecTokenRespDTO);
        EncryptedJWT encryptedJWT = decryptToken(idToken, algorithm);
        JWTClaimsSet claims = encryptedJWT.getPayload().toSignedJWT().getJWTClaimsSet();
        Assert.assertNotNull(claims.getJWTID());
        Assert.assertEquals(claims.getAudience().get(0), EC_CLIENT_ID);
        Assert.assertEquals(claims.getIssuer(), "https://localhost:9443/oauth2/token");
        Assert.assertEquals(claims.getSubject(), "user1");
        Assert.assertEquals(claims.getClaim("acr"),  "acr");
        Assert.assertEquals(claims.getClaim("isk"), "idp");
        Assert.assertEquals(claims.getClaim("nonce"), "nonce");
        Assert.assertNotNull(claims.getClaim("nbf"));
        long expirationTime = ((Date) claims.getClaim("exp")).getTime();
        Assert.assertTrue(expirationTime > (new Date()).getTime());
        long issueTime = ((Date) claims.getClaim("iat")).getTime();
        Assert.assertTrue(issueTime <= (new Date()).getTime());
    }

    @Test(dataProvider = "testBuildEncryptedIDTokenForSupportedAlgorithm")
    public void testBuildEncryptedIDTokenForAuthorization(String algorithm) throws Exception {

        OAuthAuthzReqMessageContext oAuthAuthzReqMessageContext = getOAuthAuthzReqMessageContextForUser
                (getDefaultAuthenticatedLocalUser(), CLIENT_ID);
        OAuth2AuthorizeRespDTO oAuth2AuthorizeRespDTO = new OAuth2AuthorizeRespDTO();
        oAuth2AuthorizeRespDTO.setAccessToken(ACCESS_TOKEN);

        OAuthAppDO entry = getOAuthAppDO(algorithm, CLIENT_ID);
        AppInfoCache.getInstance().addToCache(CLIENT_ID, entry);

        mockRealmService();
        String idToken = defaultIDTokenBuilder.buildIDToken(oAuthAuthzReqMessageContext, oAuth2AuthorizeRespDTO);
        EncryptedJWT encryptedJWT = decryptToken(idToken, algorithm);
        JWTClaimsSet claims = encryptedJWT.getPayload().toSignedJWT().getJWTClaimsSet();
        Assert.assertNotNull(claims.getJWTID());
        Assert.assertEquals(claims.getAudience().get(0), CLIENT_ID);
        Assert.assertEquals(claims.getIssuer(), "https://localhost:9443/oauth2/token");
        Assert.assertEquals(claims.getSubject(),  "user1");
        Assert.assertEquals(claims.getClaim("isk"), "wso2.is.com");
        long expirationTime = ((Date) claims.getClaim("exp")).getTime();
        Assert.assertTrue(expirationTime > (new Date()).getTime());
        long issueTime = ((Date) claims.getClaim("iat")).getTime();
        Assert.assertTrue(issueTime <= (new Date()).getTime());
    }

    @Test(dataProvider = "testBuildEncryptedIDTokenForSupportedECAlgorithm")
    public void testBuildECEncryptedIDTokenForAuthorization(String algorithm) throws Exception {

        OAuthAuthzReqMessageContext oAuthAuthzReqMessageContext = getOAuthAuthzReqMessageContextForUser
                (getDefaultAuthenticatedLocalUser(), EC_CLIENT_ID);
        OAuth2AuthorizeRespDTO oAuth2AuthorizeRespDTO = new OAuth2AuthorizeRespDTO();
        oAuth2AuthorizeRespDTO.setAccessToken(ACCESS_TOKEN);

        OAuthAppDO entry = getOAuthAppDO(algorithm, EC_CLIENT_ID);
        AppInfoCache.getInstance().addToCache(EC_CLIENT_ID, entry);

        mockRealmService();
        String idToken = defaultIDTokenBuilder.buildIDToken(oAuthAuthzReqMessageContext, oAuth2AuthorizeRespDTO);
        EncryptedJWT encryptedJWT = decryptToken(idToken, algorithm);
        JWTClaimsSet claims = encryptedJWT.getPayload().toSignedJWT().getJWTClaimsSet();
        Assert.assertNotNull(claims.getJWTID());
        Assert.assertEquals(claims.getAudience().get(0), EC_CLIENT_ID);
        Assert.assertEquals(claims.getIssuer(), "https://localhost:9443/oauth2/token");
        Assert.assertEquals(claims.getSubject(),  "user1");
        Assert.assertEquals(claims.getClaim("isk"), "wso2.is.com");
        long expirationTime = ((Date) claims.getClaim("exp")).getTime();
        Assert.assertTrue(expirationTime > (new Date()).getTime());
        long issueTime = ((Date) claims.getClaim("iat")).getTime();
        Assert.assertTrue(issueTime <= (new Date()).getTime());
    }

    @DataProvider(name = "testBuildEncryptedIDTokenForUnSupportedAlgorithm")
    public Object[][] testBuildEncryptedIDTokenForUnSupportedAlgorithm() {

        return new Object[][] {
                {"A128KW"}, {"A192KW"}, {"A256KW"}, {"A256GCMKW"}
        };
    }

    @Test(dataProvider = "testBuildEncryptedIDTokenForUnSupportedAlgorithm")
    public void testBuildEncryptedIDTokenForUnSupportedAlgorithm(String algorithm) throws Exception {

        mockRealmService();
        OAuthAppDO entry = getOAuthAppDO(algorithm, CLIENT_ID);
        AppInfoCache.getInstance().addToCache(CLIENT_ID, entry);

        try {
            defaultIDTokenBuilder.buildIDToken(messageContext, tokenRespDTO);
        } catch (Exception e) {
            Assert.assertEquals(e.getMessage(),
                    "Provided encryption algorithm: " + algorithm + " is not supported");
        }
    }

    @Test
    public void testClientIDNotFoundException() throws Exception {

        mockRealmService();
        String invalidClientId = "3f8b04332794d8dabfba9390aa423614";
        OAuthTokenReqMessageContext messageContext =
                getTokenReqMessageContextForUser(getDefaultAuthenticatedLocalUser(), invalidClientId);
        try {
            defaultIDTokenBuilder.buildIDToken(messageContext, tokenRespDTO);
        } catch (IdentityOAuth2Exception e) {
            Assert.assertEquals(e.getMessage(),
                    "Error occurred while getting app information for client_id: " +
                            invalidClientId);
        }
    }

    @Test
    public void testClientIDNotFoundExceptionForAuthorization() throws Exception {

        String invalidClientId = "3f8b04332794d8dabfba9390aa423614";
        mockRealmService();
        OAuthAuthzReqMessageContext oAuthAuthzReqMessageContext = getOAuthAuthzReqMessageContextForUser
                (getDefaultAuthenticatedLocalUser(), invalidClientId);
        OAuth2AuthorizeRespDTO oAuth2AuthorizeRespDTO = new OAuth2AuthorizeRespDTO();
        oAuth2AuthorizeRespDTO.setAccessToken("2sa9a678f890877856y66e75f605d456");
        try {
            defaultIDTokenBuilder.buildIDToken(oAuthAuthzReqMessageContext, oAuth2AuthorizeRespDTO);
        } catch (IdentityOAuth2Exception e) {
            Assert.assertEquals(e.getMessage(),
                    "Error occurred while getting app information for client_id: " + invalidClientId);
        }
    }

    private OAuthAppDO getOAuthAppDO(String clientId) throws Exception {

        OAuthAppDO entry = new OAuthAppDO();
        entry.setOauthConsumerKey(clientId);
        entry.setOauthConsumerSecret("87n9a540f544777860e75f605d435");
        entry.setApplicationName("myApp");
        entry.setCallbackUrl(TestConstants.CALLBACK);
        entry.setOauthVersion("OAuth-2.0");
        entry.setState("ACTIVE");
        entry.setUserAccessTokenExpiryTime(3600);
        entry.setIdTokenExpiryTime(3600);
        entry.setApplicationAccessTokenExpiryTime(3600);
        entry.setRefreshTokenExpiryTime(84600);
        entry.setAppOwner(user);
        entry.setIdTokenEncryptionEnabled(false);
        return entry;
    }

    private OAuthAppDO getOAuthAppDO(String algorithm, String clientId) throws Exception {

        OAuthAppDO entry = getOAuthAppDO(clientId);
        entry.setIdTokenEncryptionEnabled(true);
        entry.setIdTokenEncryptionAlgorithm(algorithm);
        entry.setIdTokenEncryptionMethod("A128GCM");
        return entry;
    }

    private EncryptedJWT decryptToken(String  token, String algorithm) throws Exception {

        KeyStore keystore = KeyStore.getInstance(KeyStore.getDefaultType());
        PrivateKey privateKey;
        try (InputStream file = Files.newInputStream(
                Paths.get("src/test/resources/keyStore/encryption/appKeystore.jks"))) {
            keystore.load(file, "wso2carbon".toCharArray());
        }
        if (JWEAlgorithm.ECDH_ES_A256KW.getName().equals(algorithm)
                || JWEAlgorithm.ECDH_ES_A192KW.getName().equals(algorithm)
                || JWEAlgorithm.ECDH_ES_A128KW.getName().equals(algorithm)) {
            privateKey = (ECPrivateKey) keystore.getKey("wso2carbon_ec", "wso2carbon".toCharArray());
        } else {
            privateKey = (RSAPrivateKey) keystore.getKey("wso2carbon", "wso2carbon".toCharArray());
        }
        // Get the private key. Password for the key store is 'wso2carbon'.
        JWEDecrypter decrypter = validateDecryptorMode(algorithm, privateKey);
        EncryptedJWT encryptedJWT = EncryptedJWT.parse(token);
        encryptedJWT.decrypt(decrypter);
        return encryptedJWT;
    }

    private JWEDecrypter validateDecryptorMode(String encryptionAlgorithm, PrivateKey privateKey)
            throws Exception {

        // Use built-in Nimbus Decryptor for built-in supported algorithms
        if (JWEAlgorithm.RSA_OAEP.getName().equals(encryptionAlgorithm) ||
                JWEAlgorithm.RSA1_5.getName().equals(encryptionAlgorithm) ||
                JWEAlgorithm.RSA_OAEP_256.getName().equals(encryptionAlgorithm) ||
                JWEAlgorithm.RSA_OAEP_384.getName().equals(encryptionAlgorithm) ||
                JWEAlgorithm.RSA_OAEP_512.getName().equals(encryptionAlgorithm)) {
            return new RSADecrypter(privateKey);
        } else if (JWEAlgorithm.ECDH_ES_A256KW.getName().equals(encryptionAlgorithm) ||
                JWEAlgorithm.ECDH_ES_A192KW.getName().equals(encryptionAlgorithm) ||
                JWEAlgorithm.ECDH_ES_A128KW.getName().equals(encryptionAlgorithm)) {
            return new ECDHDecrypter((ECPrivateKey) privateKey);
        }
        return new RSADecrypter(privateKey);
    }

    private AuthenticatedUser getDefaultAuthenticatedLocalUser() {

        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setAuthenticatedSubjectIdentifier(TestConstants.USER_NAME);
        authenticatedUser.setUserName(TestConstants.USER_NAME);
        authenticatedUser.setUserId("4b4414e1-916b-4475-aaee-6b0751c29ff6");
        authenticatedUser.setUserStoreDomain(TestConstants.USER_STORE_DOMAIN);
        authenticatedUser.setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
        authenticatedUser.setFederatedUser(false);
        return authenticatedUser;
    }

    private AuthenticatedUser getDefaultAuthenticatedUserFederatedUser() {

        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setAuthenticatedSubjectIdentifier(TestConstants.USER_NAME);
        authenticatedUser.setUserName(TestConstants.USER_NAME);
        authenticatedUser.setUserStoreDomain(TestConstants.USER_STORE_DOMAIN);
        authenticatedUser.setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
        authenticatedUser.setFederatedUser(true);
        return authenticatedUser;
    }

    private OAuthTokenReqMessageContext getTokenReqMessageContextForUser(AuthenticatedUser user,
                                                                              String clientId) {
        OAuth2AccessTokenReqDTO accessTokenReqDTO = new OAuth2AccessTokenReqDTO();
        accessTokenReqDTO.setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
        accessTokenReqDTO.setClientId(clientId);
        accessTokenReqDTO.setCallbackURI(TestConstants.CALLBACK);
        HttpServletRequestWrapper httpServletRequestWrapper = mock(HttpServletRequestWrapper.class);
        when(httpServletRequestWrapper.getRequestURL()).thenReturn(new StringBuffer(DUMMY_TOKEN_ENDPOINT));
        accessTokenReqDTO.setHttpServletRequestWrapper(httpServletRequestWrapper);

        OAuthTokenReqMessageContext requestMsgCtx = new OAuthTokenReqMessageContext(accessTokenReqDTO);
        requestMsgCtx.setAuthorizedUser(user);
        requestMsgCtx.setScope(TestConstants.OPENID_SCOPE_STRING.split(" "));
        return requestMsgCtx;
    }

    private OAuthAuthzReqMessageContext getOAuthAuthzReqMessageContextForUser(AuthenticatedUser user,
                                                                              String clientId) {
        OAuth2AuthorizeReqDTO authzTokenReqDTO = new OAuth2AuthorizeReqDTO();
        authzTokenReqDTO.setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
        authzTokenReqDTO.setConsumerKey(clientId);
        authzTokenReqDTO.setIdpSessionIdentifier(TestConstants.IDP_ENTITY_ID_ALIAS);
        authzTokenReqDTO.setUser(user);
        authzTokenReqDTO.addProperty("amr", new String[]{"amr"});
        authzTokenReqDTO.setAuthTime(1000);
        authzTokenReqDTO.setEssentialClaims(getEssentialClaims());
        authzTokenReqDTO.setNonce("nonce");
        authzTokenReqDTO.setSelectedAcr("acr");
        authzTokenReqDTO.setResponseType("token");
        return new OAuthAuthzReqMessageContext(authzTokenReqDTO);
    }

    private void mockRealmService() throws Exception {

        RealmService realmService = IdentityTenantUtil.getRealmService();
        PrivilegedCarbonContext.getThreadLocalCarbonContext()
                .setUserRealm(realmService.getTenantUserRealm(SUPER_TENANT_ID));
        IdpMgtServiceComponentHolder.getInstance().setRealmService(realmService);
        OAuthComponentServiceHolder.getInstance().setRealmService(realmService);
        OAuthComponentServiceHolder.getInstance().setActionExecutorService(mock(ActionExecutorService.class));
        TestUtil.mockRealmInIdentityTenantUtil(TestConstants.TENANT_ID, TestConstants.TENANT_DOMAIN);
    }

    private String getEssentialClaims() {

        JSONObject essentialClaims = new JSONObject();
        JSONObject claimIdToken = new JSONObject();
        JSONObject claimValue = new JSONObject();
        claimValue.put("essential", true);
        claimIdToken.put("auth_time", claimValue);
        essentialClaims.put("id_token", claimIdToken);
        return essentialClaims.toString();
    }

    private void setPrivateField(Object object, String fieldName, Object value) throws Exception {

        Field field = object.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(object, value);
    }

    private void setPrivateStaticField(Class<?> clazz, String fieldName, Object newValue)
            throws NoSuchFieldException, IllegalAccessException {

        Field field = clazz.getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(null, newValue);
    }

    private Object invokePrivateMethod(Object object, String methodName) throws Exception {

        Method method = object.getClass().getDeclaredMethod(methodName);
        method.setAccessible(true);
        return method.invoke(object);
    }

    private void mockKeystores() throws Exception {

        IdentityKeyStoreResolver identityKeyStoreResolver = mock(IdentityKeyStoreResolver.class);
        when(identityKeyStoreResolver.getPrivateKey(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME,
                IdentityKeyStoreResolverConstants.InboundProtocol.OAUTH)).thenReturn(
                ReadCertStoreSampleUtil.createKeyStore(getClass()).getKey("wso2carbon", "wso2carbon".toCharArray()));
        when(identityKeyStoreResolver.getCertificate(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME,
                IdentityKeyStoreResolverConstants.InboundProtocol.OAUTH)).thenReturn(
                ReadCertStoreSampleUtil.createKeyStore(getClass()).getCertificate("wso2carbon"));

        identityKeyStoreResolverMockedStatic = mockStatic(IdentityKeyStoreResolver.class);
        identityKeyStoreResolverMockedStatic.when(IdentityKeyStoreResolver::getInstance)
                .thenReturn(identityKeyStoreResolver);
    }
}
