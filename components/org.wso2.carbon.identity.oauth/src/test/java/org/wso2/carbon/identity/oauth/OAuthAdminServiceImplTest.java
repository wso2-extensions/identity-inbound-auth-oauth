/*
 * Copyright (c) 2017-2026, WSO2 LLC. (https://www.wso2.com).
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

package org.wso2.carbon.identity.oauth;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import org.apache.axis2.context.ConfigurationContext;
import org.apache.axis2.engine.AxisConfiguration;
import org.apache.commons.lang.StringUtils;
import org.json.JSONArray;
import org.json.JSONObject;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.MockitoAnnotations;
import org.testng.Assert;
import org.testng.annotations.AfterClass;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.core.util.CryptoException;
import org.wso2.carbon.core.util.CryptoUtil;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.common.model.ServiceProvider;
import org.wso2.carbon.identity.application.mgt.ApplicationManagementService;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.claim.metadata.mgt.ClaimMetadataManagementService;
import org.wso2.carbon.identity.claim.metadata.mgt.exception.ClaimMetadataException;
import org.wso2.carbon.identity.claim.metadata.mgt.model.ExternalClaim;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySetting;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySettingGroup;
import org.wso2.carbon.identity.compatibility.settings.core.service.CompatibilitySettingsService;
import org.wso2.carbon.identity.core.internal.component.IdentityCoreServiceComponent;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.event.services.IdentityEventService;
import org.wso2.carbon.identity.oauth.cache.AppInfoCache;
import org.wso2.carbon.identity.oauth.common.OAuth2ErrorCodes;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.common.exception.InvalidOAuthClientException;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDAO;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth.dao.OAuthConsumerSecretDO;
import org.wso2.carbon.identity.oauth.dao.OAuthConsumerSecretExpiryDO;
import org.wso2.carbon.identity.oauth.dto.OAuthAppRevocationRequestDTO;
import org.wso2.carbon.identity.oauth.dto.OAuthClientSecretResponseDTO;
import org.wso2.carbon.identity.oauth.dto.OAuthConsumerAppDTO;
import org.wso2.carbon.identity.oauth.dto.OAuthRevocationResponseDTO;
import org.wso2.carbon.identity.oauth.dto.ScopeDTO;
import org.wso2.carbon.identity.oauth.internal.OAuthComponentServiceHolder;
import org.wso2.carbon.identity.oauth.tokenprocessor.EncryptionDecryptionPersistenceProcessor;
import org.wso2.carbon.identity.oauth.tokenprocessor.HashingPersistenceProcessor;
import org.wso2.carbon.identity.oauth.tokenprocessor.PlainTextPersistenceProcessor;
import org.wso2.carbon.identity.oauth.tokenprocessor.TokenPersistenceProcessor;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.TestConstants;
import org.wso2.carbon.identity.oauth2.config.models.IssuerDetails;
import org.wso2.carbon.identity.oauth2.config.services.OAuth2OIDCConfigOrgUsageScopeMgtService;
import org.wso2.carbon.identity.oauth2.dao.AccessTokenDAO;
import org.wso2.carbon.identity.oauth2.dao.AccessTokenDAOImpl;
import org.wso2.carbon.identity.oauth2.dao.AuthorizationCodeDAO;
import org.wso2.carbon.identity.oauth2.dao.OAuthTokenPersistenceFactory;
import org.wso2.carbon.identity.oauth2.dao.TokenManagementDAO;
import org.wso2.carbon.identity.oauth2.dao.TokenManagementDAOImpl;
import org.wso2.carbon.identity.oauth2.fapi.models.FapiProfileEnum;
import org.wso2.carbon.identity.oauth2.fapi.utils.FapiUtil;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.token.handlers.grant.AuthorizationGrantHandler;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.identity.openidconnect.dao.ScopeClaimMappingDAO;
import org.wso2.carbon.identity.openidconnect.internal.OpenIDConnectServiceComponentHolder;
import org.wso2.carbon.identity.organization.management.service.OrganizationManager;
import org.wso2.carbon.identity.organization.management.service.util.OrganizationManagementUtil;
import org.wso2.carbon.user.api.RealmConfiguration;
import org.wso2.carbon.user.api.Tenant;
import org.wso2.carbon.user.api.UserRealm;
import org.wso2.carbon.user.api.UserStoreManager;
import org.wso2.carbon.user.core.UserCoreConstants;
import org.wso2.carbon.user.core.common.AbstractUserStoreManager;
import org.wso2.carbon.user.core.service.RealmService;
import org.wso2.carbon.user.core.tenant.TenantManager;
import org.wso2.carbon.user.core.util.UserCoreUtil;
import org.wso2.carbon.utils.ConfigurationContextService;
import org.wso2.carbon.utils.multitenancy.MultitenantConstants;
import org.wso2.carbon.utils.multitenancy.MultitenantUtils;

import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertThrows;
import static org.wso2.carbon.base.MultitenantConstants.SUPER_TENANT_ID;
import static org.wso2.carbon.identity.application.mgt.ApplicationConstants.DEFAULT_BACKCHANNEL_LOGOUT_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.ENABLE_CLAIMS_SEPARATION_FOR_ACCESS_TOKEN;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.GrantTypes.AUTHORIZATION_CODE;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.GrantTypes.CLIENT_CREDENTIALS;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.GrantTypes.IMPLICIT;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OIDCConfigProperties.DEFAULT_RESTRICT_FEDERATED_TOKEN_SCOPE_ISSUANCE_COMPATIBILITY_KEY;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OIDCConfigProperties.TOKEN_EXCHANGE_COMPATIBILITY_SETTING_GROUP;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OIDC_DIALECT;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.RESTRICT_FRAGMENT_COMPONENTS;
import static org.wso2.carbon.utils.multitenancy.MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;

public class OAuthAdminServiceImplTest {

    private static final String CONSUMER_KEY = "consumer:key";
    private static final String CONSUMER_SECRET = "consumer:secret";
    private static final String UPDATED_CONSUMER_SECRET = "updated:consumer:secret";
    private static final String INBOUND_AUTH2_TYPE = "oauth2";
    private static final String ACCESS_TOKEN = "access:token";
    private static final String USER_ID = "user:id";
    private static final String USER_NAME = "admin";
    private static final String TEST_ORG_ID = "test-org-id";
    private static final String ISSUER_SELECTION_ENABLED_FOR_SUB_ORG_APPS =
            "OAuth.AllowIssuerSelectionForSubOrgApplications";

    @Mock
    private RealmConfiguration realmConfiguration;
    @Mock
    private RealmService realmService;
    @Mock
    private UserRealm userRealm;
    @Mock
    private UserStoreManager userStoreManager;
    @Mock
    private ConfigurationContext configurationContext;
    @Mock
    private AxisConfiguration axisConfiguration;
    @Mock
    private TenantManager tenantManager;
    @Mock
    Tenant mockTenant;
    @Mock
    AbstractUserStoreManager mockAbstractUserStoreManager;
    @Mock
    OAuthComponentServiceHolder mockOAuthComponentServiceHolder;
    @Mock
    ServiceProvider mockServiceProvider;
    @Mock
    OAuthServerConfiguration mockOAuthServerConfiguration;
    @Mock
    AccessTokenDAO mockAccessTokenDAO;
    @Mock
    AuthorizationCodeDAO mockAuthorizationCodeDAO;
    @Mock
    TokenManagementDAO mockTokenManagementDAO;
    @Mock
    IdentityEventService identityEventService;
    @Mock
    OrganizationManager mockOrganizationManager;

    private MockedStatic<IdentityTenantUtil> identityTenantUtil;
    private MockedStatic<LoggerUtils> loggerUtils;

    @AfterClass
    public void tearDownClass() throws Exception {

        setPrivateField(OAuthTokenPersistenceFactory.getInstance(), "managementDAO",
                new TokenManagementDAOImpl());
        setPrivateField(OAuthTokenPersistenceFactory.getInstance(), "tokenDAO", new AccessTokenDAOImpl());
    }

    @BeforeMethod
    public void setUp() throws Exception {

        MockitoAnnotations.openMocks(this);
        System.setProperty("carbon.home",
                System.getProperty("user.dir") + File.separator + "src" + File.separator + "test"
                        + File.separator + "resources");

        initConfigsAndRealm();
        IdentityTenantUtil.setRealmService(realmService);
        when(realmService.getTenantManager()).thenReturn(tenantManager);
        when(realmService.getBootstrapRealmConfiguration()).thenReturn(realmConfiguration);
        identityTenantUtil = mockStatic(IdentityTenantUtil.class);
        identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                .thenReturn(MultitenantConstants.SUPER_TENANT_ID);
        loggerUtils = mockStatic(LoggerUtils.class);
        loggerUtils.when(() -> LoggerUtils.triggerAuditLogEvent(any(), anyBoolean())).thenAnswer(invocation -> null);
        OpenIDConnectServiceComponentHolder.setIdentityEventService(identityEventService);

    }

    @AfterMethod
    public void tearDown() {

        identityTenantUtil.close();
        loggerUtils.close();
        // Reset the thread-local carbon context so a logged-in user set by one test does not leak into the next.
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(null);
    }

    private void initConfigsAndRealm() throws Exception {
        ConfigurationContextService configurationContextService = new ConfigurationContextService
                (configurationContext, null);
        setPrivateStaticField(IdentityCoreServiceComponent.class, "configurationContextService",
                configurationContextService);
        when(configurationContext.getAxisConfiguration()).thenReturn(axisConfiguration);

        IdentityTenantUtil.setRealmService(realmService);
        when(realmService.getBootstrapRealmConfiguration()).thenReturn(realmConfiguration);

        when(userRealm.getUserStoreManager()).thenReturn(userStoreManager);
    }

    @Test
    public void testRegisterOAuthConsumer() throws Exception {

        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(-1234);
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);

        IdentityTenantUtil.setRealmService(realmService);
        identityTenantUtil.when(IdentityTenantUtil::getRealmService).thenReturn(realmService);
        when(realmService.getBootstrapRealmConfiguration()).thenReturn(realmConfiguration);

        try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                (mock, context) -> {
                    when(mock.addOAuthConsumer(USER_NAME, -1234, "PRIMARY")).thenReturn(new String[]{"consumer:key",
                            "consumer:secret"});
                })) {
            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            String[] keySecret = oAuthAdminServiceImpl.registerOAuthConsumer();

            Assert.assertNotNull(keySecret);
            Assert.assertEquals(keySecret.length, 2);
            Assert.assertEquals(keySecret[0], CONSUMER_KEY);
            Assert.assertEquals(keySecret[1], CONSUMER_SECRET);
        }
    }

    @DataProvider(name = "getDataForAllOAuthApplicationData")
    public Object[][] getDataForAllOAuthApplicationData() {
        return new Object[][]{{USER_NAME}, {null}};
    }

    @Test(dataProvider = "getDataForAllOAuthApplicationData")
    public void testGetAllOAuthApplicationData(String userName) throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);) {
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(-1234);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(userName);

            mockUserstore(identityUtil, oAuthComponentServiceHolder);

            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            AuthenticatedUser authenticatedUser = new AuthenticatedUser();
            oAuthAppDO.setApplicationName("testapp1");
            oAuthAppDO.setUser(authenticatedUser);
            oAuthAppDO.setBackChannelLogoutUrl(DEFAULT_BACKCHANNEL_LOGOUT_URL);
            authenticatedUser.setUserName(userName);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getOAuthConsumerAppsOfUser(userName, -1234))
                                .thenReturn(new OAuthAppDO[]{oAuthAppDO});
                    })) {
                OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
                try {
                    OAuthConsumerAppDTO[] allOAuthApplicationData = oAuthAdminServiceImpl.getAllOAuthApplicationData();
                    Assert.assertNotNull(allOAuthApplicationData);
                    Assert.assertEquals(allOAuthApplicationData.length, 1);
                    Assert.assertEquals(allOAuthApplicationData[0].getApplicationName(), "testapp1");
                } catch (IdentityOAuthAdminException allOAuthApplicationData) {
                    Assert.assertEquals(allOAuthApplicationData.getMessage(),
                            "User not logged in to get all registered OAuth Applications.");
                }
            }
        }
    }

    @DataProvider(name = "getRegisterOAuthApplicationData")
    public Object[][] getRegisterOAuthApplicationData() {

        return new String[][]{{OAuthConstants.OAuthVersions.VERSION_2, USER_NAME, null, null},
                {OAuthConstants.OAuthVersions.VERSION_2, USER_NAME, CONSUMER_KEY, CONSUMER_SECRET},
                {OAuthConstants.OAuthVersions.VERSION_2, USER_NAME, CONSUMER_KEY, null},
                {OAuthConstants.OAuthVersions.VERSION_2, USER_NAME, null, CONSUMER_SECRET},
                {null, USER_NAME, CONSUMER_KEY, CONSUMER_SECRET}
        };
    }

    @Test(dataProvider = "getRegisterOAuthApplicationData")
    public void testRegisterOAuthApplicationData(String oauthVersion, String userName, String consumerKey, String
            consumerSecret) throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolder =
                     mockStatic(OAuth2ServiceComponentHolder.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(new HashMap<>());

            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(false);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(-1234);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(userName);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            OAuthConsumerAppDTO oAuthConsumerAppDTO = getoAuthConsumerAppDTO(userName, consumerKey,
                    consumerSecret, oauthVersion);

            OAuth2ServiceComponentHolder mockOAuth2ServiceComponentHolder = mock(OAuth2ServiceComponentHolder.class);
            oAuth2ServiceComponentHolder.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(mockOAuth2ServiceComponentHolder);
            when(mockOAuth2ServiceComponentHolder.getOrganizationManager()).thenReturn(mockOrganizationManager);
            when(mockOrganizationManager.resolveOrganizationId(anyString())).thenReturn("org-id");
            when(mockOrganizationManager.isPrimaryOrganization(anyString())).thenReturn(true);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        doNothing().when(mock).addOAuthApplication(any(OAuthAppDO.class));
                    })) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);

                try {
                    oAuthAdminServiceImpl.registerOAuthApplicationData(oAuthConsumerAppDTO);
                } catch (IdentityOAuthAdminException e) {
                    if (StringUtils.isBlank(userName)) {
                        Assert.assertEquals("No authenticated user found. Failed to register OAuth App",
                                e.getMessage());
                        return;
                    }
                    Assert.fail("Error while registering OAuth APP");
                }
            }
        }
    }


    @Test
    public void testGetAllOAuthApplicationData() throws Exception {

        String username = "Moana";
        int tenantId = MultitenantConstants.SUPER_TENANT_ID;

        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(tenantId);
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(username);

        OAuthAppDO app = buildDummyOAuthAppDO(username);
        try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                (mock, context) -> {
                    when(mock.getOAuthConsumerAppsOfUser(username, tenantId)).thenReturn(new OAuthAppDO[]{app});
                })) {

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            OAuthConsumerAppDTO[] oAuthConsumerApps = oAuthAdminServiceImpl.getAllOAuthApplicationData();
            Assert.assertTrue((oAuthConsumerApps.length == 1), "OAuth consumer application count should be one.");
            assertAllAttributesOfConsumerAppDTO(oAuthConsumerApps[0], app);
        }
    }

    @Test(expectedExceptions = IdentityOAuthAdminException.class)
    public void testGetAllOAuthApplicationDataException() throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);) {
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(-1234);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(null);

            mockUserstore(identityUtil, oAuthComponentServiceHolder);

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            oAuthAdminServiceImpl.getAllOAuthApplicationData();
        }
    }

    @DataProvider(name = "setAccessTokenClaims")
    public Object[][] getOAuthApplicationData() {

        return new Object[][] {
                { "v0.0.0", true },
                { "v1.0.0", true },
                { "v2.0.0", true },
                { "v0.0.0", false },
                { "v1.0.0", false },
                { "v2.0.0", false }
        };
    }

    @Test(dataProvider = "setAccessTokenClaims")
    public void testGetOAuthApplicationData(String appVersion, boolean claimSeparationFeatureEnabled) throws Exception {

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic = mockStatic(
                OAuthServerConfiguration.class);) {
            // Mock and initialize the OAuthServerConfiguration.
            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            lenient().when(mockOAuthServerConfiguration.getTimeStampSkewInSeconds()).thenReturn(300L);

            try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
                 MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);) {

                String consumerKey = "some-consumer-key";
                Mockito.when(tenantManager.getTenantId(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                        .thenReturn(MultitenantConstants.SUPER_TENANT_ID);

                identityUtil.when(() -> IdentityUtil.getProperty(ENABLE_CLAIMS_SEPARATION_FOR_ACCESS_TOKEN))
                        .thenReturn(claimSeparationFeatureEnabled ? "true" : "false");

                mockServiceProvider = mock(ServiceProvider.class);
                oAuth2Util.when(() -> OAuth2Util.getServiceProvider(anyString(), anyString()))
                        .thenReturn(mockServiceProvider);
                when(mockServiceProvider.getApplicationVersion()).thenReturn(appVersion);

                OAuthAppDO app = buildDummyOAuthAppDO("some-user-name");
                try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                        (mock, context) -> {
                            when(mock.getAppInformation(consumerKey, MultitenantConstants.SUPER_TENANT_ID))
                                    .thenReturn(app);
                        })) {

                    ApplicationManagementService appMgtService = mock(ApplicationManagementService.class);
                    OAuth2ServiceComponentHolder.setApplicationMgtService(appMgtService);
                    when(appMgtService.getServiceProvider(consumerKey, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                            .thenReturn(mockServiceProvider);

                    OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
                    OAuthConsumerAppDTO oAuthConsumerApp = oAuthAdminServiceImpl.getOAuthApplicationData(consumerKey,
                            MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
                    oAuthConsumerApp.setUsername(app.getUser().toString());

                    assertAllAttributesOfConsumerAppDTO(oAuthConsumerApp, app);
                }
            }
        }
    }

    private void assertAllAttributesOfConsumerAppDTO(OAuthConsumerAppDTO consumerAppDTO, OAuthAppDO appDO) {

        Assert.assertEquals(consumerAppDTO.getApplicationName(), appDO.getApplicationName());
        Assert.assertEquals(consumerAppDTO.getOauthConsumerKey(), appDO.getOauthConsumerKey());
        Assert.assertEquals(consumerAppDTO.getOauthConsumerSecret(), appDO.getOauthConsumerSecret());
        Assert.assertEquals(consumerAppDTO.getCallbackUrl(), appDO.getCallbackUrl());
        Assert.assertEquals(consumerAppDTO.getOAuthVersion(), appDO.getOauthVersion());
        Assert.assertEquals(consumerAppDTO.getUsername(), appDO.getUser().toString());
        Assert.assertEquals(consumerAppDTO.getGrantTypes(), appDO.getGrantTypes());
        Assert.assertEquals(consumerAppDTO.getScopeValidators(), appDO.getScopeValidators());
        Assert.assertEquals(consumerAppDTO.getPkceSupportPlain(), appDO.isPkceSupportPlain());
        Assert.assertEquals(consumerAppDTO.getPkceMandatory(), appDO.isPkceMandatory());
        Assert.assertEquals(consumerAppDTO.getState(), appDO.getState());
        Assert.assertEquals(consumerAppDTO.getUserAccessTokenExpiryTime(), appDO.getUserAccessTokenExpiryTime());
        Assert.assertEquals(consumerAppDTO.getApplicationAccessTokenExpiryTime(),
                appDO.getApplicationAccessTokenExpiryTime());
        Assert.assertEquals(consumerAppDTO.getRefreshTokenExpiryTime(), appDO.getRefreshTokenExpiryTime());

        assertArrayEquals(consumerAppDTO.getAudiences(), appDO.getAudiences());

        Assert.assertEquals(consumerAppDTO.isRequestObjectSignatureValidationEnabled(),
                appDO.isRequestObjectSignatureValidationEnabled());
        Assert.assertEquals(consumerAppDTO.isIdTokenEncryptionEnabled(), appDO.isIdTokenEncryptionEnabled());
        Assert.assertEquals(consumerAppDTO.getIdTokenEncryptionAlgorithm(), appDO.getIdTokenEncryptionAlgorithm());
        Assert.assertEquals(consumerAppDTO.getIdTokenEncryptionMethod(), appDO.getIdTokenEncryptionMethod());
        Assert.assertEquals(consumerAppDTO.getBackChannelLogoutUrl(), appDO.getBackChannelLogoutUrl());
        Assert.assertEquals(consumerAppDTO.getIdTokenExpiryTime(), appDO.getIdTokenExpiryTime());
        Assert.assertEquals(consumerAppDTO.getFrontchannelLogoutUrl(), appDO.getFrontchannelLogoutUrl());
        Assert.assertEquals(consumerAppDTO.isBypassClientCredentials(), appDO.isBypassClientCredentials());
        Assert.assertEquals(consumerAppDTO.getRenewRefreshTokenEnabled(), appDO.getRenewRefreshTokenEnabled());
    }

    private void assertArrayEquals(String[] audiences, String[] audiencesToCompare) {
        List<String> list1 = new ArrayList<>(Arrays.asList(audiences));
        List<String> list2 = new ArrayList<>(Arrays.asList(audiencesToCompare));
        list1.removeAll(list2);
        Assert.assertTrue(list1.isEmpty());
    }

    @DataProvider(name = "getAppInformationExceptions")
    public Object[][] getAppInformationExceptions() {
        return new Object[][]{{"InvalidOAuthClientException"}, {"IdentityOAuth2Exception"}};
    }

    @Test(dataProvider = "getAppInformationExceptions", expectedExceptions = IdentityOAuthAdminException.class)
    public void testGetOAuthApplicationDataException(String exception) throws Exception {

        String consumerKey = "invalid_consumer_key";

        try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                (mock, context) -> {
                    switch (exception) {
                        case "InvalidOAuthClientException":
                            when(mock.getAppInformation(consumerKey, MultitenantConstants.SUPER_TENANT_ID))
                                    .thenThrow(InvalidOAuthClientException.class);
                            break;
                        case "IdentityOAuth2Exception":
                            when(mock.getAppInformation(consumerKey, MultitenantConstants.SUPER_TENANT_ID))
                                    .thenThrow(IdentityOAuth2Exception.class);
                    }
                })) {

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            oAuthAdminServiceImpl.getOAuthApplicationData(consumerKey, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
        }
    }

    @DataProvider(name = "clientSecretHashCacheInvalidation")
    public Object[][] clientSecretHashCacheInvalidationData() {

        return new Object[][]{
                // hashingEnabled, secretAlreadyProcessed, expectCacheClear
                {false, true,  false},  // hashing disabled: cache never cleared
                {true,  true,  false},  // hashing enabled, secret already hashed: no clear
                {true,  false, true},   // hashing enabled, plaintext secret in cache: clear triggered
        };
    }

    @Test(dataProvider = "clientSecretHashCacheInvalidation")
    public void testGetOAuthApplicationData_clientSecretHashCacheInvalidation(
            boolean hashingEnabled, boolean secretAlreadyProcessed, boolean expectCacheClear) throws Exception {

        String consumerKey = "test-consumer-key";
        OAuthAppDO app = buildDummyOAuthAppDO("test-user");

        // OAuthServerConfiguration must be stubbed before OAuth2Util is instrumented,
        // because OAuth2Util's static initializer calls OAuthServerConfiguration.getInstance().
        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigStatic =
                     mockStatic(OAuthServerConfiguration.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);

            try (MockedStatic<OAuth2Util> oAuth2UtilStatic = mockStatic(OAuth2Util.class);
                 MockedStatic<IdentityUtil> identityUtilStatic = mockStatic(IdentityUtil.class);
                 MockedStatic<AppInfoCache> appInfoCacheStatic = mockStatic(AppInfoCache.class);
                 MockedConstruction<OAuthAppDAO> ignored = Mockito.mockConstruction(OAuthAppDAO.class,
                         (mock, context) ->
                                 when(mock.getAppInformation(consumerKey, MultitenantConstants.SUPER_TENANT_ID))
                                         .thenReturn(app))) {

                // Disable claim separation so the test focuses on hashing logic only.
                identityUtilStatic.when(() -> IdentityUtil.getProperty(ENABLE_CLAIMS_SEPARATION_FOR_ACCESS_TOKEN))
                        .thenReturn("false");

                oAuth2UtilStatic.when(OAuth2Util::isClientSecretHashingEnabled).thenReturn(hashingEnabled);

                if (hashingEnabled) {
                    TokenPersistenceProcessor mockProcessor = mock(TokenPersistenceProcessor.class);
                    // Use doReturn to safely stub a default interface method.
                    doReturn(secretAlreadyProcessed).when(mockProcessor).isProcessed(anyString());
                    oAuth2UtilStatic.when(OAuth2Util::getClientSecretPersistenceProcessor)
                            .thenReturn(mockProcessor);
                }

                AppInfoCache mockCache = mock(AppInfoCache.class);
                appInfoCacheStatic.when(AppInfoCache::getInstance).thenReturn(mockCache);
                // Simulate cache miss so the app is loaded from DAO.
                lenient().when(mockCache.getValueFromCache(consumerKey, SUPER_TENANT_DOMAIN_NAME)).thenReturn(null);

                OAuthAdminServiceImpl service = new OAuthAdminServiceImpl();
                OAuthConsumerAppDTO result = service.getOAuthApplicationData(consumerKey, SUPER_TENANT_DOMAIN_NAME);

                Assert.assertNotNull(result, "DTO should not be null");
                Assert.assertEquals(result.getOauthConsumerKey(), app.getOauthConsumerKey(),
                        "Consumer key in DTO should match the app");

                if (expectCacheClear) {
                    verify(mockCache, times(1)).clearCacheEntry(consumerKey, SUPER_TENANT_DOMAIN_NAME);
                } else {
                    verify(mockCache, never()).clearCacheEntry(consumerKey, SUPER_TENANT_DOMAIN_NAME);
                }
            }
        }
    }

    @Test
    public void testGetOAuthApplicationDataByAppName() throws Exception {

        String appName = "some-app-name";
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(SUPER_TENANT_ID);

        // Create oauth application data.
        OAuthAppDO app = buildDummyOAuthAppDO("some-user-name");
        try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                (mock, context) -> {
                    when(mock.getAppInformationByAppName(appName, SUPER_TENANT_ID)).thenReturn(app);
                })) {

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            OAuthConsumerAppDTO oAuthConsumerApp = oAuthAdminServiceImpl.getOAuthApplicationDataByAppName(appName);
            Assert.assertEquals(oAuthConsumerApp.getApplicationName(), app.getApplicationName(),
                    "Application name should be same as the application name in app data object.");
        }
    }

    @Test(dataProvider = "getAppInformationExceptions", expectedExceptions = IdentityOAuthAdminException.class)
    public void testGetOAuthApplicationDataByAppNameException(String exception) throws Exception {

        String appName = "some-app-name";
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(SUPER_TENANT_ID);

        try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                (mock, context) -> {
                    switch (exception) {
                        case "InvalidOAuthClientException":
                            when(mock.getAppInformationByAppName(appName, SUPER_TENANT_ID))
                                    .thenThrow(InvalidOAuthClientException.class);
                            break;
                        case "IdentityOAuth2Exception":
                            when(mock.getAppInformationByAppName(appName, SUPER_TENANT_ID))
                                    .thenThrow(IdentityOAuth2Exception.class);
                    }
                })) {

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            oAuthAdminServiceImpl.getOAuthApplicationDataByAppName(appName);
        }
    }

    @Test
    public void testGetOAuthApplicationDataByAppNameWithAccessTokenClaimsSeparationFeatureDisabled()
            throws Exception {

        String appName = "test-app";
        String consumerKey = "test-consumer-key";
        int tenantId = SUPER_TENANT_ID;

        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(tenantId);

        // Create oauth application data
        OAuthAppDO app = buildDummyOAuthAppDO("test-user");
        app.setOauthConsumerKey(consumerKey);
        app.setApplicationName(appName);

        try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                (mock, context) -> {
                    when(mock.getAppInformationByAppName(appName, tenantId)).thenReturn(app);
                });
             MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {

            // Mock IdentityTenantUtil.getTenantDomain
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(tenantId))
                    .thenReturn(SUPER_TENANT_DOMAIN_NAME);

            // Mock feature flag to be disabled
            identityUtil.when(() -> IdentityUtil.getProperty(ENABLE_CLAIMS_SEPARATION_FOR_ACCESS_TOKEN))
                    .thenReturn("false");

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            OAuthConsumerAppDTO result = oAuthAdminServiceImpl.getOAuthApplicationDataByAppName(appName, tenantId);

            // Verify the result
            Assert.assertNotNull(result);
            Assert.assertEquals(result.getApplicationName(), appName);
            Assert.assertEquals(result.getOauthConsumerKey(), consumerKey);
        }
    }

    @Test
    public void testGetOAuthApplicationDataByAppNameWithAccessTokenClaimsSeparationFeatureEnabled()
            throws Exception {

        String appName = "test-app-enabled";
        String consumerKey = "test-consumer-key-enabled";
        int tenantId = SUPER_TENANT_ID;

        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(tenantId);

        // Create oauth application data
        OAuthAppDO app = buildDummyOAuthAppDO("test-user");
        app.setOauthConsumerKey(consumerKey);
        app.setApplicationName(appName);

        try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                (mock, context) -> {
                    when(mock.getAppInformationByAppName(appName, tenantId)).thenReturn(app);
                });
             MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuth2Util> oauth2Util = mockStatic(OAuth2Util.class)) {

            // Mock IdentityTenantUtil.getTenantDomain
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(tenantId))
                    .thenReturn(SUPER_TENANT_DOMAIN_NAME);

            // Mock feature flag to be enabled
            identityUtil.when(() -> IdentityUtil.getProperty(ENABLE_CLAIMS_SEPARATION_FOR_ACCESS_TOKEN))
                    .thenReturn("true");

            // Mock service provider and OAuth2Util calls
            ServiceProvider serviceProvider = new ServiceProvider();
            serviceProvider.setApplicationName(appName);
            serviceProvider.setApplicationVersion("v1.0.0");

            oauth2Util.when(() -> OAuth2Util.getServiceProvider(consumerKey, SUPER_TENANT_DOMAIN_NAME))
                    .thenReturn(serviceProvider);
            oauth2Util.when(() -> OAuth2Util.isAppVersionAllowed(anyString(), anyString()))
                    .thenReturn(false); // App not enabled for the new feature

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            OAuthConsumerAppDTO result = oAuthAdminServiceImpl.getOAuthApplicationDataByAppName(appName, tenantId);

            // Verify the result
            Assert.assertNotNull(result);
            Assert.assertEquals(result.getApplicationName(), appName);
            Assert.assertEquals(result.getOauthConsumerKey(), consumerKey);
            
            // Verify that OAuth2Util.getServiceProvider was called when feature is enabled
            oauth2Util.verify(() -> OAuth2Util.getServiceProvider(consumerKey, SUPER_TENANT_DOMAIN_NAME), times(1));
        }
    }

    private OAuthAppDO buildDummyOAuthAppDO(String ownerUserName) {

        // / Create oauth application data.
        OAuthAppDO app = new OAuthAppDO();
        app.setApplicationName("some-application-name");
        app.setCallbackUrl("http://call-back-url.com");
        app.setOauthConsumerKey("some-consumer-key");
        app.setOauthConsumerSecret("some-consumer-secret");
        app.setOauthVersion("some-oauth-version");
        app.setGrantTypes("some-grant-types");
        app.setScopeValidators(new String[]{"some-scope-valiator-1", "some-scope-valiator-2"});
        // Create authenticated user.
        AuthenticatedUser user = new AuthenticatedUser();
        user.setUserStoreDomain(UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME);
        user.setUserName(ownerUserName);
        user.setTenantDomain("wso2.com");
        // Set authenticated user to the app data object.
        app.setUser(user);
        app.setPkceMandatory(true);
        app.setPkceSupportPlain(true);
        app.setUserAccessTokenExpiryTime(1500);
        app.setApplicationAccessTokenExpiryTime(2000);
        app.setRefreshTokenExpiryTime(3000);

        app.setState("ACTIVE");
        app.setAudiences(new String[] { "audience1", "audience2"});
        app.setRequestObjectSignatureValidationEnabled(true);
        app.setIdTokenEncryptionEnabled(true);
        app.setIdTokenEncryptionAlgorithm("RSA-11");
        app.setIdTokenEncryptionMethod("Method1");
        app.setBackChannelLogoutUrl("https://localhost/app/logout");
        app.setIdTokenExpiryTime(8000);
        app.setFrontchannelLogoutUrl("https://localhost/app/frontchannellogout");
        app.setBypassClientCredentials(true);
        app.setRenewRefreshTokenEnabled("false");

        return app;
    }

    @DataProvider(name = "getUpdateConsumerAppTestData")
    public Object[][] getUpdateConsumerAppTestData() {

        return new Object[][]{
                // Logged In user , App Owner in Request , App Owner in request exists, Excepted App Owner after update
                {"admin@carbon.super", "H2/new-app-owner@carbon.super", false, "original-app-owner@wso2.com",
                        true, "v2.0.0"},
                {"admin@carbon.super", "H2/new-app-owner@carbon.super", true, "H2/new-app-owner@carbon.super",
                        true, "v2.0.0"},
                {"admin@wso2.com", "H2/new-app-owner@wso2.com", false, "original-app-owner@wso2.com",
                        true, "v2.0.0"},
                {"admin@wso2.com", "H2/new-app-owner@wso2.com", true, "H2/new-app-owner@wso2.com",
                        true, "v2.0.0"},
                {"admin@carbon.super", "H2/new-app-owner@carbon.super", false, "original-app-owner@wso2.com",
                        false, "v2.0.0"},
        };
    }

    private AuthenticatedUser buildUser(String fullQualifiedUsername) {
        String tenantDomain = MultitenantUtils.getTenantDomain(fullQualifiedUsername);
        String userStoreDomain = UserCoreUtil.extractDomainFromName(fullQualifiedUsername);

        String domainFreeName = UserCoreUtil.removeDomainFromName(fullQualifiedUsername);
        String username = MultitenantUtils.getTenantAwareUsername(domainFreeName);

        AuthenticatedUser user = new AuthenticatedUser();
        user.setUserName(username);
        user.setUserStoreDomain(userStoreDomain);
        user.setTenantDomain(tenantDomain);

        return user;
    }

    @Test(dataProvider = "getUpdateConsumerAppTestData")
    public void testUpdateConsumerApplication(String loggedInUsername,
                                              String appOwnerInRequest,
                                              boolean appOwnerInRequestExists,
                                              String expectedAppOwnerAfterUpdate,
                                              boolean claimSeparationFeatureEnabled, String appVersion)
            throws Exception {

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic = mockStatic(
                OAuthServerConfiguration.class);) {
            // Mock and initialize the OAuthServerConfiguration.
            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            lenient().when(mockOAuthServerConfiguration.getTimeStampSkewInSeconds()).thenReturn(300L);

            try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
                 MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                         mockStatic(OAuthComponentServiceHolder.class);
                 MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {

                identityUtil.when(() -> IdentityUtil.getProperty(ENABLE_CLAIMS_SEPARATION_FOR_ACCESS_TOKEN))
                        .thenReturn(claimSeparationFeatureEnabled ? "true" : "false");

                oAuth2Util.when(() -> OAuth2Util.getServiceProvider(anyString(), anyString()))
                        .thenReturn(mockServiceProvider);
                when(mockServiceProvider.getApplicationVersion()).thenReturn(appVersion);

                AuthenticatedUser loggedInUser = buildUser(loggedInUsername);
                identityUtil.when(() -> IdentityUtil.isUserStoreCaseSensitive(anyString(), anyInt())).thenReturn(true);
                identityUtil.when(() -> IdentityUtil.addDomainToName(anyString(), anyString())).thenCallRealMethod();

                PrivilegedCarbonContext.startTenantFlow();
                PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain(loggedInUser.getTenantDomain());
                PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(
                        IdentityTenantUtil.getTenantId(loggedInUser.getTenantDomain()));
                PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(loggedInUser.getUserName());
                PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

                AuthenticatedUser appOwner = buildUser(appOwnerInRequest);
                String tenantAwareUsernameOfAppOwner =
                        MultitenantUtils.getTenantAwareUsername(appOwner.toFullQualifiedUsername());

                when(userStoreManager.isExistingUser(tenantAwareUsernameOfAppOwner)).thenReturn(
                        appOwnerInRequestExists);

                String consumerKey = UUID.randomUUID().toString();
                OAuthAppDO app = buildDummyOAuthAppDO("original-app-owner");
                AuthenticatedUser originalOwner = app.getAppOwner();

                try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                        (mock, context) -> {
                            when(mock.getAppInformation(consumerKey,
                                    IdentityTenantUtil.getTenantId(loggedInUser.getTenantDomain())))
                                    .thenReturn(app);
                        })) {

                    ApplicationManagementService appMgtService = mock(ApplicationManagementService.class);
                    OAuth2ServiceComponentHolder.setApplicationMgtService(appMgtService);
                    when(appMgtService.getServiceProvider(consumerKey, MultitenantConstants.SUPER_TENANT_DOMAIN_NAME))
                            .thenReturn(mockServiceProvider);

                    OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
                    OAuthConsumerAppDTO consumerAppDTO = new OAuthConsumerAppDTO();
                    consumerAppDTO.setApplicationName("new-application-name");
                    consumerAppDTO.setCallbackUrl("http://new-call-back-url.com");
                    consumerAppDTO.setOauthConsumerKey(consumerKey);
                    consumerAppDTO.setOauthConsumerSecret("some-consumer-secret");
                    consumerAppDTO.setOAuthVersion("new-oauth-version");
                    consumerAppDTO.setUsername(appOwner.toFullQualifiedUsername());

                    mockOAuthComponentServiceHolder(oAuthComponentServiceHolder);

                    String tenantDomain = MultitenantUtils.getTenantDomain(appOwnerInRequest);
                    String userStoreDomain = UserCoreUtil.extractDomainFromName(appOwnerInRequest);
                    String domainFreeName = UserCoreUtil.removeDomainFromName(appOwnerInRequest);
                    String username = MultitenantUtils.getTenantAwareUsername(domainFreeName);

                    org.wso2.carbon.user.core.common.User user = new org.wso2.carbon.user.core.common.User();
                    user.setUsername(username);
                    user.setTenantDomain(tenantDomain);
                    user.setUserStoreDomain(userStoreDomain);
                    Mockito.when(mockAbstractUserStoreManager.getUser(any(), anyString())).thenReturn(user);
                    Mockito.when(mockAbstractUserStoreManager.isExistingUser(anyString()))
                            .thenReturn(appOwnerInRequestExists);

                    oAuthAdminServiceImpl.updateConsumerApplication(consumerAppDTO);
                    OAuthConsumerAppDTO updatedOAuthConsumerApp =
                            oAuthAdminServiceImpl.getOAuthApplicationData(consumerKey,
                                    tenantDomain);
                    Assert.assertEquals(updatedOAuthConsumerApp.getApplicationName(),
                            consumerAppDTO.getApplicationName(),
                            "Updated Application name should be same as the application name in consumerAppDTO " +
                                    "data object.");
                    Assert.assertEquals(updatedOAuthConsumerApp.getCallbackUrl(), consumerAppDTO.getCallbackUrl(),
                            "Updated Application callbackUrl should be same as the callbackUrl in consumerAppDTO " +
                                    "data object.");

                    if (appOwnerInRequestExists) {
                        // Application update should change the app owner if the app owner sent in the request is a
                        // valid user.
                        Assert.assertNotEquals(updatedOAuthConsumerApp.getUsername(),
                                originalOwner.toFullQualifiedUsername());
                    }
                    Assert.assertEquals(updatedOAuthConsumerApp.getUsername(), expectedAppOwnerAfterUpdate);
                }
            }
        }
    }

    @Test
    public void testUpdateOauthSecretKey() throws Exception {

        try (MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class)) {
            oAuthUtil.when(OAuthUtil::getRandomNumberSecure).thenReturn(UPDATED_CONSUMER_SECRET);
            oAuthUtil.when(() -> OAuthUtil.buildConsumerAppDTO(any())).thenCallRealMethod();
            PrivilegedCarbonContext.getThreadLocalCarbonContext()
                    .setTenantDomain(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserId(USER_ID);
            OAuthAdminServiceImpl oAuthAdminServiceImpl = spy(new OAuthAdminServiceImpl());
            doNothing().when(oAuthAdminServiceImpl).updateAppAndRevokeTokensAndAuthzCodes(anyString(),
                    any(Properties.class));

            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            oAuthAppDO.setOauthConsumerKey(CONSUMER_KEY);
            oAuthAppDO.setOauthConsumerSecret(UPDATED_CONSUMER_SECRET);
            oAuthAppDO.setBackChannelLogoutUrl(DEFAULT_BACKCHANNEL_LOGOUT_URL);

            AuthenticatedUser authenticatedUser = new AuthenticatedUser();
            authenticatedUser.setUserName("test_user");
            oAuthAppDO.setAppOwner(authenticatedUser);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(CONSUMER_KEY, MultitenantConstants.SUPER_TENANT_ID)).thenReturn(
                                oAuthAppDO);
                    })) {

                OAuthConsumerAppDTO oAuthConsumerAppDTO;
                oAuthConsumerAppDTO = oAuthAdminServiceImpl.updateAndRetrieveOauthSecretKey(CONSUMER_KEY);

                Assert.assertEquals(oAuthConsumerAppDTO.getOauthConsumerSecret(), UPDATED_CONSUMER_SECRET);
            }
        }
    }

    @Test(expectedExceptions = IdentityOAuthAdminException.class)
    public void testUpdateOauthSecretKeyWithException() throws Exception {

        try (MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class)) {
            oAuthUtil.when(OAuthUtil::getRandomNumberSecure).thenReturn(UPDATED_CONSUMER_SECRET);
            oAuthUtil.when(() -> OAuthUtil.buildConsumerAppDTO(any())).thenCallRealMethod();
            PrivilegedCarbonContext.getThreadLocalCarbonContext()
                    .setTenantDomain(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserId(USER_ID);

            OAuthAdminServiceImpl oAuthAdminServiceImpl = spy(new OAuthAdminServiceImpl());
            doThrow(new IdentityOAuthAdminException("Error while regenerating consumer secret")).when(
                    oAuthAdminServiceImpl).updateAppAndRevokeTokensAndAuthzCodes(anyString(), any(Properties.class));

            OAuthAppDO oAuthAppDO = new OAuthAppDO();
            oAuthAppDO.setOauthConsumerKey(CONSUMER_KEY);
            oAuthAppDO.setOauthConsumerSecret(UPDATED_CONSUMER_SECRET);
            oAuthAppDO.setBackChannelLogoutUrl(DEFAULT_BACKCHANNEL_LOGOUT_URL);

            AuthenticatedUser authenticatedUser = new AuthenticatedUser();
            authenticatedUser.setUserName("test_user");
            oAuthAppDO.setAppOwner(authenticatedUser);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(CONSUMER_KEY, MultitenantConstants.SUPER_TENANT_ID)).thenReturn(
                                oAuthAppDO);
                    })) {
                oAuthAdminServiceImpl.updateAndRetrieveOauthSecretKey(CONSUMER_KEY);
            }
        }
    }

    @DataProvider(name = "persistenceProcessorDataProvider")
    public Object[][] persistenceProcessorDataProvider() {

        return new Object[][]{
                {new EncryptionDecryptionPersistenceProcessor(), false},
                {new EncryptionDecryptionPersistenceProcessor(), true},
                {new HashingPersistenceProcessor(), false},
                {new PlainTextPersistenceProcessor(), false}
        };
    }

    @Test(dataProvider = "persistenceProcessorDataProvider")
    public void testClearTokenCacheForEachPersistenceProcessor(
            TokenPersistenceProcessor tokenPersistenceProcessor, boolean expectException) throws Exception {

        try (MockedStatic<OAuthTokenPersistenceFactory> mockedOAuthTokenPersistenceFactory =
                     mockStatic(OAuthTokenPersistenceFactory.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class, invocation ->
                     // The cache key builders use this private method, which has to be real for the keys to be built.
                     "buildUserTypeAwareCacheKeyString".equals(invocation.getMethod().getName()) ?
                             invocation.callRealMethod() : Mockito.RETURNS_DEFAULTS.answer(invocation));
             MockedStatic<CryptoUtil> mockedCryptoUtil = mockStatic(CryptoUtil.class);
             MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthUtil> oAuthUtil = mockStatic(OAuthUtil.class)) {

            Set<AccessTokenDO> activeTokens = getDetailedTokens();
            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();

            OAuthTokenPersistenceFactory mockTokenPersistenceFactory = mock(OAuthTokenPersistenceFactory.class);
            mockedOAuthTokenPersistenceFactory.when(OAuthTokenPersistenceFactory::getInstance)
                    .thenReturn(mockTokenPersistenceFactory);
            when(mockTokenPersistenceFactory.getAccessTokenDAOImpl(anyString())).thenReturn(mockAccessTokenDAO);
            when(mockTokenPersistenceFactory.getAuthorizationCodeDAO()).thenReturn(mockAuthorizationCodeDAO);
            when(mockTokenPersistenceFactory.getTokenManagementDAO()).thenReturn(mockTokenManagementDAO);
            when(mockAccessTokenDAO.getActiveAcessTokenDataByConsumerKey(CONSUMER_KEY)).thenReturn(activeTokens);

            CryptoUtil mockCryptoUtilInstance = mock(CryptoUtil.class);
            mockedCryptoUtil.when(CryptoUtil::getDefaultCryptoUtil).thenReturn(mockCryptoUtilInstance);
            oAuth2Util.when(OAuth2Util::getPersistenceProcessor).thenReturn(tokenPersistenceProcessor);
            oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserIdAndUserType(any(), any(), any(),
                    any(), any())).thenCallRealMethod();
            oAuth2Util.when(() -> OAuth2Util.buildCacheKeyStringForTokenWithUserId(any(), any(), any(), any()))
                    .thenCallRealMethod();

            if (expectException) {
                when(mockCryptoUtilInstance.base64DecodeAndDecrypt(anyString())).thenThrow(new CryptoException());
                oAuthUtil.when(() -> OAuthUtil.handleError(anyString(), any(Exception.class)))
                        .thenAnswer(invocation -> {
                            String msg = invocation.getArgument(0);
                            Exception ex = invocation.getArgument(1);
                            return new IdentityOAuthAdminException(msg, ex);
                        });
                try {
                    oAuthAdminServiceImpl.updateAppAndRevokeTokensAndAuthzCodes(CONSUMER_KEY, new Properties());
                    Assert.fail("Expected IdentityOAuthAdminException to be thrown.");
                } catch (IdentityOAuthAdminException e) {
                    Assert.assertTrue(e.getMessage().contains(
                            "Failed to retrieve the pre-processed access token for consumer key"));
                    verify(mockCryptoUtilInstance, times(1)).base64DecodeAndDecrypt(anyString());
                }
            } else {
                byte[] mockDecryptedData = CONSUMER_KEY.getBytes();
                when(mockCryptoUtilInstance.base64DecodeAndDecrypt(anyString())).thenReturn(mockDecryptedData);
                oAuthAdminServiceImpl.updateAppAndRevokeTokensAndAuthzCodes(CONSUMER_KEY, new Properties());

                if (tokenPersistenceProcessor instanceof EncryptionDecryptionPersistenceProcessor) {
                    verify(mockCryptoUtilInstance, times(2)).base64DecodeAndDecrypt(anyString());
                } else {
                    verify(mockCryptoUtilInstance, never()).base64DecodeAndDecrypt(anyString());
                }
            }
        }
    }

    private static Set<AccessTokenDO> getDetailedTokens() {

        Set<AccessTokenDO> activeDetailedTokens = new HashSet<>();
        AccessTokenDO accessTokenDO1 = new AccessTokenDO();
        AccessTokenDO accessTokenDO2 = new AccessTokenDO();
        accessTokenDO1.setAccessToken(ACCESS_TOKEN);
        accessTokenDO2.setAccessToken(ACCESS_TOKEN);
        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setUserId(USER_ID);
        accessTokenDO1.setAuthzUser(authenticatedUser);
        accessTokenDO2.setAuthzUser(authenticatedUser);
        activeDetailedTokens.add(accessTokenDO1);
        activeDetailedTokens.add(accessTokenDO2);
        return activeDetailedTokens;
    }

    @Test
    public void testGetSupportedTokens() throws Exception {

        OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();

        List<String> supportedTokenTypes = oAuthAdminService.getSupportedTokenTypes();
        Assert.assertEquals(supportedTokenTypes.size(), 2);
        Assert.assertTrue(supportedTokenTypes.contains("Default"));
        Assert.assertTrue(supportedTokenTypes.contains("JWT"));

        // Calling again to test that the same list is returned again.
        List<String> supportedTokenTypesCall2 = oAuthAdminService.getSupportedTokenTypes();
        Assert.assertEquals(supportedTokenTypesCall2.size(), 2);
        Assert.assertTrue(supportedTokenTypesCall2.contains("Default"));
        Assert.assertTrue(supportedTokenTypesCall2.contains("JWT"));
    }

    @Test
    public void testRevokeIssuedTokensByApplication() throws Exception {

        String userId = UUID.randomUUID().toString();
        String consumerKey = UUID.randomUUID().toString();
        String accessToken = UUID.randomUUID().toString();
        String refreshToken = UUID.randomUUID().toString();

        OAuthAppDO oAuthAppDO = new OAuthAppDO();
        oAuthAppDO.setOauthConsumerKey(consumerKey);
        oAuthAppDO.setApplicationName("some-user-name");

        try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                (mock, context) -> {
                    when(mock.getAppInformation(consumerKey)).thenReturn(oAuthAppDO);
                })) {

            AuthenticatedUser user = buildUser("some-user-name");
            user.setUserId(userId);
            user.setFederatedIdPName(TestConstants.LOCAL_IDP);

            OAuthAppRevocationRequestDTO oAuthAppRevocationRequestDTO = new OAuthAppRevocationRequestDTO();
            oAuthAppRevocationRequestDTO.setConsumerKey(consumerKey);

            AccessTokenDO dummyToken = new AccessTokenDO();
            dummyToken.setAccessToken(accessToken);
            dummyToken.setRefreshToken(refreshToken);
            dummyToken.setAuthzUser(user);
            dummyToken.setScope(new String[]{"openid"});
            Set<AccessTokenDO> accessTokenDOSet = new HashSet<>();
            accessTokenDOSet.add(dummyToken);

            TokenManagementDAOImpl mockTokenManagementDAOImpl = mock(TokenManagementDAOImpl.class);
            setPrivateField(OAuthTokenPersistenceFactory.getInstance(), "managementDAO", mockTokenManagementDAOImpl);

            AccessTokenDAO mockAccessTokenDAO = mock(AccessTokenDAO.class);
            setPrivateField(OAuthTokenPersistenceFactory.getInstance(), "tokenDAO", mockAccessTokenDAO);

            when(mockAccessTokenDAO.getActiveAcessTokenDataByConsumerKey(anyString()))
                    .thenReturn(accessTokenDOSet);
            OAuthRevocationResponseDTO expectedOAuthRevocationResponseDTO = new OAuthRevocationResponseDTO();
            expectedOAuthRevocationResponseDTO.setError(false);

            ApplicationManagementService appMgtService = mock(ApplicationManagementService.class);
            when(appMgtService.getServiceProviderNameByClientId(consumerKey, INBOUND_AUTH2_TYPE,
                    user.getTenantDomain())).
                    thenReturn(oAuthAppDO.getApplicationName());
            OAuth2ServiceComponentHolder.setApplicationMgtService(appMgtService);

            OAuthAdminServiceImpl oAuthAdminServiceImpl = spy(new OAuthAdminServiceImpl());

            OAuthRevocationResponseDTO actualOAuthRevocationResponseDTO = oAuthAdminServiceImpl
                    .revokeIssuedTokensByApplication(oAuthAppRevocationRequestDTO);
            Assert.assertEquals(actualOAuthRevocationResponseDTO.isError(),
                    expectedOAuthRevocationResponseDTO.isError());
        }
    }

    @Test
    public void testRevokeIssuedTokensByApplicationWithEmptyConsumerKey() throws Exception {

        OAuthAppRevocationRequestDTO oAuthAppRevocationRequestDTO = new OAuthAppRevocationRequestDTO();
        oAuthAppRevocationRequestDTO.setConsumerKey("");

        OAuthAdminServiceImpl oAuthAdminServiceImpl = spy(new OAuthAdminServiceImpl());

        OAuthRevocationResponseDTO actualOAuthRevocationResponseDTO = oAuthAdminServiceImpl
                .revokeIssuedTokensByApplication(oAuthAppRevocationRequestDTO);
        Assert.assertEquals(actualOAuthRevocationResponseDTO.getErrorCode(), OAuth2ErrorCodes.INVALID_REQUEST);
    }

    @DataProvider(name = "invalidAudienceDataProvider")
    public Object[][] getInvalidAudiences() {

        return new Object[][]{
                {new String[]{" "}},
                {new String[]{""}},
                {new String[]{null}},
                {new String[]{"duplicate", "duplicate"}},
                {new String[]{null, "", "   ", "duplicate", "duplicate"}}
        };
    }

    @Test(description = "Test validating invalid audiences", dataProvider = "invalidAudienceDataProvider")
    public void testValidateAudiencesWithInvalidAudiences(String[] invalidAudience) throws Exception {

        OAuthConsumerAppDTO appDTO = new OAuthConsumerAppDTO();
        appDTO.setAudiences(invalidAudience);

        OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();

        try {
            invokePrivateMethod(oAuthAdminService, "validateAudiences", appDTO);
        } catch (InvocationTargetException ex) {
            // When the invoked method throws an exception it is wrapped in an InvocationTargetException.
            Assert.assertTrue(ex.getTargetException() instanceof IdentityOAuthClientException);
            Assert.assertEquals(((IdentityOAuthClientException) ex.getTargetException()).getErrorCode(),
                    Error.INVALID_REQUEST.getErrorCode());
        }
    }

    @DataProvider(name = "validAudienceDataProvider")
    public Object[][] getValidAudiences() {

        return new Object[][]{
                {null},
                {new String[0]},
                {new String[]{"audience1"}},
                {new String[]{"audience1", "audience2"}}
        };
    }

    @Test(description = "Test validating invalid audiences", dataProvider = "validAudienceDataProvider")
    public void testValidateAudiencesWithValidAudiences(String[] validaAudience) throws Exception {

        OAuthConsumerAppDTO appDTO = new OAuthConsumerAppDTO();
        appDTO.setAudiences(validaAudience);

        OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
        invokePrivateMethod(oAuthAdminService, "validateAudiences", appDTO);
    }

    private void mockUserstore(MockedStatic<IdentityUtil> identityUtil,
                               MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder) throws Exception {

        mockOAuthComponentServiceHolder(oAuthComponentServiceHolder);
        Mockito.when(userStoreManager.isExistingUser(anyString())).thenReturn(true);

        identityUtil.when(() -> IdentityUtil.isUserStoreCaseSensitive(anyString(), anyInt())).thenReturn(true);
    }

    private void mockOAuthComponentServiceHolder(MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder)
            throws Exception {

        oAuthComponentServiceHolder.when(OAuthComponentServiceHolder::getInstance)
                .thenReturn(mockOAuthComponentServiceHolder);
        Mockito.when(mockOAuthComponentServiceHolder.getRealmService()).thenReturn(realmService);
        Mockito.when(tenantManager.getTenant(anyInt())).thenReturn(mockTenant);
        Mockito.when(mockTenant.getAssociatedOrganizationUUID()).thenReturn(null);
        Mockito.when(realmService.getTenantUserRealm(anyInt())).thenReturn(userRealm);
        Mockito.when(userRealm.getUserStoreManager()).thenReturn(mockAbstractUserStoreManager);
    }

    @Test(description = "Test validating invalid token auth methods")
    private void testValidateTokenAuthenticationWithValidAuthentication() throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {
            List<String> tokenEndPointAuthMethods = new ArrayList<>();
            tokenEndPointAuthMethods.add("private_key_jwt");
            tokenEndPointAuthMethods.add("tls_client_auth");
            identityUtil.when(() -> IdentityUtil.getPropertyAsList(anyString())).thenReturn(tokenEndPointAuthMethods);
            OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
            invokePrivateMethod(oAuthAdminService, "validateFAPITokenAuthMethods",
                    "tls_client_auth");
        }
    }

    @Test(description = "Test validating invalid token auth methods")
    private void testValidateTokenAuthenticationWithInvalidAuthentication() throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {
            List<String> tokenEndPointAuthMethods = new ArrayList<>();
            tokenEndPointAuthMethods.add("private_key_jwt");
            tokenEndPointAuthMethods.add("tls_client_auth");
            identityUtil.when(() -> IdentityUtil.getPropertyAsList(anyString())).thenReturn(tokenEndPointAuthMethods);
            OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
            try {
                invokePrivateMethod(oAuthAdminService, "validateFAPITokenAuthMethods",
                        "invalid_auth");
            } catch (InvocationTargetException ex) {
                Assert.assertTrue(ex.getTargetException() instanceof IdentityOAuthClientException);
                Assert.assertEquals(((IdentityOAuthClientException) ex.getTargetException()).getErrorCode(),
                        Error.INVALID_REQUEST.getErrorCode());
            }
        }
    }

    @DataProvider(name = "fapiBindingTypeOnUpdateData")
    public Object[][] fapiBindingTypeOnUpdateData() {

        return new Object[][]{
                // Stored FAPI profile of the application, whether DPoP is expected to be rejected.
                {"FAPI2_SECURITY", false},
                {"FAPI1_ADVANCED", true},
        };
    }

    /**
     * Verifies that an update without a FAPI profile validates the token binding type against the stored FAPI
     * profile, which the update keeps, instead of the default FAPI profile.
     */
    @Test(dataProvider = "fapiBindingTypeOnUpdateData")
    public void testUpdateFapiApplicationValidatesBindingAgainstStoredProfile(String storedFapiProfile,
                                                                              boolean isDPoPRejected)
            throws Exception {

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic = mockStatic(
                OAuthServerConfiguration.class);
             MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<FapiUtil> fapiUtil = mockStatic(FapiUtil.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class)) {
            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(false);
            // The default FAPI profile differs from the stored profile of the FAPI 2.0 application.
            fapiUtil.when(() -> FapiUtil.getDefaultFapiProfile(any())).thenReturn(FapiProfileEnum.FAPI1_ADVANCED);
            oAuth2Util.when(() -> OAuth2Util.getServiceProvider(anyString(), anyString()))
                    .thenReturn(mockServiceProvider);

            AuthenticatedUser loggedInUser = buildUser("admin@carbon.super");
            PrivilegedCarbonContext.startTenantFlow();
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain(loggedInUser.getTenantDomain());
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(
                    IdentityTenantUtil.getTenantId(loggedInUser.getTenantDomain()));
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(loggedInUser.getUserName());
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            String consumerKey = UUID.randomUUID().toString();
            OAuthAppDO app = buildDummyOAuthAppDO("original-app-owner");
            app.setFapiConformanceEnabled(true);
            app.setFapiProfile(storedFapiProfile);
            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> when(mock.getAppInformation(consumerKey,
                            IdentityTenantUtil.getTenantId(loggedInUser.getTenantDomain()))).thenReturn(app))) {
                ApplicationManagementService appMgtService = mock(ApplicationManagementService.class);
                OAuth2ServiceComponentHolder.setApplicationMgtService(appMgtService);
                lenient().when(appMgtService.getServiceProvider(consumerKey,
                        MultitenantConstants.SUPER_TENANT_DOMAIN_NAME)).thenReturn(mockServiceProvider);
                mockOAuthComponentServiceHolder(oAuthComponentServiceHolder);

                OAuthConsumerAppDTO consumerAppDTO = new OAuthConsumerAppDTO();
                consumerAppDTO.setOauthConsumerKey(consumerKey);
                consumerAppDTO.setOauthConsumerSecret(app.getOauthConsumerSecret());
                consumerAppDTO.setOAuthVersion(OAuthConstants.OAuthVersions.VERSION_2);
                consumerAppDTO.setFapiConformanceEnabled(true);
                consumerAppDTO.setTokenBindingType("DPoP");

                String bindingError = null;
                try {
                    new OAuthAdminServiceImpl().updateConsumerApplication(consumerAppDTO);
                } catch (IdentityOAuthClientException e) {
                    bindingError = e.getMessage();
                }
                if (isDPoPRejected) {
                    Assert.assertNotNull(bindingError, "DPoP should be rejected for the stored FAPI 1.0 profile.");
                    Assert.assertTrue(bindingError.contains("'DPoP' binding type is found"), bindingError);
                } else {
                    Assert.assertNull(bindingError, "DPoP should be accepted for the stored FAPI 2.0 profile.");
                }
            }
        } finally {
            PrivilegedCarbonContext.endTenantFlow();
        }
    }

    @DataProvider(name = "fapiBindingTypeData")
    public Object[][] fapiBindingTypeData() {

        return new Object[][]{
                // Binding type, FAPI profile of the application, default FAPI profile, expected to be valid.
                {"certificate", "FAPI1_ADVANCED", FapiProfileEnum.FAPI1_ADVANCED, true},
                {null, "FAPI1_ADVANCED", FapiProfileEnum.FAPI1_ADVANCED, false},
                {"DPoP", "FAPI1_ADVANCED", FapiProfileEnum.FAPI1_ADVANCED, false},
                {"None", "FAPI1_ADVANCED", FapiProfileEnum.FAPI1_ADVANCED, false},
                {"certificate", "FAPI2_SECURITY", FapiProfileEnum.FAPI1_ADVANCED, true},
                {"DPoP", "FAPI2_SECURITY", FapiProfileEnum.FAPI1_ADVANCED, true},
                {null, "FAPI2_SECURITY", FapiProfileEnum.FAPI1_ADVANCED, false},
                {"None", "FAPI2_SECURITY", FapiProfileEnum.FAPI1_ADVANCED, false},
                // No FAPI profile in the request: the default FAPI profile is used.
                {"DPoP", null, FapiProfileEnum.FAPI1_ADVANCED, false},
                {"DPoP", null, FapiProfileEnum.FAPI2_SECURITY, true},
        };
    }

    @Test(dataProvider = "fapiBindingTypeData")
    public void testValidateFAPIBindingType(String bindingType, String fapiProfile, FapiProfileEnum defaultProfile,
                                            boolean expected) throws Exception {

        try (MockedStatic<FapiUtil> fapiUtil = mockStatic(FapiUtil.class)) {
            fapiUtil.when(() -> FapiUtil.getDefaultFapiProfile(any())).thenReturn(defaultProfile);
            OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
            boolean isValid = true;
            try {
                invokePrivateMethod(oAuthAdminService, "validateFAPIBindingType",
                        new Class<?>[]{String.class, String.class}, bindingType, fapiProfile);
            } catch (InvocationTargetException e) {
                Assert.assertTrue(e.getTargetException() instanceof IdentityOAuthClientException);
                Assert.assertEquals(((IdentityOAuthClientException) e.getTargetException()).getErrorCode(),
                        Error.INVALID_REQUEST.getErrorCode());
                isValid = false;
            }
            Assert.assertEquals(isValid, expected, "Binding type: " + bindingType + ", FAPI profile: " + fapiProfile);
        }
    }

    @DataProvider(name = "getTokenAuthMethodAndTokenReuseConfigData")
    public Object[][] getTokenAuthMethodAndTokenReuseConfigData() {

        return new Object[][]{
                // Client auth method, Expected result.
                {"private_key_jwt", null, true},
                {null, true, true},
                {"", true, true},
                {" ", true, true},
                {"dummy_method", true, true},
                {"private_key_jwt", true, false},
                {null, null, false},
                {"dummy_method", null, false}};
    }

    @Test(description = "Test invalid reuse token config & client auth method combination.",
            dataProvider = "getTokenAuthMethodAndTokenReuseConfigData")
    private void testInvalidReuseTokenRequestAndClientAuthMethod(String tokenEndpointAuthMethod,
                                                                  Boolean tokenEndpointAllowReusePvtKeyJwt,
                                                                  boolean expectedResult) throws Exception {

        OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();

        Assert.assertEquals(invokePrivateMethod(oAuthAdminService,
                "isInvalidTokenEPReusePvtKeyJwtRequest", new Class[]{String.class, Boolean.class},
                tokenEndpointAuthMethod, tokenEndpointAllowReusePvtKeyJwt), expectedResult);
    }

    @Test(description = "Test validating signature algorithm")
    private void testValidateSignatureAlgorithm() throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {
            List<String> validFAPISignatureAlgorithms = new ArrayList<>();
            validFAPISignatureAlgorithms.add("PS256");
            validFAPISignatureAlgorithms.add("ES256");
            identityUtil.when(() -> IdentityUtil.getPropertyAsList(anyString()))
                    .thenReturn(validFAPISignatureAlgorithms);
            OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
            invokePrivateMethod(oAuthAdminService, "validateFAPISignatureAlgorithms", "PS256");
        }
    }

    @Test(description = "Test validating signature algorithm with invalid value")
    private void testValidateSignatureAlgorithmWithInvalidValue() throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {
            List<String> validFAPISignatureAlgorithms = new ArrayList<>();
            validFAPISignatureAlgorithms.add("PS256");
            validFAPISignatureAlgorithms.add("ES256");
            identityUtil.when(() -> IdentityUtil.getPropertyAsList(anyString()))
                    .thenReturn(validFAPISignatureAlgorithms);
            OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
            try {
                invokePrivateMethod(oAuthAdminService, "validateFAPISignatureAlgorithms", "PS256");
            } catch (Exception ex) {
                Assert.assertTrue(ex instanceof IdentityOAuthClientException);
                Assert.assertEquals(((IdentityOAuthClientException) ex).getErrorCode(),
                        Error.INVALID_REQUEST.getErrorCode());
            }
        }
    }

    @Test(description = "Test validating encryption algorithm with invalid value")
    private void testValidateEncryptionAlgorithm() throws Exception {

        OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
        try {
            invokePrivateMethod(oAuthAdminService, "validateFAPIEncryptionAlgorithms", "RSA1_5");
        } catch (InvocationTargetException ex) {
            Assert.assertTrue(ex.getTargetException() instanceof IdentityOAuthClientException);
            Assert.assertEquals(((IdentityOAuthClientException) ex.getTargetException()).getErrorCode(),
                    Error.INVALID_REQUEST.getErrorCode());
        }
    }

    @DataProvider(name = "validCallbackURIDataProvider")
    public Object[][] getValidCallBackURIs() {

        List<String> callBackURI = new ArrayList<>();
        callBackURI.add("https://localhost:8080/callback");
        callBackURI.add("https://localhost:8080/callback1");
        callBackURI.add("https://localhost:8080/callback2");
        return new Object[][]{{callBackURI}};
    }

    @DataProvider(name = "invalidHostNameDataProvider")
    public Object[][] getInvalidCallBackURIs() {

        List<String> callBackURI = new ArrayList<>();
        callBackURI.add("https://localhost:8080/callback");
        callBackURI.add("https://abc:8080/callback1");
        callBackURI.add("https://localhost:8080/callback2");
        return new Object[][]{ {callBackURI}};
    }

    @Test(description = "Test validating multiple redirect URIs have the same host name when PPId is enabled",
            dataProvider = "validCallbackURIDataProvider")
    private void testValidateRedirectURIForPPID (List<String> callBackURIs) throws Exception {

        OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
        invokePrivateMethod(oAuthAdminService, "validateRedirectURIForPPID", callBackURIs);
    }

    @Test(description = "Test validating multiple redirect URIs have the same host name when PPId is enabled",
            dataProvider = "invalidHostNameDataProvider")
    private void testValidateRedirectURIForPPIDWithDifferentHosts(List<String> callBackURIs) throws Exception {

        OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
        try {
            invokePrivateMethod(oAuthAdminService, "validateRedirectURIForPPID", callBackURIs);
        } catch (InvocationTargetException ex) {
            Assert.assertTrue(ex.getTargetException() instanceof IdentityOAuthClientException);
            Assert.assertEquals(((IdentityOAuthClientException) ex.getTargetException()).getErrorCode(),
                    Error.INVALID_SUBJECT_TYPE_UPDATE.getErrorCode());
        }
    }

    @Test(description = "Test validating schem of sectorIdentifierUri")
    private void testValidateSectorIdentifierUriInvalidScheme() throws Exception {

        OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
        List<String> callBackURI = new ArrayList<>();
        callBackURI.add("https://localhost:8080/callback");

        try {
            invokePrivateMethod(oAuthAdminService, "validateSectorIdentifierURI",
                    "http://localhost:8080/callback", callBackURI);
        } catch (InvocationTargetException ex) {
            Assert.assertTrue(ex.getTargetException() instanceof IdentityOAuthClientException);
            Assert.assertEquals(((IdentityOAuthClientException) ex.getTargetException()).getErrorCode(),
                    Error.INVALID_REQUEST.getErrorCode());
        }
    }

    @Test(description = "Test validating all callBackURIs are present in sectorIdentifierURI array retrieved")
    private void testValidateSectorIdentifierUri() throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {
            OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
            List<String> callBackURI = new ArrayList<>();
            callBackURI.add("https://localhost:8080/callback");
            callBackURI.add("https://localhost:8080/callback/a");

            identityUtil.when(() -> IdentityUtil.getProperty(anyString())).thenReturn("true");
            ObjectMapper mapper = new ObjectMapper();
            ArrayNode arrNode = mapper.createArrayNode();
            arrNode.add("https://localhost:8080/callback");
            arrNode.add("https://localhost:8080/callback/a");
            arrNode.add("https://localhost:8080/callback/b");
            String sectorIdentifierUri = "https://localhost:8080/sectors";
            try (MockedConstruction<ObjectMapper> mockedConstruction = Mockito.mockConstruction(ObjectMapper.class,
                    (mock, context) -> {
                        when(mock.readTree(URI.create(sectorIdentifierUri).toURL())).thenReturn(arrNode);
                    })) {

                invokePrivateMethod(oAuthAdminService, "validateSectorIdentifierURI", sectorIdentifierUri,
                        callBackURI);
            }
        }
    }

    @Test(description = "Test validating error if all callBackURIs are not present in " +
            "sectorIdentifierURI array retrieved")
    private void testValidateSectorIdentifierUriWithoutMatchingURLs() throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {
            OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
            List<String> callBackURI = new ArrayList<>();
            callBackURI.add("https://localhost:8080/callback");
            callBackURI.add("https://localhost:8080/callback/a");

            identityUtil.when(() -> IdentityUtil.getProperty(anyString())).thenReturn("true");
            ObjectMapper mapper = new ObjectMapper();
            ArrayNode arrNode = mapper.createArrayNode();
            arrNode.add("https://localhost:8080/callback");
            arrNode.add("https://localhost:8080/callback/b");
            String sectorIdentifierUri = "https://localhost:8080/sectors";
            try (MockedConstruction<ObjectMapper> mockedConstruction = Mockito.mockConstruction(ObjectMapper.class,
                    (mock, context) -> {
                        when(mock.readTree(URI.create(sectorIdentifierUri).toURL())).thenReturn(arrNode);
                    })) {

                invokePrivateMethod(oAuthAdminService, "validateSectorIdentifierURI", sectorIdentifierUri,
                        callBackURI);
            } catch (InvocationTargetException ex) {
                Assert.assertTrue(ex.getTargetException() instanceof IdentityOAuthClientException);
                Assert.assertEquals(((IdentityOAuthClientException) ex.getTargetException()).getErrorCode(),
                        Error.INVALID_REQUEST.getErrorCode());
            }
        }
    }

    @DataProvider
    public Object[][] addOrUpdateRedirectURIDataProvider() {

        String callbackURIMandatoryError = "Callback URI is mandatory for Code or Implicit grant types";
        String fragmentNotAllowedError = "Callback URI must not contain a fragment component";

        return new Object[][]{
                {"http://TestApp.com", false, AUTHORIZATION_CODE + " " + IMPLICIT, ""},
                {"", false, AUTHORIZATION_CODE + " " + IMPLICIT, callbackURIMandatoryError},
                {"http://TestApp.com/#fragment", true, AUTHORIZATION_CODE, fragmentNotAllowedError},
                {"regexp=(http://TestApp.com/callback#fragment|http://TestApp.com/callback)", true, AUTHORIZATION_CODE,
                        fragmentNotAllowedError},
                {"http://TestApp.com/#fragment", false, AUTHORIZATION_CODE, ""},
                {"regexp=(http://TestApp.com/callback#fragment|http://TestApp.com/callback)", false, AUTHORIZATION_CODE,
                        fragmentNotAllowedError},
                /*
                 * Note: Though we do not require a redirect URI for client credentials grant type, the server still
                 * accepts. This test case is added to show the developers this is supported. If removing, check
                 * backward compatibility.
                */
                {"http://TestApp.com/#fragment", false, CLIENT_CREDENTIALS, ""},
                {"http://TestApp.com/#fragment", false, CLIENT_CREDENTIALS, fragmentNotAllowedError}
        };
    }

    @Test(description = "Test validating redirect URI list", dataProvider = "addOrUpdateRedirectURIDataProvider")
    private void testAddOrUpdateRedirectURILists(String callbackURls, boolean restrictFragmentComponents,
                                                 String grantTypes, String expectedErrorMsg) throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);) {
            identityUtil.when(() -> IdentityUtil.getProperty(RESTRICT_FRAGMENT_COMPONENTS)).thenReturn(
                    String.valueOf(restrictFragmentComponents));

            OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
            OAuthConsumerAppDTO appDTO = new OAuthConsumerAppDTO();
            appDTO.setCallbackUrl(callbackURls);
            appDTO.setGrantTypes(grantTypes);
            try {
                invokePrivateMethod(oAuthAdminService, "validateCallbackURI", appDTO);
            } catch (InvocationTargetException ex) {
                Assert.assertTrue(ex.getTargetException() instanceof IdentityOAuthClientException);
                Assert.assertEquals(((IdentityOAuthClientException) ex.getTargetException()).getErrorCode(),
                        Error.INVALID_REQUEST.getErrorCode());
                Assert.assertEquals((ex.getTargetException()).getMessage(), expectedErrorMsg);
            }
        }
    }

    @Test(description = "Test obtaining url list from regex")
    private void testGetRedirectURIList() throws Exception {

        OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();

        String callbackURls = "regexp=(http://TestApp.com|http://TestApp.com/a)";
        OAuthConsumerAppDTO appDTO = new OAuthConsumerAppDTO();
        appDTO.setCallbackUrl(callbackURls);
        List<String> redirectURIList =
                (List<String>) invokePrivateMethod(oAuthAdminService, "getRedirectURIList", appDTO);

        Assert.assertEquals(redirectURIList.size(), 2);
        Assert.assertTrue(redirectURIList.contains("http://TestApp.com"));
        Assert.assertTrue(redirectURIList.contains("http://TestApp.com/a"));

    }

    private void setPrivateStaticField(Class<?> clazz, String fieldName, Object newValue)
            throws NoSuchFieldException, IllegalAccessException {

        Field field = clazz.getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(null, newValue);
    }

    private void setPrivateField(Object object, String fieldName, Object value) throws Exception {

        Field field = object.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(object, value);
    }

    @DataProvider(name = "restrictScopeIssuanceDefaultData")
    public Object[][] restrictScopeIssuanceDefaultData() {

        return new Object[][]{
                {"true", true},
                {"false", false},
                {null, false},
        };
    }

    @Test(dataProvider = "restrictScopeIssuanceDefaultData")
    public void testIsRestrictScopeIssuanceEnabledByDefault(String settingValue, boolean expected) throws Exception {

        try (MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class)) {
            oAuthComponentServiceHolder.when(OAuthComponentServiceHolder::getInstance)
                    .thenReturn(mockOAuthComponentServiceHolder);
            CompatibilitySettingsService compatibilitySettingsService = mock(CompatibilitySettingsService.class);
            when(mockOAuthComponentServiceHolder.getCompatibilitySettingsService())
                    .thenReturn(compatibilitySettingsService);

            CompatibilitySettingGroup settingGroup = new CompatibilitySettingGroup();
            settingGroup.setSettingGroup(TOKEN_EXCHANGE_COMPATIBILITY_SETTING_GROUP);
            if (settingValue != null) {
                settingGroup.addSetting(DEFAULT_RESTRICT_FEDERATED_TOKEN_SCOPE_ISSUANCE_COMPATIBILITY_KEY,
                        settingValue);
            }
            CompatibilitySetting compatibilitySetting = new CompatibilitySetting();
            compatibilitySetting.addCompatibilitySetting(settingGroup);
            when(compatibilitySettingsService.getCompatibilitySettingsByGroupAndSetting(anyString(), anyString(),
                    anyString())).thenReturn(compatibilitySetting);

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            Assert.assertEquals(invokePrivateMethod(oAuthAdminServiceImpl,
                    "isRestrictScopeIssuanceEnabledByDefault", SUPER_TENANT_DOMAIN_NAME), expected);
        }
    }

    private Object invokePrivateMethod(Object object, String methodName, Object... params) throws Exception {

        Class<?>[] paramTypes = new Class[params.length];
        for (int i = 0; i < params.length; i++) {
            paramTypes[i] = params[i].getClass();
            if (params[i] instanceof ArrayList) {
                paramTypes[i] = params[i].getClass().getInterfaces()[0];
            }
        }
        Method method = object.getClass().getDeclaredMethod(methodName, paramTypes);
        method.setAccessible(true);
        return method.invoke(object, params);
    }

    private Object invokePrivateMethod(Object object, String methodName, Class<?>[] paramTypes, Object... params)
            throws Exception {

        Method method = object.getClass().getDeclaredMethod(methodName, paramTypes);
        method.setAccessible(true);
        return method.invoke(object, params);
    }

    @Test(dataProvider = "addScopeDataProvider")
    public void testAddScope(ScopeDTO scope, List<ExternalClaim> oidcDialectClaims) throws Exception {

        try (MockedStatic<OAuthTokenPersistenceFactory> mockedOAuthTokenPersistenceFactory =
                     mockStatic(OAuthTokenPersistenceFactory.class);
             MockedStatic<OAuth2ServiceComponentHolder> mockedOAuth2ServiceComponentHolder =
                     mockStatic(OAuth2ServiceComponentHolder.class)) {

            OAuth2ServiceComponentHolder mockServiceComponentHolder = mock(OAuth2ServiceComponentHolder.class);
            OAuthTokenPersistenceFactory mockTokenPersistenceFactory = mock(OAuthTokenPersistenceFactory.class);
            ClaimMetadataManagementService claimService = mock(ClaimMetadataManagementService.class);
            ScopeClaimMappingDAO scopeClaimMappingDAO = mock(ScopeClaimMappingDAO.class);

            mockedOAuthTokenPersistenceFactory.when(OAuthTokenPersistenceFactory::getInstance)
                    .thenReturn(mockTokenPersistenceFactory);
            mockedOAuth2ServiceComponentHolder.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(mockServiceComponentHolder);

            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(SUPER_TENANT_ID);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(SUPER_TENANT_ID))
                    .thenReturn(SUPER_TENANT_DOMAIN_NAME);
            when(mockTokenPersistenceFactory.getScopeClaimMappingDAO()).thenReturn(scopeClaimMappingDAO);
            doNothing().when(scopeClaimMappingDAO).addScope(scope, SUPER_TENANT_ID);
            when(mockServiceComponentHolder.getClaimMetadataManagementService()).thenReturn(claimService);
            when(claimService.getExternalClaims(OIDC_DIALECT, SUPER_TENANT_DOMAIN_NAME)).thenReturn(oidcDialectClaims);

            OAuthAdminServiceImpl service = new OAuthAdminServiceImpl();
            service.addScope(scope);
            verify(scopeClaimMappingDAO, times(1)).addScope(any(), anyInt());
            verify(claimService, times(2)).updateExternalClaim(any(), anyString());

            ClaimMetadataException claimMetadataException = new ClaimMetadataException("error");
            when(claimService.getExternalClaims(OIDC_DIALECT, SUPER_TENANT_DOMAIN_NAME))
                    .thenThrow(claimMetadataException);
            assertThrows(IdentityOAuthAdminException.class, () -> service.addScope(scope));
        }
    }

    @Test(dataProvider = "addScopeDataProvider")
    public void testUpdateScope(ScopeDTO scope, List<ExternalClaim> oidcDialectClaims) throws Exception {

        try (MockedStatic<OAuthTokenPersistenceFactory> mockedOAuthTokenPersistenceFactory =
                     mockStatic(OAuthTokenPersistenceFactory.class);
             MockedStatic<OAuth2ServiceComponentHolder> mockedOAuth2ServiceComponentHolder =
                     mockStatic(OAuth2ServiceComponentHolder.class)) {

            OAuth2ServiceComponentHolder mockServiceComponentHolder = mock(OAuth2ServiceComponentHolder.class);
            OAuthTokenPersistenceFactory mockTokenPersistenceFactory = mock(OAuthTokenPersistenceFactory.class);
            ClaimMetadataManagementService claimService = mock(ClaimMetadataManagementService.class);
            ScopeClaimMappingDAO scopeClaimMappingDAO = mock(ScopeClaimMappingDAO.class);

            mockedOAuthTokenPersistenceFactory.when(OAuthTokenPersistenceFactory::getInstance)
                    .thenReturn(mockTokenPersistenceFactory);
            mockedOAuth2ServiceComponentHolder.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(mockServiceComponentHolder);

            PrivilegedCarbonContext.startTenantFlow();
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(SUPER_TENANT_ID);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantDomain(SUPER_TENANT_ID))
                    .thenReturn(SUPER_TENANT_DOMAIN_NAME);
            when(mockTokenPersistenceFactory.getScopeClaimMappingDAO()).thenReturn(scopeClaimMappingDAO);
            doNothing().when(scopeClaimMappingDAO).addScope(scope, SUPER_TENANT_ID);
            when(scopeClaimMappingDAO.isScopeExist(any(), anyInt())).thenReturn(true);
            when(mockServiceComponentHolder.getClaimMetadataManagementService()).thenReturn(claimService);
            when(claimService.getExternalClaims(OIDC_DIALECT, SUPER_TENANT_DOMAIN_NAME)).thenReturn(oidcDialectClaims);

            OAuthAdminServiceImpl service = new OAuthAdminServiceImpl();
            service.updateScope(scope);
            verify(scopeClaimMappingDAO, times(1)).updateScope(any(), anyInt());
            verify(claimService, times(2)).updateExternalClaim(any(), anyString());

            ClaimMetadataException claimMetadataException = new ClaimMetadataException("error");
            when(claimService.getExternalClaims(OIDC_DIALECT, SUPER_TENANT_DOMAIN_NAME))
                    .thenThrow(claimMetadataException);
            assertThrows(IdentityOAuthAdminException.class, () -> service.addScope(scope));
        }
    }

    @DataProvider(name = "addScopeDataProvider")
    public Object[][] addScopeDataProvider() {

        ScopeDTO scope = new ScopeDTO();
        scope.setName("dummy_claim");
        scope.setDisplayName("Dummy Claim");
        scope.setDescription("Dummy Claim Description");
        scope.setClaim(new String[] {
                "http://wso2.org/oidc/claim/email",
                "http://wso2.org/oidc/claim/profile"
        });
        List<ExternalClaim> oidcDialectClaims = new ArrayList<>();

        ExternalClaim claim1 = new ExternalClaim("http://wso2.org/oidc",
                "http://wso2.org/oidc/claim/email", "http://wso2.org/claims/emailaddress");
        ExternalClaim claim2 = new ExternalClaim("http://wso2.org/oidc",
                "http://wso2.org/oidc/claim/profile", "http://wso2.org/claims/url");
        ExternalClaim claim3 = new ExternalClaim("http://wso2.org/oidc",
                "http://wso2.org/oidc/claim/first_name", "http://wso2.org/claims/givenname");
        ExternalClaim claim4 = new ExternalClaim("http://wso2.org/oidc",
                "http://wso2.org/oidc/claim/last_name", "http://wso2.org/claims/lastname");
        ExternalClaim claim5 = new ExternalClaim("http://wso2.org/oidc",
                "http://wso2.org/oidc/claim/phone_number", "http://wso2.org/claims/mobile");

        oidcDialectClaims.add(claim1);
        oidcDialectClaims.add(claim2);
        oidcDialectClaims.add(claim3);
        oidcDialectClaims.add(claim4);
        oidcDialectClaims.add(claim5);

        return new Object[][]{
                {scope, oidcDialectClaims}
        };
    }

    @Test
    public void testGetPublicClientSupportedGrantTypes() {

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic = mockStatic(
                OAuthServerConfiguration.class)) {

            OAuthServerConfiguration mockServerConfig = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockServerConfig);

            List<String> grantTypes = Arrays.asList("authorization_code", "refresh_token", "password");
            when(mockServerConfig.getPublicClientSupportedGrantTypesList()).thenReturn(grantTypes);

            OAuthAdminServiceImpl oAuthAdminService = new OAuthAdminServiceImpl();
            String[] supportedGrantTypes = oAuthAdminService.getPublicClientSupportedGrantTypes();

            Assert.assertNotNull(supportedGrantTypes);
            Assert.assertEquals(supportedGrantTypes.length, 3);
            Assert.assertTrue(Arrays.asList(supportedGrantTypes).contains("authorization_code"));
            Assert.assertTrue(Arrays.asList(supportedGrantTypes).contains("refresh_token"));
            Assert.assertTrue(Arrays.asList(supportedGrantTypes).contains("password"));
        }
    }


    private static final String CIBA_GRANT_TYPE = "urn:openid:params:grant-type:ciba";

    @Test
    public void testRegisterOAuthApplicationDataWithCibaGrantAndValidExpiry() throws Exception {

        OAuthAdminServiceImpl.allowedGrants = null;
        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class)) {

            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(false);

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            
            Map<String, AuthorizationGrantHandler> supportedGrantTypes = new HashMap<>();
            supportedGrantTypes.put(CIBA_GRANT_TYPE, null);
            supportedGrantTypes.put("authorization_code", null);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(supportedGrantTypes);

            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(-1234);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            OAuthConsumerAppDTO oAuthConsumerAppDTO = new OAuthConsumerAppDTO();
            oAuthConsumerAppDTO.setApplicationName("SAMPLE_APP_CIBA");
            oAuthConsumerAppDTO.setCallbackUrl("http://localhost:8080/acsUrl");
            oAuthConsumerAppDTO.setGrantTypes(CIBA_GRANT_TYPE);
            oAuthConsumerAppDTO.setCibaAuthReqExpiryTime(3600); // Valid expiry
            oAuthConsumerAppDTO.setUsername(USER_NAME);
            oAuthConsumerAppDTO.setOAuthVersion(OAuthConstants.OAuthVersions.VERSION_2);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        doNothing().when(mock).addOAuthApplication(any(OAuthAppDO.class));
                    })) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);

                try {
                    oAuthAdminServiceImpl.registerOAuthApplicationData(oAuthConsumerAppDTO);
                } catch (IdentityOAuthAdminException e) {
                    Assert.fail("Should not throw exception for valid CIBA configuration. Error: " + e.getMessage());
                }
            }
        }
    }

    @Test
    public void testRegisterOAuthApplicationDataWithCibaGrantAndInvalidExpiry() throws Exception {

        OAuthAdminServiceImpl.allowedGrants = null;
        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);

            Map<String, AuthorizationGrantHandler> supportedGrantTypes = new HashMap<>();
            supportedGrantTypes.put(CIBA_GRANT_TYPE, null);
            supportedGrantTypes.put("authorization_code", null);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(supportedGrantTypes);

            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(-1234);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            OAuthConsumerAppDTO oAuthConsumerAppDTO = new OAuthConsumerAppDTO();
            oAuthConsumerAppDTO.setApplicationName("SAMPLE_APP_CIBA_INVALID");
            oAuthConsumerAppDTO.setCallbackUrl("http://localhost:8080/acsUrl");
            oAuthConsumerAppDTO.setGrantTypes(CIBA_GRANT_TYPE);
            oAuthConsumerAppDTO.setCibaAuthReqExpiryTime(0); // Invalid expiry
            oAuthConsumerAppDTO.setUsername(USER_NAME);
            oAuthConsumerAppDTO.setOAuthVersion(OAuthConstants.OAuthVersions.VERSION_2);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        doNothing().when(mock).addOAuthApplication(any(OAuthAppDO.class));
                    })) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);

                try {
                    oAuthAdminServiceImpl.registerOAuthApplicationData(oAuthConsumerAppDTO);
                    Assert.fail("Should throw exception for invalid CIBA configuration");
                } catch (IdentityOAuthAdminException e) {
                    Assert.assertTrue(e.getMessage().contains("CIBA authentication request expiry time must " +
                                    "be greater than 0"),
                            "Expected error message not found. Got: " + e.getMessage());
                }
            }
        }
    }

    @Test
    public void testUpdateConsumerApplicationWithCibaGrantAndInvalidExpiry() throws Exception {

        OAuthAdminServiceImpl.allowedGrants = null;
        String consumerKey = "consumer-key-ciba-update";
        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            lenient().when(mockOAuthServerConfiguration.getTimeStampSkewInSeconds()).thenReturn(300L);

            Map<String, AuthorizationGrantHandler> supportedGrantTypes = new HashMap<>();
            supportedGrantTypes.put(CIBA_GRANT_TYPE, null);
            supportedGrantTypes.put("authorization_code", null);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(supportedGrantTypes);

            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(-1234);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);

            OAuthAppDO app = buildDummyOAuthAppDO(USER_NAME);
            app.setOauthConsumerKey(consumerKey);
            app.setGrantTypes(CIBA_GRANT_TYPE);

            try (MockedConstruction<OAuthAppDAO> ignored = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(consumerKey, -1234)).thenReturn(app);
                    });
                 MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);
                identityUtil.when(() -> IdentityUtil.isUserStoreCaseSensitive(anyString(), anyInt())).thenReturn(true);
                identityUtil.when(() -> IdentityUtil.addDomainToName(anyString(), anyString())).thenCallRealMethod();

                ServiceProvider serviceProvider = new ServiceProvider();
                serviceProvider.setApplicationName("SAMPLE_APP_CIBA_UPDATE");

                oAuth2Util.when(() -> OAuth2Util.getServiceProvider(anyString(), anyString()))
                        .thenReturn(serviceProvider);

                OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
                OAuthConsumerAppDTO oAuthConsumerAppDTO = new OAuthConsumerAppDTO();
                oAuthConsumerAppDTO.setOauthConsumerKey(consumerKey);
                oAuthConsumerAppDTO.setOauthConsumerSecret("some-consumer-secret");
                oAuthConsumerAppDTO.setApplicationName("SAMPLE_APP_CIBA_UPDATE");
                oAuthConsumerAppDTO.setCallbackUrl("http://localhost:8080/acsUrl");
                oAuthConsumerAppDTO.setGrantTypes(CIBA_GRANT_TYPE);
                oAuthConsumerAppDTO.setCibaAuthReqExpiryTime(0); // Invalid expiry
                oAuthConsumerAppDTO.setUsername(USER_NAME);
                oAuthConsumerAppDTO.setOAuthVersion(OAuthConstants.OAuthVersions.VERSION_2);


                try {
                    oAuthAdminServiceImpl.updateConsumerApplication(oAuthConsumerAppDTO);
                    Assert.fail("Should throw exception for invalid CIBA configuration during update");
                } catch (IdentityOAuthAdminException e) {
                    Assert.assertTrue(e.getMessage().contains("CIBA authentication request expiry time must " +
                                    "be greater than 0"),
                            "Expected error message not found. Got: " + e.getMessage());
                }
            }
        }
    }

    @DataProvider(name = "issuerConfigResolutionData")
    public Object[][] issuerConfigResolutionData() {

        // isSubOrg, isFragmentApp, expectIssuerResolutionCalled.
        return new Object[][] {
                {true, false, true},   // sub org + not fragment app → should resolve issuer.
                {false, false, false},  // not sub org → should NOT resolve issuer.
                {true, true, false},    // sub org + fragment app → should NOT resolve issuer.
        };
    }

    @Test(dataProvider = "issuerConfigResolutionData")
    public void testRegisterOAuthAppIssuerConfigResolution(boolean isSubOrg, boolean isFragmentApp,
                                                           boolean expectIssuerResolutionCalled) throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolder =
                     mockStatic(OAuth2ServiceComponentHolder.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(new HashMap<>());

            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(isSubOrg);

            OAuth2ServiceComponentHolder mockOAuth2ServiceComponentHolder =
                    mock(OAuth2ServiceComponentHolder.class);
            oAuth2ServiceComponentHolder.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(mockOAuth2ServiceComponentHolder);
            when(mockOAuth2ServiceComponentHolder.getOrganizationManager()).thenReturn(mockOrganizationManager);
            when(mockOrganizationManager.resolveOrganizationId(anyString())).thenReturn(TEST_ORG_ID);

            if (expectIssuerResolutionCalled) {
                OAuth2OIDCConfigOrgUsageScopeMgtService mockConfigService =
                        mock(OAuth2OIDCConfigOrgUsageScopeMgtService.class);
                when(mockOAuth2ServiceComponentHolder.getOAuth2OIDCConfigOrgUsageScopeMgtService())
                        .thenReturn(mockConfigService);
                IssuerDetails issuerDetails = new IssuerDetails();
                issuerDetails.setIssuerOrgId(TEST_ORG_ID);
                when(mockConfigService.getAllowedIssuerDetails()).thenReturn(List.of(issuerDetails));
            }
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(SUPER_TENANT_ID);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
            OAuthConsumerAppDTO oAuthConsumerAppDTO = getoAuthConsumerAppDTO(
                    USER_NAME, null, null, OAuthConstants.OAuthVersions.VERSION_2);
            oAuthConsumerAppDTO.setIsFragmentApp(isFragmentApp);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        doNothing().when(mock).addOAuthApplication(any(OAuthAppDO.class));
                    })) {
                mockUserstore(identityUtil, oAuthComponentServiceHolder);
                identityUtil.when(() -> IdentityUtil.getProperty(ISSUER_SELECTION_ENABLED_FOR_SUB_ORG_APPS))
                        .thenReturn(String.valueOf(true));
                oAuthAdminServiceImpl.registerOAuthApplicationData(oAuthConsumerAppDTO);
            }
            if (expectIssuerResolutionCalled) {
                verify(mockOrganizationManager, times(1)).resolveOrganizationId(anyString());
            } else {
                verify(mockOrganizationManager, never()).resolveOrganizationId(anyString());
            }
        }
    }

    @Test(dataProvider = "issuerConfigResolutionData")
    public void testUpdateConsumerAppIssuerConfigResolution(boolean isSubOrg, boolean isFragmentApp,
                                                            boolean expectIssuerResolutionCalled) throws Exception {

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            lenient().when(mockOAuthServerConfiguration.getTimeStampSkewInSeconds()).thenReturn(300L);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(new HashMap<>());

            try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
                 MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                         mockStatic(OAuthComponentServiceHolder.class);
                 MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolder =
                         mockStatic(OAuth2ServiceComponentHolder.class);
                 MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                         mockStatic(OrganizationManagementUtil.class);
                 MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {

                organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                        .thenReturn(isSubOrg);

                OAuth2ServiceComponentHolder mockOAuth2ServiceComponentHolder =
                        mock(OAuth2ServiceComponentHolder.class);
                oAuth2ServiceComponentHolder.when(OAuth2ServiceComponentHolder::getInstance)
                        .thenReturn(mockOAuth2ServiceComponentHolder);
                when(mockOAuth2ServiceComponentHolder.getOrganizationManager()).thenReturn(mockOrganizationManager);
                when(mockOrganizationManager.resolveOrganizationId(anyString())).thenReturn(TEST_ORG_ID);

                if (expectIssuerResolutionCalled) {
                    OAuth2OIDCConfigOrgUsageScopeMgtService mockConfigService =
                            mock(OAuth2OIDCConfigOrgUsageScopeMgtService.class);
                    when(mockOAuth2ServiceComponentHolder.getOAuth2OIDCConfigOrgUsageScopeMgtService())
                            .thenReturn(mockConfigService);
                    IssuerDetails issuerDetails = new IssuerDetails();
                    issuerDetails.setIssuerOrgId(TEST_ORG_ID);
                    when(mockConfigService.getAllowedIssuerDetails()).thenReturn(List.of(issuerDetails));
                }

                PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
                PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(SUPER_TENANT_ID);
                PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
                PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

                OAuthAppDO existingApp = buildDummyOAuthAppDO(USER_NAME);
                existingApp.setOauthConsumerKey(CONSUMER_KEY);
                existingApp.setOauthConsumerSecret(CONSUMER_SECRET);

                OAuthConsumerAppDTO oAuthConsumerAppDTO = getoAuthConsumerAppDTO(
                        USER_NAME, CONSUMER_KEY, CONSUMER_SECRET, OAuthConstants.OAuthVersions.VERSION_2);
                oAuthConsumerAppDTO.setIsFragmentApp(isFragmentApp);

                ServiceProvider serviceProvider = new ServiceProvider();
                serviceProvider.setApplicationName(oAuthConsumerAppDTO.getApplicationName());
                oAuth2Util.when(() -> OAuth2Util.getServiceProvider(anyString(), anyString()))
                        .thenReturn(serviceProvider);

                try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                        (mock, context) -> {
                            when(mock.getAppInformation(CONSUMER_KEY, SUPER_TENANT_ID)).thenReturn(existingApp);
                            doNothing().when(mock).updateConsumerApplication(any(OAuthAppDO.class));
                        })) {

                    mockUserstore(identityUtil, oAuthComponentServiceHolder);
                    identityUtil.when(() -> IdentityUtil.addDomainToName(anyString(), anyString()))
                            .thenCallRealMethod();
                    identityUtil.when(() -> IdentityUtil.getProperty(ISSUER_SELECTION_ENABLED_FOR_SUB_ORG_APPS))
                            .thenReturn(String.valueOf(true));
                    OAuthAdminServiceImpl oAuthAdminServiceImpl = new OAuthAdminServiceImpl();
                    oAuthAdminServiceImpl.updateConsumerApplication(oAuthConsumerAppDTO);
                }
                if (expectIssuerResolutionCalled) {
                    verify(mockOrganizationManager, times(1)).resolveOrganizationId(anyString());
                } else {
                    verify(mockOrganizationManager, never()).resolveOrganizationId(anyString());
                }
            }
        }
    }

    private static OAuthConsumerAppDTO getoAuthConsumerAppDTO(String userName, String consumerKey,
                                                              String consumerSecret, String oauthVersion) {

        OAuthConsumerAppDTO oAuthConsumerAppDTO = new OAuthConsumerAppDTO();
        oAuthConsumerAppDTO.setApplicationName("SAMPLE_APP1");
        oAuthConsumerAppDTO.setCallbackUrl("http://localhost:8080/acsUrl");
        oAuthConsumerAppDTO.setApplicationAccessTokenExpiryTime(1234585);
        oAuthConsumerAppDTO.setGrantTypes("");
        oAuthConsumerAppDTO.setUsername(userName);
        oAuthConsumerAppDTO.setOAuthVersion(oauthVersion);
        oAuthConsumerAppDTO.setRenewRefreshTokenEnabled("true");
        oAuthConsumerAppDTO.setBackChannelLogoutUrl(DEFAULT_BACKCHANNEL_LOGOUT_URL);
        oAuthConsumerAppDTO.setOauthConsumerKey(consumerKey);
        oAuthConsumerAppDTO.setOauthConsumerSecret(consumerSecret);
        return oAuthConsumerAppDTO;
    }

    @DataProvider(name = "gracefulRotationValidityPeriodNormalizationData")
    public Object[][] gracefulRotationValidityPeriodNormalizationData() {

        // rotationEnabled, inputPeriod, expectedPeriod
        // Default validity period = 30, sealing value = 60.
        return new Object[][] {
                // Rotation disabled + invalid (<=0): should still be set to default (30).
                {false, 0, 30},
                // Rotation enabled + invalid (<=0): should be set to default (30).
                {true, 0, 30},
                {true, -1, 30},
                // Rotation enabled + exceeds sealing value (60): should be clamped.
                {true, 9999, 60},
                {true, 61, 60},
                // Rotation enabled + valid range: should be preserved.
                {true, 30, 30},
                {true, 60, 60},
        };
    }

    @Test(dataProvider = "gracefulRotationValidityPeriodNormalizationData")
    public void testNormalizeGracefulRotationValidityPeriod(boolean rotationEnabled, int inputPeriod,
                                                            int expectedPeriod) throws Exception {

        OAuthAdminServiceImpl.allowedGrants = null;
        String consumerKey = UUID.randomUUID().toString();

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(new HashMap<>());
            when(mockOAuthServerConfiguration.getGracefulRefreshTokenRotationValidityPeriodMax()).thenReturn(60);
            when(mockOAuthServerConfiguration.getGracefulRefreshTokenReuseLimitMax()).thenReturn(5);

            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(false);

            PrivilegedCarbonContext.getThreadLocalCarbonContext()
                    .setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(SUPER_TENANT_ID);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuthAppDO existingApp = buildDummyOAuthAppDO(USER_NAME);
            existingApp.setOauthConsumerKey(consumerKey);

            ArgumentCaptor<OAuthAppDO> captor = ArgumentCaptor.forClass(OAuthAppDO.class);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(consumerKey, SUPER_TENANT_ID)).thenReturn(existingApp);
                        doNothing().when(mock).updateConsumerApplication(captor.capture());
                    })) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);
                identityUtil.when(() -> IdentityUtil.addDomainToName(anyString(), anyString()))
                        .thenCallRealMethod();

                OAuthConsumerAppDTO dto = getoAuthConsumerAppDTO(USER_NAME, consumerKey,
                        "consumer-secret", OAuthConstants.OAuthVersions.VERSION_2);
                dto.setGracefulRefreshTokenRotationEnabled(rotationEnabled);
                dto.setGracefulRefreshTokenRotationValidityPeriod(inputPeriod);
                dto.setGracefulRefreshTokenReuseLimit(3);
                dto.setOauthConsumerSecret("some-consumer-secret");

                new OAuthAdminServiceImpl().updateConsumerApplication(dto);

                Assert.assertEquals(captor.getValue().getGracefulRefreshTokenRotationValidityPeriod(),
                        expectedPeriod,
                        "Rotation validity period not normalized correctly for rotationEnabled=" + rotationEnabled
                                + ", input=" + inputPeriod);
            }
        }
    }

    @DataProvider(name = "gracefulReuseLimitNormalizationData")
    public Object[][] gracefulReuseLimitNormalizationData() {

        // inputLimit, expectedLimit
        // Min = 1, default = 3, max = 5.
        return new Object[][] {
                // Below min (1): should be clamped to min (1).
                {0, 1},
                {-5, 1},
                // Above max (5): should be clamped.
                {6, 5},
                {99, 5},
                // Within valid range: preserved.
                {1, 1},
                {3, 3},
                {5, 5},
        };
    }

    @Test(dataProvider = "gracefulReuseLimitNormalizationData")
    public void testNormalizeGracefulReuseLimit(int inputLimit, int expectedLimit) throws Exception {

        OAuthAdminServiceImpl.allowedGrants = null;
        String consumerKey = UUID.randomUUID().toString();

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(new HashMap<>());
            when(mockOAuthServerConfiguration.getGracefulRefreshTokenRotationValidityPeriodMax()).thenReturn(60);
            when(mockOAuthServerConfiguration.getGracefulRefreshTokenReuseLimitMax()).thenReturn(5);

            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(false);

            PrivilegedCarbonContext.getThreadLocalCarbonContext()
                    .setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(SUPER_TENANT_ID);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuthAppDO existingApp = buildDummyOAuthAppDO(USER_NAME);
            existingApp.setOauthConsumerKey(consumerKey);

            ArgumentCaptor<OAuthAppDO> captor = ArgumentCaptor.forClass(OAuthAppDO.class);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(consumerKey, SUPER_TENANT_ID)).thenReturn(existingApp);
                        doNothing().when(mock).updateConsumerApplication(captor.capture());
                    })) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);
                identityUtil.when(() -> IdentityUtil.addDomainToName(anyString(), anyString()))
                        .thenCallRealMethod();

                OAuthConsumerAppDTO dto = getoAuthConsumerAppDTO(USER_NAME, consumerKey,
                        "consumer-secret", OAuthConstants.OAuthVersions.VERSION_2);
                dto.setGracefulRefreshTokenReuseLimit(inputLimit);
                dto.setGracefulRefreshTokenRotationEnabled(false);
                dto.setOauthConsumerSecret("some-consumer-secret");

                new OAuthAdminServiceImpl().updateConsumerApplication(dto);

                Assert.assertEquals(captor.getValue().getGracefulRefreshTokenReuseLimit(), expectedLimit,
                        "Reuse limit not normalized correctly for input=" + inputLimit);
            }
        }
    }

    @Test
    public void testNormalizeGracefulRotationValidityPeriodWithConfiguredMax() throws Exception {

        OAuthAdminServiceImpl.allowedGrants = null;
        String consumerKey = UUID.randomUUID().toString();

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(new HashMap<>());
            when(mockOAuthServerConfiguration.getGracefulRefreshTokenRotationValidityPeriodMax()).thenReturn(90);
            when(mockOAuthServerConfiguration.getGracefulRefreshTokenReuseLimitMax()).thenReturn(5);

            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(false);

            PrivilegedCarbonContext.getThreadLocalCarbonContext()
                    .setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(SUPER_TENANT_ID);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuthAppDO existingApp = buildDummyOAuthAppDO(USER_NAME);
            existingApp.setOauthConsumerKey(consumerKey);

            ArgumentCaptor<OAuthAppDO> captor = ArgumentCaptor.forClass(OAuthAppDO.class);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(consumerKey, SUPER_TENANT_ID)).thenReturn(existingApp);
                        doNothing().when(mock).updateConsumerApplication(captor.capture());
                    })) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);
                identityUtil.when(() -> IdentityUtil.addDomainToName(anyString(), anyString()))
                        .thenCallRealMethod();

                OAuthConsumerAppDTO dto = getoAuthConsumerAppDTO(USER_NAME, consumerKey,
                        "consumer-secret", OAuthConstants.OAuthVersions.VERSION_2);
                dto.setGracefulRefreshTokenRotationEnabled(true);
                dto.setGracefulRefreshTokenRotationValidityPeriod(200);
                dto.setGracefulRefreshTokenReuseLimit(3);
                dto.setOauthConsumerSecret("some-consumer-secret");

                new OAuthAdminServiceImpl().updateConsumerApplication(dto);

                Assert.assertEquals(captor.getValue().getGracefulRefreshTokenRotationValidityPeriod(), 90,
                        "Validity period should be clamped to the configured max (90), not the hardcoded default.");
            }
        }
    }

    @Test
    public void testNormalizeGracefulReuseLimitWithConfiguredMax() throws Exception {

        OAuthAdminServiceImpl.allowedGrants = null;
        String consumerKey = UUID.randomUUID().toString();

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(new HashMap<>());
            when(mockOAuthServerConfiguration.getGracefulRefreshTokenRotationValidityPeriodMax()).thenReturn(60);
            when(mockOAuthServerConfiguration.getGracefulRefreshTokenReuseLimitMax()).thenReturn(7);

            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(false);

            PrivilegedCarbonContext.getThreadLocalCarbonContext()
                    .setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(SUPER_TENANT_ID);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuthAppDO existingApp = buildDummyOAuthAppDO(USER_NAME);
            existingApp.setOauthConsumerKey(consumerKey);

            ArgumentCaptor<OAuthAppDO> captor = ArgumentCaptor.forClass(OAuthAppDO.class);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(consumerKey, SUPER_TENANT_ID)).thenReturn(existingApp);
                        doNothing().when(mock).updateConsumerApplication(captor.capture());
                    })) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);
                identityUtil.when(() -> IdentityUtil.addDomainToName(anyString(), anyString()))
                        .thenCallRealMethod();

                OAuthConsumerAppDTO dto = getoAuthConsumerAppDTO(USER_NAME, consumerKey,
                        "consumer-secret", OAuthConstants.OAuthVersions.VERSION_2);
                dto.setGracefulRefreshTokenReuseLimit(99);
                dto.setGracefulRefreshTokenRotationEnabled(false);
                dto.setOauthConsumerSecret("some-consumer-secret");

                new OAuthAdminServiceImpl().updateConsumerApplication(dto);

                Assert.assertEquals(captor.getValue().getGracefulRefreshTokenReuseLimit(), 7,
                        "Reuse limit should be clamped to the configured max (7), not the hardcoded default.");
            }
        }
    }

    @Test
    public void testNormalizeGracefulRotationValidityPeriodWhenDefaultExceedsConfiguredMax() throws Exception {

        OAuthAdminServiceImpl.allowedGrants = null;
        String consumerKey = UUID.randomUUID().toString();

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(new HashMap<>());
            // Configure a max (10) that is less than the compile-time default (30).
            when(mockOAuthServerConfiguration.getGracefulRefreshTokenRotationValidityPeriodMax()).thenReturn(10);
            when(mockOAuthServerConfiguration.getGracefulRefreshTokenReuseLimitMax()).thenReturn(5);

            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(false);

            PrivilegedCarbonContext.getThreadLocalCarbonContext()
                    .setTenantDomain(SUPER_TENANT_DOMAIN_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(SUPER_TENANT_ID);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuthAppDO existingApp = buildDummyOAuthAppDO(USER_NAME);
            existingApp.setOauthConsumerKey(consumerKey);

            ArgumentCaptor<OAuthAppDO> captor = ArgumentCaptor.forClass(OAuthAppDO.class);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getAppInformation(consumerKey, SUPER_TENANT_ID)).thenReturn(existingApp);
                        doNothing().when(mock).updateConsumerApplication(captor.capture());
                    })) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);
                identityUtil.when(() -> IdentityUtil.addDomainToName(anyString(), anyString()))
                        .thenCallRealMethod();

                OAuthConsumerAppDTO dto = getoAuthConsumerAppDTO(USER_NAME, consumerKey,
                        "consumer-secret", OAuthConstants.OAuthVersions.VERSION_2);
                dto.setGracefulRefreshTokenRotationEnabled(true);
                dto.setGracefulRefreshTokenRotationValidityPeriod(0);
                dto.setGracefulRefreshTokenReuseLimit(3);
                dto.setOauthConsumerSecret("some-consumer-secret");

                new OAuthAdminServiceImpl().updateConsumerApplication(dto);

                Assert.assertEquals(captor.getValue().getGracefulRefreshTokenRotationValidityPeriod(), 10,
                        "When the configured max (10) is less than the default (30), the default path must "
                                + "be clamped to the max, not set to 30.");
            }
        }
    }

    @DataProvider(name = "clientSecretOperations")
    public Object[][] clientSecretOperations() {

        // Each client secret operation exercised against a missing application.
        return new Object[][]{
                {"createOAuthClientSecret", (ClientSecretOperation) service ->
                        service.createOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, (Long) null)},
                {"removeOAuthClientSecret", (ClientSecretOperation) service ->
                        service.removeOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, "secret-id")},
                {"getOAuthClientSecrets", (ClientSecretOperation) service ->
                        service.getOAuthClientSecrets(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)},
                {"getOAuthClientSecret", (ClientSecretOperation) service ->
                        service.getOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, "secret-id")}
        };
    }

    @DataProvider(name = "validClientSecretExpiry")
    public Object[][] validClientSecretExpiry() {

        // requestedExpirySeconds, expectedExpiryMillisPersisted (null denotes a never-expiring secret).
        return new Object[][]{
                {100L, 100000L},
                {0L, null},
                {null, null}
        };
    }

    @Test(description = "Creating a client secret with a valid expiry (future, zero or none) succeeds: the expiry is "
            + "validated and persisted in milliseconds, and the new secret is returned as the latest, active secret",
            dataProvider = "validClientSecretExpiry")
    public void testCreateOAuthClientSecretWithValidExpiry(Long requestedExpirySeconds, Long expectedExpiryMillis)
            throws Exception {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setId(1);
        appDO.setOauthConsumerKey(CONSUMER_KEY);

        OAuthConsumerSecretDO createdSecret = new OAuthConsumerSecretDO();
        createdSecret.setSecretId("new-secret-id");
        createdSecret.setSecretValue("new-secret-value");
        createdSecret.setExpiryTime(expectedExpiryMillis);

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            oAuth2Util.when(() -> OAuth2Util.isExpiryTimeInPast(anyLong())).thenReturn(false);
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(appDO);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) ->
                            when(mock.addOAuthConsumerSecret(anyInt(), any())).thenReturn(createdSecret))) {
                OAuthClientSecretResponseDTO response = new OAuthAdminServiceImpl()
                        .createOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, requestedExpirySeconds);

                // The requested expiry (epoch seconds) is validated and persisted in milliseconds.
                ArgumentCaptor<Long> persistedExpiryCaptor = ArgumentCaptor.forClass(Long.class);
                verify(mockedConstruction.constructed().get(0))
                        .addOAuthConsumerSecret(anyInt(), persistedExpiryCaptor.capture());
                Assert.assertEquals(persistedExpiryCaptor.getValue(), expectedExpiryMillis);

                Assert.assertEquals(response.getSecretId(), "new-secret-id");
                Assert.assertTrue(response.isLatest(), "A newly created secret is the latest secret.");
                Assert.assertEquals(response.getStatus(), OAuthConstants.ClientSecretStatus.ACTIVE);
            }
        }
    }

    @Test(description = "Removing a non-latest client secret deletes it from the application")
    public void testRemoveOAuthClientSecret() throws Exception {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setId(1);
        appDO.setOauthConsumerKey(CONSUMER_KEY);

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(appDO);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getLatestOAuthConsumerSecretId(1)).thenReturn("latest-secret-id");
                        when(mock.deleteOAuthConsumerSecret("non-latest-secret-id", 1)).thenReturn(1);
                    })) {
                new OAuthAdminServiceImpl()
                        .removeOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, "non-latest-secret-id");
                verify(mockedConstruction.constructed().get(0)).deleteOAuthConsumerSecret("non-latest-secret-id", 1);
            }
        }
    }

    @Test(description = "Removing the latest client secret is rejected with a client error")
    public void testRemoveOAuthClientSecretRejectsLatestSecret() throws Exception {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setId(1);
        appDO.setOauthConsumerKey(CONSUMER_KEY);

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(appDO);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> when(mock.getLatestOAuthConsumerSecretId(1)).thenReturn("latest-secret-id"))) {
                try {
                    new OAuthAdminServiceImpl()
                            .removeOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, "latest-secret-id");
                    Assert.fail("Deleting the latest client secret should be rejected.");
                } catch (IdentityOAuthAdminException e) {
                    Assert.assertTrue(e instanceof IdentityOAuthClientException);
                    Assert.assertEquals(((IdentityOAuthClientException) e).getErrorCode(),
                            Error.INVALID_DELETE.getErrorCode());
                }
            }
        }
    }

    @Test(description = "Getting a client secret by id returns it and flags it as the latest secret when applicable")
    public void testGetOAuthClientSecret() throws Exception {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setId(1);
        appDO.setOauthConsumerKey(CONSUMER_KEY);

        OAuthConsumerSecretDO secretDO = new OAuthConsumerSecretDO();
        secretDO.setSecretId("secret-id");
        secretDO.setSecretValue("secret-value");
        secretDO.setExpiryTime(4102444800000L);
        secretDO.setCreatedTime(1761568483000L);

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            oAuth2Util.when(() -> OAuth2Util.isExpiryTimeInPast(anyLong())).thenReturn(false);
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(appDO);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getOAuthConsumerSecret("secret-id", 1)).thenReturn(secretDO);
                        when(mock.getLatestOAuthConsumerSecretId(1)).thenReturn("secret-id");
                    })) {
                OAuthClientSecretResponseDTO response = new OAuthAdminServiceImpl()
                        .getOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, "secret-id");
                Assert.assertEquals(response.getSecretId(), "secret-id");
                Assert.assertTrue(response.isLatest(), "The queried secret is the latest secret.");
                Assert.assertEquals(response.getStatus(), OAuthConstants.ClientSecretStatus.ACTIVE);
                // The creation time is exposed in seconds.
                Assert.assertEquals(response.getCreatedTime(), (Long) 1761568483L);
            }
        }
    }

    @Test(description = "Getting an unknown client secret id is rejected as not found")
    public void testGetOAuthClientSecretWithUnknownSecret() throws Exception {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setId(1);
        appDO.setOauthConsumerKey(CONSUMER_KEY);

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(appDO);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> when(mock.getOAuthConsumerSecret("unknown-secret-id", 1)).thenReturn(null))) {
                try {
                    new OAuthAdminServiceImpl()
                            .getOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, "unknown-secret-id");
                    Assert.fail("Getting an unknown client secret should be rejected.");
                } catch (IdentityOAuthAdminException e) {
                    Assert.assertTrue(e instanceof IdentityOAuthClientException);
                    Assert.assertEquals(((IdentityOAuthClientException) e).getErrorCode(),
                            Error.INVALID_SECRET_ID.getErrorCode());
                }
            }
        }
    }

    @Test(description = "Registering an OAuth application with a client secret expiry persists the expiry in "
            + "milliseconds on the application")
    public void testRegisterOAuthApplicationDataWithClientSecretExpiry() throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolder =
                     mockStatic(OAuth2ServiceComponentHolder.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(new HashMap<>());

            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(false);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(-1234);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuth2ServiceComponentHolder mockOAuth2ServiceComponentHolder = mock(OAuth2ServiceComponentHolder.class);
            oAuth2ServiceComponentHolder.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(mockOAuth2ServiceComponentHolder);
            when(mockOAuth2ServiceComponentHolder.getOrganizationManager()).thenReturn(mockOrganizationManager);
            when(mockOrganizationManager.resolveOrganizationId(anyString())).thenReturn("org-id");
            when(mockOrganizationManager.isPrimaryOrganization(anyString())).thenReturn(true);

            OAuthConsumerAppDTO application = getoAuthConsumerAppDTO(USER_NAME, CONSUMER_KEY, CONSUMER_SECRET,
                    OAuthConstants.OAuthVersions.VERSION_2);
            // A future client secret expiry provided in epoch seconds.
            application.setOauthConsumerSecretExpiryTime(4102444800L);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> doNothing().when(mock).addOAuthApplication(any(OAuthAppDO.class)))) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);
                new OAuthAdminServiceImpl().registerOAuthApplicationData(application);

                ArgumentCaptor<OAuthAppDO> appCaptor = ArgumentCaptor.forClass(OAuthAppDO.class);
                verify(mockedConstruction.constructed().get(0)).addOAuthApplication(appCaptor.capture());
                Assert.assertEquals(appCaptor.getValue().getOauthConsumerSecretExpiryTime(), (Long) 4102444800000L,
                        "The client secret expiry should be persisted in milliseconds.");
            }
        }
    }

    @DataProvider(name = "invalidClientSecretExpiry")
    public Object[][] invalidClientSecretExpiry() {

        // requestedExpirySeconds, expiryInPast.
        return new Object[][]{
                {100L, true},
                {-1L, false}
        };
    }

    @Test(description = "Creating a client secret with a past or negative (malformed) expiry is rejected",
            dataProvider = "invalidClientSecretExpiry")
    public void testCreateOAuthClientSecretRejectsInvalidExpiry(Long requestedExpirySeconds, boolean expiryInPast) {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setId(1);
        appDO.setOauthConsumerKey(CONSUMER_KEY);

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            oAuth2Util.when(() -> OAuth2Util.isExpiryTimeInPast(anyLong())).thenReturn(expiryInPast);
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(appDO);

            try {
                new OAuthAdminServiceImpl()
                        .createOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, requestedExpirySeconds);
                Assert.fail("Creating a client secret with an invalid expiry should be rejected.");
            } catch (IdentityOAuthAdminException e) {
                Assert.assertTrue(e instanceof IdentityOAuthClientException);
                Assert.assertEquals(((IdentityOAuthClientException) e).getErrorCode(),
                        Error.INVALID_REQUEST.getErrorCode());
            }
        }
    }

    @Test(description = "Importing an application restores its additional secrets with the correct millisecond expiry")
    public void testRegisterImportedOAuthApplicationDataRestoresAdditionalSecrets() throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolder =
                     mockStatic(OAuth2ServiceComponentHolder.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(new HashMap<>());

            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(false);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(-1234);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuth2ServiceComponentHolder mockOAuth2ServiceComponentHolder = mock(OAuth2ServiceComponentHolder.class);
            oAuth2ServiceComponentHolder.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(mockOAuth2ServiceComponentHolder);
            when(mockOAuth2ServiceComponentHolder.getOrganizationManager()).thenReturn(mockOrganizationManager);
            when(mockOrganizationManager.resolveOrganizationId(anyString())).thenReturn("org-id");
            when(mockOrganizationManager.isPrimaryOrganization(anyString())).thenReturn(true);

            OAuthConsumerAppDTO application = getoAuthConsumerAppDTO(USER_NAME, CONSUMER_KEY, CONSUMER_SECRET,
                    OAuthConstants.OAuthVersions.VERSION_2);
            OAuthConsumerSecretExpiryDO additionalSecret =
                    new OAuthConsumerSecretExpiryDO("additional-secret-value", 100000L);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> doNothing().when(mock).addOAuthApplication(any(OAuthAppDO.class)))) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);
                new OAuthAdminServiceImpl().registerImportedOAuthApplicationData(application,
                        Arrays.asList(additionalSecret));

                ArgumentCaptor<OAuthAppDO> appCaptor = ArgumentCaptor.forClass(OAuthAppDO.class);
                verify(mockedConstruction.constructed().get(0)).addOAuthApplication(appCaptor.capture());
                List<OAuthConsumerSecretExpiryDO> restoredSecrets =
                        appCaptor.getValue().getAdditionalOauthConsumerSecrets();
                Assert.assertNotNull(restoredSecrets);
                Assert.assertEquals(restoredSecrets.size(), 1);
                Assert.assertEquals(restoredSecrets.get(0).getSecretValue(), "additional-secret-value");
                // The expiry is restored in milliseconds.
                Assert.assertEquals(restoredSecrets.get(0).getExpiryTime(), (Long) 100000L);
            }
        }
    }

    @Test(description = "Importing an application that carries only its latest secret (no additional secrets) "
            + "preserves the latest secret's expiry in milliseconds and restores no additional secrets")
    public void testRegisterImportedOAuthApplicationDataWithoutAdditionalSecrets() throws Exception {

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class);
             MockedStatic<OAuthComponentServiceHolder> oAuthComponentServiceHolder =
                     mockStatic(OAuthComponentServiceHolder.class);
             MockedStatic<OAuth2ServiceComponentHolder> oAuth2ServiceComponentHolder =
                     mockStatic(OAuth2ServiceComponentHolder.class);
             MockedStatic<OrganizationManagementUtil> organizationManagementUtil =
                     mockStatic(OrganizationManagementUtil.class);
             MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationMockedStatic =
                     mockStatic(OAuthServerConfiguration.class)) {

            mockOAuthServerConfiguration = mock(OAuthServerConfiguration.class);
            oAuthServerConfigurationMockedStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(mockOAuthServerConfiguration);
            when(mockOAuthServerConfiguration.getSupportedGrantTypes()).thenReturn(new HashMap<>());

            organizationManagementUtil.when(() -> OrganizationManagementUtil.isOrganization(anyString()))
                    .thenReturn(false);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain("carbon.super");
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(-1234);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUsername(USER_NAME);
            PrivilegedCarbonContext.getThreadLocalCarbonContext().setUserRealm(userRealm);

            OAuth2ServiceComponentHolder mockOAuth2ServiceComponentHolder = mock(OAuth2ServiceComponentHolder.class);
            oAuth2ServiceComponentHolder.when(OAuth2ServiceComponentHolder::getInstance)
                    .thenReturn(mockOAuth2ServiceComponentHolder);
            when(mockOAuth2ServiceComponentHolder.getOrganizationManager()).thenReturn(mockOrganizationManager);
            when(mockOrganizationManager.resolveOrganizationId(anyString())).thenReturn("org-id");
            when(mockOrganizationManager.isPrimaryOrganization(anyString())).thenReturn(true);

            OAuthConsumerAppDTO application = getoAuthConsumerAppDTO(USER_NAME, CONSUMER_KEY, CONSUMER_SECRET,
                    OAuthConstants.OAuthVersions.VERSION_2);
            // The exported app carried only the latest secret with a future expiry and no additional secrets.
            application.setOauthConsumerSecretExpiryTime(4102444800L);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> doNothing().when(mock).addOAuthApplication(any(OAuthAppDO.class)))) {

                mockUserstore(identityUtil, oAuthComponentServiceHolder);
                new OAuthAdminServiceImpl().registerImportedOAuthApplicationData(application, null);

                ArgumentCaptor<OAuthAppDO> appCaptor = ArgumentCaptor.forClass(OAuthAppDO.class);
                verify(mockedConstruction.constructed().get(0)).addOAuthApplication(appCaptor.capture());
                OAuthAppDO registeredApp = appCaptor.getValue();
                // The latest secret's expiry is preserved and converted from seconds to milliseconds.
                Assert.assertEquals(registeredApp.getOauthConsumerSecretExpiryTime(), (Long) 4102444800000L);
                Assert.assertTrue(registeredApp.getAdditionalOauthConsumerSecrets() == null
                                || registeredApp.getAdditionalOauthConsumerSecrets().isEmpty(),
                        "No additional secrets should be restored when the import carries none.");
            }
        }
    }

    @Test(description = "Importing an additional secret with an invalid expiry is rejected")
    public void testRegisterImportedRejectsInvalidAdditionalSecretExpiry() {

        OAuthConsumerSecretExpiryDO additionalSecret =
                new OAuthConsumerSecretExpiryDO("additional-secret-value", -1L);

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            try {
                new OAuthAdminServiceImpl().registerImportedOAuthApplicationData(new OAuthConsumerAppDTO(),
                        Arrays.asList(additionalSecret));
                Assert.fail("An additional secret with a negative expiry should be rejected.");
            } catch (IdentityOAuthAdminException e) {
                Assert.assertTrue(e instanceof IdentityOAuthClientException);
                Assert.assertEquals(((IdentityOAuthClientException) e).getErrorCode(),
                        Error.INVALID_REQUEST.getErrorCode());
            }
        }
    }


    @Test(description = "Importing more client secrets than the configured maximum is rejected")
    public void testRegisterImportedRejectsAdditionalSecretsExceedingMax() {

        List<OAuthConsumerSecretExpiryDO> additionalSecrets = Arrays.asList(
                new OAuthConsumerSecretExpiryDO("additional-secret-1", null),
                new OAuthConsumerSecretExpiryDO("additional-secret-2", null));

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            // With the maximum set to 2, the latest plus two additional secrets (3) exceeds it.
            oAuth2Util.when(OAuth2Util::getMaxClientSecretCount).thenReturn(2);
            try {
                new OAuthAdminServiceImpl().registerImportedOAuthApplicationData(new OAuthConsumerAppDTO(),
                        additionalSecrets);
                Assert.fail("Importing more secrets than the maximum should be rejected.");
            } catch (IdentityOAuthAdminException e) {
                Assert.assertTrue(e instanceof IdentityOAuthClientException);
                Assert.assertEquals(((IdentityOAuthClientException) e).getErrorCode(),
                        Error.CLIENT_SECRET_LIMIT_REACHED.getErrorCode());
            }
        }
    }

    @Test(description = "Import without application details is rejected with a client error")
    public void testRegisterImportedOAuthApplicationDataWithMissingApplication() {

        try {
            new OAuthAdminServiceImpl().registerImportedOAuthApplicationData(null, null);
            Assert.fail("Import without application details should fail.");
        } catch (IdentityOAuthAdminException e) {
            Assert.assertTrue(e instanceof IdentityOAuthClientException);
            Assert.assertEquals(((IdentityOAuthClientException) e).getErrorCode(),
                    Error.INVALID_REQUEST.getErrorCode());
        }
    }

    @Test(description = "Masking redacts the latest and additional client secret values in audit data")
    public void testMaskClientSecretRedactsAllSecretValues() throws Exception {

        JSONObject additionalSecretOne = new JSONObject().put("secretValue", "additional-secret-1");
        JSONObject additionalSecretTwo = new JSONObject().put("secretValue", "additional-secret-2");
        JSONArray additionalSecrets = new JSONArray().put(additionalSecretOne).put(additionalSecretTwo);
        JSONObject oauthApp = new JSONObject()
                .put("oauthConsumerSecret", "latest-secret")
                .put("additionalOauthConsumerSecrets", additionalSecrets)
                .put("applicationName", "sample-app");

        loggerUtils.when(() -> LoggerUtils.getMaskedContent(anyString())).thenReturn("***");

        Method method = OAuthAdminServiceImpl.class.getDeclaredMethod("maskClientSecret", JSONObject.class);
        method.setAccessible(true);
        method.invoke(null, oauthApp);

        Assert.assertEquals(oauthApp.getString("oauthConsumerSecret"), "***");
        JSONArray maskedSecrets = oauthApp.getJSONArray("additionalOauthConsumerSecrets");
        Assert.assertEquals(maskedSecrets.getJSONObject(0).getString("secretValue"), "***");
        Assert.assertEquals(maskedSecrets.getJSONObject(1).getString("secretValue"), "***");
        Assert.assertEquals(oauthApp.getString("applicationName"), "sample-app",
                "Non-secret fields must be left untouched.");
    }

    @Test(description = "Getting all client secrets returns them latest-first, flagging only the first as the latest")
    public void testGetOAuthClientSecretsReturnsAllSecretsLatestFirst() throws Exception {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setId(1);
        appDO.setOauthConsumerKey(CONSUMER_KEY);

        OAuthConsumerSecretDO latestSecret = new OAuthConsumerSecretDO();
        latestSecret.setSecretId("latest-secret-id");
        latestSecret.setSecretValue("latest-secret-value");
        OAuthConsumerSecretDO olderSecret = new OAuthConsumerSecretDO();
        olderSecret.setSecretId("older-secret-id");
        olderSecret.setSecretValue("older-secret-value");

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            oAuth2Util.when(() -> OAuth2Util.isExpiryTimeInPast(anyLong())).thenReturn(false);
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(appDO);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> when(mock.getOAuthConsumerSecrets(1))
                            .thenReturn(Arrays.asList(latestSecret, olderSecret)))) {
                List<OAuthClientSecretResponseDTO> secrets = new OAuthAdminServiceImpl()
                        .getOAuthClientSecrets(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME);
                Assert.assertEquals(secrets.size(), 2);
                Assert.assertEquals(secrets.get(0).getSecretId(), "latest-secret-id");
                Assert.assertTrue(secrets.get(0).isLatest(), "The first (latest-first) secret is the latest secret.");
                Assert.assertFalse(secrets.get(1).isLatest(), "Only the first secret is flagged as the latest.");
            }
        }
    }

    @Test(description = "Getting all client secrets returns an empty list when the application has no secrets")
    public void testGetOAuthClientSecretsReturnsEmptyListWhenNoneExist() throws Exception {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setId(1);
        appDO.setOauthConsumerKey(CONSUMER_KEY);

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(appDO);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> when(mock.getOAuthConsumerSecrets(1)).thenReturn(new ArrayList<>()))) {
                List<OAuthClientSecretResponseDTO> secrets = new OAuthAdminServiceImpl()
                        .getOAuthClientSecrets(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME);
                Assert.assertTrue(secrets.isEmpty(), "No secrets should be returned when the application has none.");
            }
        }
    }

    @Test(description = "Getting the default secret id on an unmigrated single-secret application returns the "
            + "application's consumer secret as the latest secret")
    public void testGetOAuthClientSecretReturnsDefaultSecretFallbackForUnmigratedApp() throws Exception {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setId(1);
        appDO.setOauthConsumerKey(CONSUMER_KEY);
        appDO.setOauthConsumerSecret("consumer-secret-value");

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            oAuth2Util.when(() -> OAuth2Util.isExpiryTimeInPast(anyLong())).thenReturn(false);
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(appDO);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> when(mock.getLatestOAuthConsumerSecretId(1))
                            .thenReturn(OAuthConstants.DEFAULT_SECRET_ID))) {
                OAuthClientSecretResponseDTO response = new OAuthAdminServiceImpl().getOAuthClientSecret(
                        CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, OAuthConstants.DEFAULT_SECRET_ID);
                Assert.assertEquals(response.getSecretId(), OAuthConstants.DEFAULT_SECRET_ID);
                Assert.assertEquals(response.getSecretValue(), "consumer-secret-value",
                        "The unmigrated app exposes its consumer secret as the default secret's value.");
                Assert.assertTrue(response.isLatest(), "The single pre-migration secret is the latest by definition.");
            }
        }
    }

    @Test(description = "Getting a non-latest client secret returns it flagged as not the latest secret")
    public void testGetOAuthClientSecretFlagsNonLatestSecret() throws Exception {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setId(1);
        appDO.setOauthConsumerKey(CONSUMER_KEY);

        OAuthConsumerSecretDO secretDO = new OAuthConsumerSecretDO();
        secretDO.setSecretId("non-latest-secret-id");
        secretDO.setSecretValue("non-latest-secret-value");

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            oAuth2Util.when(() -> OAuth2Util.isExpiryTimeInPast(anyLong())).thenReturn(false);
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(appDO);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getOAuthConsumerSecret("non-latest-secret-id", 1)).thenReturn(secretDO);
                        when(mock.getLatestOAuthConsumerSecretId(1)).thenReturn("latest-secret-id");
                    })) {
                OAuthClientSecretResponseDTO response = new OAuthAdminServiceImpl()
                        .getOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, "non-latest-secret-id");
                Assert.assertEquals(response.getSecretId(), "non-latest-secret-id");
                Assert.assertFalse(response.isLatest(), "A secret other than the latest must not be flagged latest.");
            }
        }
    }

    @Test(description = "Removing a client secret with a blank secret id is rejected as an invalid secret id")
    public void testRemoveOAuthClientSecretRejectsBlankSecretId() {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            try {
                new OAuthAdminServiceImpl().removeOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, "  ");
                Assert.fail("Removing a client secret with a blank id should be rejected.");
            } catch (IdentityOAuthAdminException e) {
                Assert.assertTrue(e instanceof IdentityOAuthClientException);
                Assert.assertEquals(((IdentityOAuthClientException) e).getErrorCode(),
                        Error.INVALID_SECRET_ID.getErrorCode());
            }
        }
    }

    @Test(description = "Removing a client secret that does not exist (no row deleted) is rejected as not found")
    public void testRemoveOAuthClientSecretRejectsUnknownSecretId() throws Exception {

        OAuthAppDO appDO = new OAuthAppDO();
        appDO.setId(1);
        appDO.setOauthConsumerKey(CONSUMER_KEY);

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(appDO);

            try (MockedConstruction<OAuthAppDAO> mockedConstruction = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> {
                        when(mock.getLatestOAuthConsumerSecretId(1)).thenReturn("latest-secret-id");
                        when(mock.deleteOAuthConsumerSecret("unknown-secret-id", 1)).thenReturn(0);
                    })) {
                try {
                    new OAuthAdminServiceImpl()
                            .removeOAuthClientSecret(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME, "unknown-secret-id");
                    Assert.fail("Removing an unknown client secret should be rejected.");
                } catch (IdentityOAuthAdminException e) {
                    Assert.assertTrue(e instanceof IdentityOAuthClientException);
                    Assert.assertEquals(((IdentityOAuthClientException) e).getErrorCode(),
                            Error.INVALID_SECRET_ID.getErrorCode());
                }
            }
        }
    }

    @Test(description = "Client secret operations are rejected as invalid client when the application cannot be found",
            dataProvider = "clientSecretOperations")
    public void testClientSecretOperationsRejectedWhenAppNotFound(String operationName,
                                                                  ClientSecretOperation operation) {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<AppInfoCache> appInfoCache = mockStatic(AppInfoCache.class)) {
            AppInfoCache mockAppInfoCache = mock(AppInfoCache.class);
            appInfoCache.when(AppInfoCache::getInstance).thenReturn(mockAppInfoCache);
            when(mockAppInfoCache.getValueFromCache(CONSUMER_KEY, SUPER_TENANT_DOMAIN_NAME)).thenReturn(null);

            try (MockedConstruction<OAuthAppDAO> ignored = Mockito.mockConstruction(OAuthAppDAO.class,
                    (mock, context) -> when(mock.getAppInformation(anyString(), anyInt())).thenReturn(null))) {
                operation.run(new OAuthAdminServiceImpl());
                Assert.fail(operationName + " should be rejected when the application cannot be found.");
            } catch (IdentityOAuthAdminException e) {
                Assert.assertTrue(e instanceof IdentityOAuthClientException);
                Assert.assertEquals(((IdentityOAuthClientException) e).getErrorCode(),
                        Error.INVALID_OAUTH_CLIENT.getErrorCode());
            }
        }
    }

    @FunctionalInterface
    private interface ClientSecretOperation {

        void run(OAuthAdminServiceImpl oAuthAdminService) throws IdentityOAuthAdminException;
    }
}
