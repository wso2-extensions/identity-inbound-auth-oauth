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
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.oidc.session.backchannellogout;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.base.MultitenantConstants;
import org.wso2.carbon.core.util.KeyStoreManager;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.identity.oidc.session.servlet.TestUtil;

import java.lang.reflect.Method;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Date;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;

/**
 * Unit tests for the ID token hint signature validation of {@link DefaultLogoutTokenBuilder}.
 */
public class DefaultLogoutTokenBuilderTest {

    private static final String CLIENT_ID = "3T9l2uUf8AzNOfmGS9lPEIsdrR8a";
    private static final String SUPER_TENANT_DOMAIN = MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;
    private static final int SUPER_TENANT_ID = MultitenantConstants.SUPER_TENANT_ID;

    @AfterMethod
    public void tearDown() {

        Mockito.framework().clearInlineMocks();
    }

    @DataProvider(name = "validateIdTokenHintAfterKeyRotationData")
    public Object[][] validateIdTokenHintAfterKeyRotationData() {

        return new Object[][]{
                // Signed with the previous key, ResolveSigningKeyByKID, kid matches the previous key, expected.
                {false, false, false, true},
                {false, true, false, true},
                {true, false, false, false},
                {true, true, true, true},
                {true, true, false, false}
        };
    }

    @Test(dataProvider = "validateIdTokenHintAfterKeyRotationData")
    public void testValidateIdTokenHintAfterKeyRotation(boolean signedWithPreviousKey, boolean resolveByKID,
                                                        boolean kidMatchesPreviousKey, boolean expected)
            throws Exception {

        KeyStore keyStore = TestUtil.loadKeyStoreFromFileSystem(TestUtil.getFilePath("wso2carbon.jks"),
                "wso2carbon", "JKS");
        PrivateKey currentPrivateKey = (PrivateKey) keyStore.getKey("wso2carbon", "wso2carbon".toCharArray());
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        KeyPair previousKeyPair = keyPairGenerator.generateKeyPair();
        Certificate previousCertificate = mock(Certificate.class);
        when(previousCertificate.getPublicKey()).thenReturn(previousKeyPair.getPublic());
        String idToken = buildIdToken(signedWithPreviousKey ? previousKeyPair.getPrivate() : currentPrivateKey);

        OAuthServerConfiguration oAuthServerConfiguration = mock(OAuthServerConfiguration.class);
        KeyStoreManager keyStoreManager = mock(KeyStoreManager.class);
        OAuthAppDO oAuthAppDO = new OAuthAppDO();

        try (MockedStatic<OAuthServerConfiguration> oAuthServerConfigurationStatic =
                     mockStatic(OAuthServerConfiguration.class);
             MockedStatic<IdentityTenantUtil> identityTenantUtil = mockStatic(IdentityTenantUtil.class);
             MockedStatic<KeyStoreManager> keyStoreManagerStatic = mockStatic(KeyStoreManager.class);
             MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            oAuthServerConfigurationStatic.when(OAuthServerConfiguration::getInstance)
                    .thenReturn(oAuthServerConfiguration);
            when(oAuthServerConfiguration.isJWTSignedWithSPKey()).thenReturn(true);
            oAuth2Util.when(() -> OAuth2Util.mapSignatureAlgorithmForJWSAlgorithm(anyString()))
                    .thenReturn(JWSAlgorithm.RS256);
            oAuth2Util.when(() -> OAuth2Util.getAppInformationByClientId(CLIENT_ID)).thenReturn(oAuthAppDO);
            oAuth2Util.when(() -> OAuth2Util.getTenantDomainOfOauthApp(oAuthAppDO)).thenReturn(SUPER_TENANT_DOMAIN);
            identityTenantUtil.when(() -> IdentityTenantUtil.getTenantId(SUPER_TENANT_DOMAIN))
                    .thenReturn(SUPER_TENANT_ID);
            keyStoreManagerStatic.when(() -> KeyStoreManager.getInstance(SUPER_TENANT_ID)).thenReturn(keyStoreManager);
            when(keyStoreManager.getDefaultPublicKey()).thenReturn(TestUtil.getPublicKey(keyStore, "wso2carbon"));
            oAuth2Util.when(OAuth2Util::isResolveSigningKeyByKIDEnabled).thenReturn(resolveByKID);
            oAuth2Util.when(() -> OAuth2Util.resolveSigningCertificateByKID(any(JWSHeader.class),
                    eq(SUPER_TENANT_DOMAIN), isNull()))
                    .thenReturn(kidMatchesPreviousKey ? previousCertificate : null);

            DefaultLogoutTokenBuilder logoutTokenBuilder = new DefaultLogoutTokenBuilder();
            Method validateIdTokenHint = DefaultLogoutTokenBuilder.class.getDeclaredMethod("validateIdTokenHint",
                    String.class, String.class);
            validateIdTokenHint.setAccessible(true);
            assertEquals(validateIdTokenHint.invoke(logoutTokenBuilder, CLIENT_ID, idToken), expected);
            if (!resolveByKID) {
                oAuth2Util.verify(() -> OAuth2Util.resolveSigningCertificateByKID(any(), any(), any()), never());
            }
        }
    }

    private String buildIdToken(PrivateKey signingKey) throws Exception {

        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .subject("admin")
                .audience(CLIENT_ID)
                .issuer("https://localhost:9443/oauth2/token")
                .expirationTime(new Date(System.currentTimeMillis() + 3600 * 1000))
                .build();
        SignedJWT signedJWT = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("kid").build(),
                claimsSet);
        signedJWT.sign(new RSASSASigner(signingKey));
        return signedJWT.serialize();
    }
}
