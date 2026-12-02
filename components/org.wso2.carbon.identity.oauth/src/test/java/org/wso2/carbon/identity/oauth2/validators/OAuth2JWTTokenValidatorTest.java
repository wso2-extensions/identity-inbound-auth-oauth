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

package org.wso2.carbon.identity.oauth2.validators;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.mockito.Mockito;
import org.powermock.core.classloader.annotations.PrepareForTest;
import org.powermock.modules.testng.PowerMockTestCase;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;
import org.wso2.carbon.base.CarbonBaseConstants;
import org.wso2.carbon.identity.application.common.model.IdentityProvider;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth2.dto.OAuth2TokenValidationRequestDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2TokenValidationResponseDTO;
import org.wso2.carbon.identity.oauth2.util.JWTUtils;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Date;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.powermock.api.mockito.PowerMockito.doReturn;
import static org.powermock.api.mockito.PowerMockito.mockStatic;
import static org.powermock.api.mockito.PowerMockito.spy;
import static org.powermock.api.mockito.PowerMockito.verifyStatic;
import static org.powermock.api.mockito.PowerMockito.when;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertTrue;
import static org.wso2.carbon.identity.openidconnect.util.TestUtils.getKeyStoreFromFile;

/**
 * Unit tests for the signature verification of {@link OAuth2JWTTokenValidator}, with and without resolving the
 * signing key by the 'kid' of the JWT ('OAuth.ResolveSigningKeyByKID').
 * Key B is the current primary key (the certificate of the resident IdP) and key A is a previous key that is still
 * a key entry of the keystore.
 */
@WithCarbonHome
@PrepareForTest({JWTUtils.class, OAuth2Util.class, LoggerUtils.class, OAuthServerConfiguration.class})
public class OAuth2JWTTokenValidatorTest extends PowerMockTestCase {

    private static final String KEYSTORE_PASSWORD = "wso2carbon";
    private static final String KEY_ALIAS = "wso2carbon";
    private static final String TENANT_DOMAIN = "carbon.super";

    private PrivateKey previousPrivateKey;
    private X509Certificate previousCertificate;
    private PrivateKey currentPrivateKey;
    private X509Certificate currentCertificate;
    private OAuth2JWTTokenValidator validator;

    @BeforeMethod
    public void setUp() throws Exception {

        String carbonHome = Paths.get(System.getProperty("user.dir"), "src", "test", "resources").toString();
        System.setProperty(CarbonBaseConstants.CARBON_HOME, carbonHome);
        KeyStore previousKeyStore = getKeyStoreFromFile("wso2carbon.jks", KEYSTORE_PASSWORD, carbonHome);
        KeyStore currentKeyStore = getKeyStoreFromFile("testkeystore.jks", KEYSTORE_PASSWORD, carbonHome);
        previousPrivateKey = (PrivateKey) previousKeyStore.getKey(KEY_ALIAS, KEYSTORE_PASSWORD.toCharArray());
        previousCertificate = (X509Certificate) previousKeyStore.getCertificate(KEY_ALIAS);
        currentPrivateKey = (PrivateKey) currentKeyStore.getKey(KEY_ALIAS, KEYSTORE_PASSWORD.toCharArray());
        currentCertificate = (X509Certificate) currentKeyStore.getCertificate(KEY_ALIAS);

        OAuthServerConfiguration oAuthServerConfiguration = Mockito.mock(OAuthServerConfiguration.class);
        mockStatic(OAuthServerConfiguration.class);
        when(OAuthServerConfiguration.getInstance()).thenReturn(oAuthServerConfiguration);
        when(oAuthServerConfiguration.getTimeStampSkewInSeconds()).thenReturn(300L);
        mockStatic(LoggerUtils.class);

        IdentityProvider residentIdP = Mockito.mock(IdentityProvider.class);
        when(residentIdP.getDisplayName()).thenReturn("LOCAL");
        spy(JWTUtils.class);
        doReturn(TENANT_DOMAIN).when(JWTUtils.class, "getSigningTenantDomain", any(), any());
        doReturn(residentIdP).when(JWTUtils.class, "getResidentIDPForIssuer", any(), anyString());
        // The resident IdP certificate is the current primary key, as it is resolved today.
        doReturn(currentCertificate).when(JWTUtils.class, "resolveSignerCertificate", any(IdentityProvider.class));

        spy(OAuth2Util.class);
        validator = new OAuth2JWTTokenValidator();
    }

    @Test
    public void testPreviousKeyTokenIsRejectedWhenResolvingByKIDIsDisabled() throws Exception {

        mockResolveSigningKeyByKID(false, previousCertificate);
        String token = buildToken(previousPrivateKey, previousCertificate);

        assertFalse(validator.validateAccessToken(buildMessageContext(token)),
                "Default behaviour: a token signed by a previous key should fail signature validation.");
        verifyStatic(OAuth2Util.class, never());
        OAuth2Util.resolveSigningCertificateByKID(any(), any(), any());
    }

    @Test
    public void testCurrentKeyTokenIsAcceptedWhenResolvingByKIDIsDisabled() throws Exception {

        mockResolveSigningKeyByKID(false, null);
        String token = buildToken(currentPrivateKey, currentCertificate);

        assertTrue(validator.validateAccessToken(buildMessageContext(token)));
    }

    @Test
    public void testPreviousKeyTokenIsAcceptedWhenResolvingByKIDIsEnabled() throws Exception {

        mockResolveSigningKeyByKID(true, previousCertificate);
        String token = buildToken(previousPrivateKey, previousCertificate);

        assertTrue(validator.validateAccessToken(buildMessageContext(token)),
                "A token signed by a previous key entry should be validated with the key matching its kid.");
    }

    @Test
    public void testCurrentKeyTokenIsAcceptedWhenResolvingByKIDIsEnabled() throws Exception {

        mockResolveSigningKeyByKID(true, currentCertificate);
        String token = buildToken(currentPrivateKey, currentCertificate);

        assertTrue(validator.validateAccessToken(buildMessageContext(token)));
    }

    @Test
    public void testUnknownKIDFallsBackToDefaultCertificate() throws Exception {

        // No key entry matches the kid, so the certificate is resolved as it is today.
        mockResolveSigningKeyByKID(true, null);

        assertTrue(validator.validateAccessToken(buildMessageContext(buildToken(currentPrivateKey,
                currentCertificate))));
        assertFalse(validator.validateAccessToken(buildMessageContext(buildToken(previousPrivateKey,
                previousCertificate))));
    }

    @Test
    public void testTokenWithKIDOfAnotherKeyIsRejected() throws Exception {

        // Signed by the current key, but the header carries the kid of the previous key. The certificate resolved by
        // the kid is used alone, without falling back to the default certificate.
        mockResolveSigningKeyByKID(true, previousCertificate);
        String token = buildToken(currentPrivateKey, previousCertificate);

        assertFalse(validator.validateAccessToken(buildMessageContext(token)));
    }

    @Test
    public void testTamperedTokenIsRejectedWhenResolvingByKIDIsEnabled() throws Exception {

        mockResolveSigningKeyByKID(true, previousCertificate);
        String[] parts = buildToken(previousPrivateKey, previousCertificate).split("\\.");
        String tamperedPayload = buildToken(previousPrivateKey, previousCertificate, "attacker").split("\\.")[1];
        String tamperedToken = parts[0] + "." + tamperedPayload + "." + parts[2];

        assertFalse(validator.validateAccessToken(buildMessageContext(tamperedToken)));
    }

    private void mockResolveSigningKeyByKID(boolean enabled, Certificate certificateResolvedByKID) throws Exception {

        doReturn(enabled).when(OAuth2Util.class, "isResolveSigningKeyByKIDEnabled");
        doReturn(certificateResolvedByKID).when(OAuth2Util.class, "resolveSigningCertificateByKID",
                any(JWSHeader.class), anyString(), any());
    }

    private String buildToken(PrivateKey signingKey, Certificate kidCertificate) throws Exception {

        return buildToken(signingKey, kidCertificate, "admin");
    }

    private String buildToken(PrivateKey signingKey, Certificate kidCertificate, String subject) throws Exception {

        String kid = OAuth2Util.getThumbPrint(kidCertificate) + "_" + JWSAlgorithm.RS256;
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid).build();
        long now = System.currentTimeMillis();
        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                .issuer("https://localhost:9443/oauth2/token")
                .subject(subject)
                .audience(Collections.singletonList("client-id"))
                .jwtID(UUID.randomUUID().toString())
                .issueTime(new Date(now))
                .expirationTime(new Date(now + 3600 * 1000L))
                .build();
        SignedJWT signedJWT = new SignedJWT(header, claimsSet);
        signedJWT.sign(new RSASSASigner(signingKey));
        return signedJWT.serialize();
    }

    private OAuth2TokenValidationMessageContext buildMessageContext(String token) {

        OAuth2TokenValidationRequestDTO requestDTO = new OAuth2TokenValidationRequestDTO();
        OAuth2TokenValidationRequestDTO.OAuth2AccessToken accessToken = requestDTO.new OAuth2AccessToken();
        accessToken.setIdentifier(token);
        accessToken.setTokenType("bearer");
        requestDTO.setAccessToken(accessToken);
        return new OAuth2TokenValidationMessageContext(requestDTO, new OAuth2TokenValidationResponseDTO());
    }
}
