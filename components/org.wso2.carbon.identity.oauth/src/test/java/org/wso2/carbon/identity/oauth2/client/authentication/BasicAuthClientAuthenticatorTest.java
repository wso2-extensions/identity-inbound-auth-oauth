/*
 * Copyright (c) 2018-2025, WSO2 Inc. (http://www.wso2.org) All Rights Reserved.
 *
 * WSO2 Inc. licenses this file to you under the Apache License,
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

package org.wso2.carbon.identity.oauth2.client.authentication;

import org.apache.axis2.transport.http.HTTPConstants;
import org.apache.commons.lang.StringUtils;
import org.apache.oltu.oauth2.common.OAuth;
import org.mockito.MockedStatic;
import org.testng.Assert;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.base.CarbonBaseConstants;
import org.wso2.carbon.identity.common.testng.WithCarbonHome;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.oauth.IdentityOAuthAdminException;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.bean.OAuthClientAuthnContext;
import org.wso2.carbon.identity.oauth2.model.ClientAuthenticationMethodModel;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.io.File;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

import javax.servlet.http.HttpServletRequest;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;

@WithCarbonHome
public class BasicAuthClientAuthenticatorTest {

    private BasicAuthClientAuthenticator basicAuthClientAuthenticator = new BasicAuthClientAuthenticator();
    private static final String SIMPLE_CASE_AUTHORIZATION_HEADER = "authorization";
    private static final String CLIENT_ID = "someclientid";
    private static final String CLIENT_SECRET = "someclientsecret";
    private MockedStatic<IdentityUtil> identityUtil;

    @BeforeMethod
    public void setUp() {
        System.setProperty(
                CarbonBaseConstants.CARBON_HOME,
                Paths.get(System.getProperty("user.dir"), "src", "test", "resources").toString()
        );
        identityUtil = mockStatic(IdentityUtil.class);
        identityUtil.when(IdentityUtil::getIdentityConfigDirPath)
                .thenReturn(System.getProperty("user.dir")
                        + File.separator + "src"
                        + File.separator + "test"
                        + File.separator + "resources"
                        + File.separator + "conf");
    }

    @AfterMethod
    public void tearDown() {

        identityUtil.close();
    }

    @Test
    public void testGetPriority() throws Exception {

        assertEquals(100, basicAuthClientAuthenticator.getPriority(),
                "Default priority of the basic authenticator has changed");
    }

    @DataProvider(name = "testClientAuthnData")
    public Object[][] testClientAuthnData() {

        return new Object[][]{

                // Correct authorization header present with correct encoding
                {HTTPConstants.HEADER_AUTHORIZATION, ClientAuthUtil.getBase64EncodedBasicAuthHeader(CLIENT_ID,
                        CLIENT_SECRET, null),
                        new HashMap<String, List>(), buildOAuthClientAuthnContext(CLIENT_ID, CLIENT_SECRET), true,
                        true},

                // Correct authentication information is in headers and no information in context.
                {HTTPConstants.HEADER_AUTHORIZATION, ClientAuthUtil.getBase64EncodedBasicAuthHeader(CLIENT_ID,
                        CLIENT_SECRET, null),
                        new HashMap<String, List>(), buildOAuthClientAuthnContext(null, null), false,
                        false},
        };
    }

    @Test(dataProvider = "testClientAuthnData")
    public void testAuthenticateClient(String headerName, String headerValue, HashMap<String, List> bodyContent,
                                       Object oAuthClientAuthnContextObj, boolean isAuthenticated,
                                       boolean authenticationResult) throws Exception {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            oAuth2Util.when(() -> OAuth2Util.parseBasicAuthClientCredentials(anyString())).thenCallRealMethod();
            OAuthClientAuthnContext oAuthClientAuthnContext = (OAuthClientAuthnContext) oAuthClientAuthnContextObj;
            HttpServletRequest httpServletRequest = mock(HttpServletRequest.class);

            oAuth2Util.when(() -> OAuth2Util.authenticateClient(anyString(), anyString(), anyString())).thenReturn
                    (isAuthenticated);
            when(httpServletRequest.getHeader(headerName)).thenReturn(headerValue);
            assertEquals(basicAuthClientAuthenticator.authenticateClient(httpServletRequest, bodyContent,
                    oAuthClientAuthnContext), authenticationResult, "Expected client authentication result was not " +
                    "received");
        }
    }

    @DataProvider(name = "testClientAuthnDataErrorScenario")
    public Object[][] testClientAuthnDataErrorScenario() {

        return new Object[][]{
                // Throws an IdentityOAuthAdminException
                {HTTPConstants.HEADER_AUTHORIZATION, ClientAuthUtil.getBase64EncodedBasicAuthHeader(CLIENT_ID,
                        CLIENT_SECRET, null),
                        new HashMap<String, List>(), buildOAuthClientAuthnContext(CLIENT_ID, CLIENT_SECRET), new
                        IdentityOAuthAdminException("OAuth Admin Error")},

                // Throws an IdentityOAuthAdminException
                {HTTPConstants.HEADER_AUTHORIZATION, ClientAuthUtil.getBase64EncodedBasicAuthHeader(CLIENT_ID,
                        CLIENT_SECRET, null),
                        new HashMap<String, List>(), buildOAuthClientAuthnContext(CLIENT_ID, CLIENT_SECRET), new
                        IdentityOAuthAdminException("OAuth Admin Error")},

                // Throws an IdentityOAuthAdminException
                {HTTPConstants.HEADER_AUTHORIZATION, ClientAuthUtil.getBase64EncodedBasicAuthHeader(CLIENT_ID,
                        CLIENT_SECRET, null),
                        new HashMap<String, List>(), buildOAuthClientAuthnContext(CLIENT_ID, CLIENT_SECRET), new
                        IdentityOAuth2Exception("OAuth Admin Error")},
        };
    }

    @Test(dataProvider = "testClientAuthnDataErrorScenario", expectedExceptions = OAuthClientAuthnException.class)
    public void testAuthenticateClientExeption(String headerName, String headerValue, HashMap<String, List> bodyContent,
                                               Object oAuthClientAuthnContextObj, Object exception) throws Exception {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            oAuth2Util.when(() -> OAuth2Util.parseBasicAuthClientCredentials(anyString())).thenCallRealMethod();
            OAuthClientAuthnContext oAuthClientAuthnContext = (OAuthClientAuthnContext) oAuthClientAuthnContextObj;
            HttpServletRequest httpServletRequest = mock(HttpServletRequest.class);

            if (exception instanceof IdentityOAuthAdminException) {
                oAuth2Util.when(() -> OAuth2Util.authenticateClient(anyString(), anyString(), anyString())).thenThrow(
                        (IdentityOAuthAdminException) exception);
            } else if (exception instanceof IdentityOAuth2Exception) {
                oAuth2Util.when(() -> OAuth2Util.authenticateClient(anyString(), anyString(), anyString())).thenThrow(
                        (IdentityOAuth2Exception) exception);
            }

            when(httpServletRequest.getHeader(headerName)).thenReturn(headerValue);
            basicAuthClientAuthenticator.authenticateClient(httpServletRequest, bodyContent, oAuthClientAuthnContext);
        }
    }

    @DataProvider(name = "testCanAuthenticateData")
    public Object[][] testCanAuthenticateData() {

        return new Object[][]{

                // Correct Authorization header with valid client id and secret.
                {HTTPConstants.HEADER_AUTHORIZATION, ClientAuthUtil.getBase64EncodedBasicAuthHeader(CLIENT_ID,
                        CLIENT_SECRET, null), new HashMap<String, List>(), true},

                // Simple case correct authorization header with valid client id and secret.
                {SIMPLE_CASE_AUTHORIZATION_HEADER, ClientAuthUtil.getBase64EncodedBasicAuthHeader(CLIENT_ID,
                        CLIENT_SECRET, null), new HashMap<String, List>(), true},

                // Simple case authorization header value without "Basic" prefix
                {SIMPLE_CASE_AUTHORIZATION_HEADER, "Gibberish value without Basic part", new HashMap<String, List>(),
                        false},

                // Simple case authorization header value with "Basic" prefix.
                {SIMPLE_CASE_AUTHORIZATION_HEADER, "Basic Gibberish value with Basic part", new HashMap<String, List>(),
                        true},

                // Simple authorization header with null value.
                {SIMPLE_CASE_AUTHORIZATION_HEADER, null, new HashMap<String, List>(), false},

                // Simple authorization header but no value. But has client id and secret in body.
                {SIMPLE_CASE_AUTHORIZATION_HEADER, null, ClientAuthUtil.getBodyContentWithClientAndSecret(CLIENT_ID,
                        CLIENT_SECRET), true},

                // No authorization header. but client id and secret present in the body.
                {null, null, ClientAuthUtil.getBodyContentWithClientAndSecret(CLIENT_ID, CLIENT_SECRET), true},

                // No authorization header. Only client secret is present in body.
                {null, null, ClientAuthUtil.getBodyContentWithClientAndSecret(null, CLIENT_SECRET), false},

                // No authorization header. Only client id is present in the body.
                {null, null, ClientAuthUtil.getBodyContentWithClientAndSecret(CLIENT_ID, null), false},

                // Neither authorization header nor body parameters present with client id and secret.
                {null, null, ClientAuthUtil.getBodyContentWithClientAndSecret(null, null), false},
        };
    }

    @Test(dataProvider = "testCanAuthenticateData")
    public void testCanAuthenticate(String headerName, String headerValue, HashMap<String, List> bodyContent, boolean
            canHandle) throws Exception {

        HttpServletRequest httpServletRequest = mock(HttpServletRequest.class);
        when(httpServletRequest.getHeader(headerName)).thenReturn(headerValue);
        assertEquals(basicAuthClientAuthenticator.canAuthenticate(httpServletRequest, bodyContent, new
                OAuthClientAuthnContext()), canHandle, "Expected can authenticate evaluation not received");
    }

    @Test
    public void testGetName() throws Exception {

        assertEquals("BasicOAuthClientCredAuthenticator", basicAuthClientAuthenticator.getName(), "Basic " +
                "OAuth client authenticator name has changed.");
    }

    @DataProvider(name = "testGetClientIdData")
    public Object[][] testGetClientIdData() {

        return new Object[][]{

                // Correct authorization header present with correct encoding
                {HTTPConstants.HEADER_AUTHORIZATION, ClientAuthUtil.getBase64EncodedBasicAuthHeader(CLIENT_ID,
                        CLIENT_SECRET, null)
                        , new HashMap<String, List>(), CLIENT_ID},

                // Simple case authorization header with correct client id and secret
                {SIMPLE_CASE_AUTHORIZATION_HEADER, ClientAuthUtil.getBase64EncodedBasicAuthHeader(CLIENT_ID,
                        CLIENT_SECRET, null), new HashMap<String, List>(), CLIENT_ID},

                // Simple case authorization header with null value. But has client id and secret in body content.
                {SIMPLE_CASE_AUTHORIZATION_HEADER, null, ClientAuthUtil.getBodyContentWithClientAndSecret(CLIENT_ID,
                        CLIENT_SECRET), CLIENT_ID},

                // No authorization header. But has client id and secret in body.
                {null, null, ClientAuthUtil.getBodyContentWithClientAndSecret(CLIENT_ID, CLIENT_SECRET), CLIENT_ID},
        };
    }

    @Test(dataProvider = "testGetClientIdData")
    public void testGetClientId(String headerName, String headerValue, HashMap<String, List> bodyContent, String
            clientId) throws Exception {

        HttpServletRequest httpServletRequest = mock(HttpServletRequest.class);
        when(httpServletRequest.getHeader(headerName)).thenReturn(headerValue);
        assertEquals(basicAuthClientAuthenticator.getClientId(httpServletRequest, bodyContent, new
                OAuthClientAuthnContext()), clientId);
    }

    @DataProvider(name = "testGetClientIdDataErrorScenario")
    public Object[][] testGetClientIdDataErrorScenario() {

        return new Object[][]{

                // Authorization header with only client secret base64 encoded.
                {HTTPConstants.HEADER_AUTHORIZATION, ClientAuthUtil.getBase64EncodedBasicAuthHeader(null,
                        CLIENT_SECRET, null), new HashMap<String, List>()},

                // Simple case authorization header with only client id base64 encoded.
                {SIMPLE_CASE_AUTHORIZATION_HEADER, ClientAuthUtil.getBase64EncodedBasicAuthHeader(CLIENT_ID, null,
                        null), new
                        HashMap<String, List>()},

                // Authorization header present with correct id and secret encoding. Body also has client id and secret.
                {HTTPConstants.HEADER_AUTHORIZATION, ClientAuthUtil.getBase64EncodedBasicAuthHeader(CLIENT_ID,
                        CLIENT_SECRET, null), ClientAuthUtil.getBodyContentWithClientAndSecret(CLIENT_ID,
                        CLIENT_SECRET)},
        };
    }

    @Test(dataProvider = "testGetClientIdDataErrorScenario", expectedExceptions = OAuthClientAuthnException.class)
    public void testGetClientIdErrorScenario(String headerName, String headerValue, HashMap<String, List> bodyContent)
            throws Exception {

        HttpServletRequest httpServletRequest = mock(HttpServletRequest.class);
        when(httpServletRequest.getHeader(headerName)).thenReturn(headerValue);
        basicAuthClientAuthenticator.getClientId(httpServletRequest, bodyContent, new
                OAuthClientAuthnContext());
    }

    @DataProvider(name = "basicAuthCredentialParsingData")
    public Object[][] basicAuthCredentialParsingData() {

        return new Object[][]{
                // user:pass before Base64, URL decoding enabled, expected client id, expected secret.
                // null expected values mean the header must be rejected.

                // URL decoding disabled (default).
                {"someclientid:someclientsecret", false, "someclientid", "someclientsecret"},
                {"some_client_id:some_secret", false, "some_client_id", "some_secret"},
                // RFC 7617: only the first colon separates the client id from the secret.
                {"someclientid:some:secret", false, "someclientid", "some:secret"},
                {"someclientid::secret", false, "someclientid", ":secret"},
                {"someclientid:secret:", false, "someclientid", "secret:"},
                {"someclientid::", false, "someclientid", ":"},
                // Encoded values are not decoded when the configuration is disabled.
                {"some%5Fclient%5Fid:some%5Fsecret", false, "some%5Fclient%5Fid", "some%5Fsecret"},
                {"someclientid:p+ss%word", false, "someclientid", "p+ss%word"},
                {"someclientid:abc%zz", false, "someclientid", "abc%zz"},
                // Unchanged behaviour: empty client id is passed on, missing or empty secret is rejected.
                {":someclientsecret", false, "", "someclientsecret"},
                {"someclientid:", false, null, null},
                {":", false, null, null},
                {"someclientid", false, null, null},
                {"", false, null, null},

                // URL decoding enabled.
                {"someclientid:someclientsecret", true, "someclientid", "someclientsecret"},
                {"some%5Fclient%5Fid:some%5Fsecret", true, "some_client_id", "some_secret"},
                {"some_client_id:some_secret", true, "some_client_id", "some_secret"},
                {"cre%40client%2Bid%210011:p%40ss%2Bw%2Frd%3D%25%21%23%26", true, "cre@client+id!0011",
                        "p@ss+w/rd=%!#&"},
                // Decoding happens after the split, so an encoded colon is part of the value.
                {"someclientid:some%3Asecret", true, "someclientid", "some:secret"},
                {"some%3Aclientid:secret", true, "some:clientid", "secret"},
                {"someclientid:a%3Ab:c", true, "someclientid", "a:b:c"},
                {"someclientid:p+ss", true, "someclientid", "p ss"},
                {"someclientid:%C3%A9t%C3%A9", true, "someclientid", "été"},
                // Malformed escapes are rejected, not retried with the raw value.
                {"someclientid:abc%zz", true, null, null},
                {"someclientid:abc%", true, null, null},
                {"some%zzclientid:secret", true, null, null},
                // Missing or empty secret is still rejected.
                {"someclientid:", true, null, null},
                {"someclientid", true, null, null},
        };
    }

    @Test(dataProvider = "basicAuthCredentialParsingData")
    public void testExtractCredentialsFromAuthzHeader(String userPass, boolean urlDecode, String expectedClientId,
                                                      String expectedSecret) throws Exception {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            oAuth2Util.when(OAuth2Util::isURLDecodeBasicAuthClientCredentialsEnabled).thenReturn(urlDecode);
            oAuth2Util.when(() -> OAuth2Util.parseBasicAuthClientCredentials(anyString()))
                    .thenCallRealMethod();
            try {
                String[] credentials = BasicAuthClientAuthenticator.extractCredentialsFromAuthzHeader(
                        basicHeader(userPass), new OAuthClientAuthnContext());
                Assert.assertNotNull(expectedClientId, "Header should have been rejected: " + userPass);
                assertEquals(credentials.length, 2);
                assertEquals(credentials[0], expectedClientId);
                assertEquals(credentials[1], expectedSecret);
            } catch (OAuthClientAuthnException e) {
                Assert.assertNull(expectedClientId, "Header should have been accepted: " + userPass);
                assertEquals(e.getErrorCode(), "invalid_client");
            }
        }
    }

    @Test
    public void testMalformedEscapeErrorDoesNotContainCredential() throws Exception {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            oAuth2Util.when(OAuth2Util::isURLDecodeBasicAuthClientCredentialsEnabled).thenReturn(true);
            oAuth2Util.when(() -> OAuth2Util.parseBasicAuthClientCredentials(anyString()))
                    .thenCallRealMethod();
            try {
                BasicAuthClientAuthenticator.extractCredentialsFromAuthzHeader(
                        basicHeader("someclientid:secretpart%zq"), new OAuthClientAuthnContext());
                Assert.fail("Malformed escape should be rejected.");
            } catch (OAuthClientAuthnException e) {
                Assert.assertFalse(e.getMessage().contains("zq"), "Error message leaks the credential: " +
                        e.getMessage());
                Assert.assertFalse(e.getMessage().contains("secretpart"), "Error message leaks the credential: " +
                        e.getMessage());
            }
        }
    }

    /**
     * With URL decoding disabled, the new parser must give the same result as the previous parser for every header
     * the previous parser accepted, except where the header ends with a colon. It may additionally accept headers
     * whose secret contains a colon.
     */
    @Test
    public void testParsingMatchesPreviousBehaviourWhenDecodingDisabled() throws Exception {

        String[] tokens = {"", "a", "_", ":", "%", "%3A", "+", " ", "é"};
        List<String> inputs = new ArrayList<>();
        buildInputs(tokens, "", 4, inputs);
        int compared = 0;
        int newlyAccepted = 0;
        int trailingColonChanged = 0;
        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            oAuth2Util.when(OAuth2Util::isURLDecodeBasicAuthClientCredentialsEnabled).thenReturn(false);
            oAuth2Util.when(() -> OAuth2Util.parseBasicAuthClientCredentials(anyString()))
                    .thenCallRealMethod();
            for (String userPass : inputs) {
                String[] previous = parseAsBefore(userPass);
                String[] current;
                try {
                    current = BasicAuthClientAuthenticator.extractCredentialsFromAuthzHeader(basicHeader(userPass),
                            new OAuthClientAuthnContext());
                } catch (OAuthClientAuthnException e) {
                    current = null;
                }
                compared++;
                if (previous != null && userPass.endsWith(":")) {
                    // Documented change: trailing colons are now part of the secret.
                    Assert.assertNotNull(current, userPass);
                    assertEquals(current[0], previous[0], userPass);
                    Assert.assertTrue(current[1].startsWith(previous[1]) && current[1].endsWith(":"), userPass);
                    trailingColonChanged++;
                } else if (previous != null) {
                    Assert.assertNotNull(current, "Previously accepted header is now rejected: " + userPass);
                    assertEquals(current[0], previous[0], userPass);
                    assertEquals(current[1], previous[1], userPass);
                } else if (current != null) {
                    // Newly accepted headers must be the colon-in-secret case and nothing else.
                    int firstColon = userPass.indexOf(':');
                    Assert.assertTrue(firstColon >= 0, userPass);
                    assertEquals(current[0], userPass.substring(0, firstColon), userPass);
                    assertEquals(current[1], userPass.substring(firstColon + 1), userPass);
                    Assert.assertTrue(current[1].contains(":"), "Unexpected newly accepted header: " + userPass);
                    newlyAccepted++;
                }
            }
        }
        Assert.assertTrue(compared > 1000 && newlyAccepted > 0 && trailingColonChanged > 0,
                "Corpus did not cover the expected cases: compared=" + compared + ", newlyAccepted=" +
                        newlyAccepted + ", trailingColonChanged=" + trailingColonChanged);
    }

    private static void buildInputs(String[] tokens, String prefix, int depth, List<String> inputs) {

        inputs.add(prefix);
        if (depth == 0) {
            return;
        }
        for (String token : tokens) {
            if (!token.isEmpty()) {
                buildInputs(tokens, prefix + token, depth - 1, inputs);
            }
        }
    }

    /**
     * Copy of the user-pass parsing in BasicAuthClientAuthenticator before the RFC 7617 change.
     */
    private static String[] parseAsBefore(String userPass) {

        String[] credentials = userPass.split(":");
        return credentials.length == 2 ? credentials : null;
    }

    private static String basicHeader(String userPass) {

        return "Basic " + java.util.Base64.getEncoder().encodeToString(
                userPass.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    @DataProvider(name = "authenticateClientDecodingData")
    public Object[][] authenticateClientDecodingData() {

        return new Object[][]{
                {"some%5Fclient%5Fid:some%5Fsecret", true, "some_client_id", "some_secret"},
                {"some%5Fclient%5Fid:some%5Fsecret", false, "some%5Fclient%5Fid", "some%5Fsecret"},
                {"some_client_id:some:secret", false, "some_client_id", "some:secret"},
        };
    }

    @Test(dataProvider = "authenticateClientDecodingData")
    public void testAuthenticateClientUsesParsedCredentials(String userPass, boolean urlDecode,
                                                            String expectedClientId, String expectedSecret)
            throws Exception {

        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class)) {
            HttpServletRequest httpServletRequest = mock(HttpServletRequest.class);
            when(httpServletRequest.getHeader(HTTPConstants.HEADER_AUTHORIZATION)).thenReturn(basicHeader(userPass));
            oAuth2Util.when(OAuth2Util::isURLDecodeBasicAuthClientCredentialsEnabled).thenReturn(urlDecode);
            oAuth2Util.when(() -> OAuth2Util.parseBasicAuthClientCredentials(anyString()))
                    .thenCallRealMethod();
            oAuth2Util.when(() -> OAuth2Util.authenticateClient(anyString(), anyString(), nullable(String.class)))
                    .thenReturn(false);
            oAuth2Util.when(() -> OAuth2Util.authenticateClient(eq(expectedClientId), eq(expectedSecret),
                    nullable(String.class))).thenReturn(true);

            OAuthClientAuthnContext context = new OAuthClientAuthnContext();
            Assert.assertTrue(basicAuthClientAuthenticator.authenticateClient(httpServletRequest,
                    new HashMap<String, List>(), context), "Client secret check did not receive the expected values.");
            assertEquals(context.getClientId(), expectedClientId);
        }
    }

    @Test
    public void testGetSupportedClientAuthenticationMethods() {

        List<String> supportedAuthMethods = new ArrayList<>();
        for (ClientAuthenticationMethodModel clientAuthenticationMethodModel : basicAuthClientAuthenticator
                .getSupportedClientAuthenticationMethods()) {
            supportedAuthMethods.add(clientAuthenticationMethodModel.getName());
        }
        Assert.assertTrue(supportedAuthMethods.contains("client_secret_basic"));
        Assert.assertTrue(supportedAuthMethods.contains("client_secret_post"));
        assertEquals(supportedAuthMethods.size(), 2);
    }

    private OAuthClientAuthnContext buildOAuthClientAuthnContext(String clientId, String clientSecret) {

        OAuthClientAuthnContext oAuthClientAuthnContext = new OAuthClientAuthnContext();
        oAuthClientAuthnContext.setClientId(clientId);
        if (StringUtils.isNotEmpty(clientSecret)) {
            oAuthClientAuthnContext.addParameter(OAuth.OAUTH_CLIENT_SECRET, clientSecret);
        }
        return oAuthClientAuthnContext;
    }
}
