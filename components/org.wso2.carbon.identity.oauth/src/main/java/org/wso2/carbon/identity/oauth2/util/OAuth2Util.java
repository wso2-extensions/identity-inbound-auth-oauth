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

package org.wso2.carbon.identity.oauth2.util;

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEEncrypter;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDHEncrypter;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import org.apache.axiom.om.OMElement;
import org.apache.axiom.util.base64.Base64Utils;
import org.apache.axis2.transport.http.HTTPConstants;
import org.apache.commons.codec.binary.Base64;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.collections.CollectionUtils;
import org.apache.commons.io.Charsets;
import org.apache.commons.lang.ArrayUtils;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.apache.http.client.utils.URIBuilder;
import org.apache.oltu.oauth2.common.exception.OAuthRuntimeException;
import org.apache.oltu.oauth2.common.exception.OAuthSystemException;
import org.apache.oltu.oauth2.common.utils.OAuthUtils;
import org.json.JSONException;
import org.json.JSONObject;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.application.authentication.framework.exception.FrameworkException;
import org.wso2.carbon.identity.application.authentication.framework.exception.UserIdNotFoundException;
import org.wso2.carbon.identity.application.authentication.framework.exception.UserSessionException;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.authentication.framework.model.OrganizationDiscoveryInput;
import org.wso2.carbon.identity.application.authentication.framework.model.OrganizationDiscoveryResult;
import org.wso2.carbon.identity.application.authentication.framework.store.UserSessionStore;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkConstants;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkUtils;
import org.wso2.carbon.identity.application.common.IdentityApplicationManagementException;
import org.wso2.carbon.identity.application.common.model.ClaimMapping;
import org.wso2.carbon.identity.application.common.model.FederatedAuthenticatorConfig;
import org.wso2.carbon.identity.application.common.model.IdentityProvider;
import org.wso2.carbon.identity.application.common.model.Property;
import org.wso2.carbon.identity.application.common.model.ServiceProvider;
import org.wso2.carbon.identity.application.common.model.ServiceProviderProperty;
import org.wso2.carbon.identity.application.common.model.User;
import org.wso2.carbon.identity.application.common.util.IdentityApplicationConstants;
import org.wso2.carbon.identity.application.common.util.IdentityApplicationManagementUtil;
import org.wso2.carbon.identity.application.mgt.ApplicationManagementService;
import org.wso2.carbon.identity.base.IdentityConstants;
import org.wso2.carbon.identity.base.IdentityException;
import org.wso2.carbon.identity.central.log.mgt.utils.LogConstants;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.claim.metadata.mgt.ClaimMetadataManagementService;
import org.wso2.carbon.identity.claim.metadata.mgt.exception.ClaimMetadataException;
import org.wso2.carbon.identity.claim.metadata.mgt.model.ExternalClaim;
import org.wso2.carbon.identity.claim.metadata.mgt.model.LocalClaim;
import org.wso2.carbon.identity.consent.server.configs.mgt.exceptions.ConsentServerConfigsMgtException;
import org.wso2.carbon.identity.consent.server.configs.mgt.services.ConsentServerConfigsManagementService;
import org.wso2.carbon.identity.core.IdentityKeyStoreResolver;
import org.wso2.carbon.identity.core.ServiceURLBuilder;
import org.wso2.carbon.identity.core.URLBuilderException;
import org.wso2.carbon.identity.core.util.IdentityConfigParser;
import org.wso2.carbon.identity.core.util.IdentityCoreConstants;
import org.wso2.carbon.identity.core.util.IdentityDatabaseUtil;
import org.wso2.carbon.identity.core.util.IdentityKeyStoreResolverConstants;
import org.wso2.carbon.identity.core.util.IdentityKeyStoreResolverException;
import org.wso2.carbon.identity.core.util.IdentityTenantUtil;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.core.util.LambdaExceptionUtils;
import org.wso2.carbon.identity.oauth.IdentityOAuthAdminException;
import org.wso2.carbon.identity.oauth.OAuthUtil;
import org.wso2.carbon.identity.oauth.cache.AppInfoCache;
import org.wso2.carbon.identity.oauth.cache.CacheEntry;
import org.wso2.carbon.identity.oauth.cache.OAuthCache;
import org.wso2.carbon.identity.oauth.cache.OAuthCacheKey;
import org.wso2.carbon.identity.oauth.common.OAuth2ErrorCodes;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth.common.exception.InvalidOAuthClientException;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDAO;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth.dao.OAuthConsumerDAO;
import org.wso2.carbon.identity.oauth.dao.OAuthConsumerSecretExpiryDO;
import org.wso2.carbon.identity.oauth.dto.ScopeDTO;
import org.wso2.carbon.identity.oauth.dto.TokenBindingMetaDataDTO;
import org.wso2.carbon.identity.oauth.event.OAuthEventInterceptor;
import org.wso2.carbon.identity.oauth.internal.OAuthComponentServiceHolder;
import org.wso2.carbon.identity.oauth.tokenprocessor.PlainTextPersistenceProcessor;
import org.wso2.carbon.identity.oauth.tokenprocessor.TokenPersistenceProcessor;
import org.wso2.carbon.identity.oauth.tokenprocessor.TokenProvider;
import org.wso2.carbon.identity.oauth.user.UserInfoEndpointException;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2ClientException;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2ScopeException;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2ScopeServerException;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2ServerException;
import org.wso2.carbon.identity.oauth2.OAuth2Constants;
import org.wso2.carbon.identity.oauth2.agent.exceptions.AgentConfigMgtException;
import org.wso2.carbon.identity.oauth2.authz.OAuthAuthzReqMessageContext;
import org.wso2.carbon.identity.oauth2.bean.OAuthClientAuthnContext;
import org.wso2.carbon.identity.oauth2.bean.Scope;
import org.wso2.carbon.identity.oauth2.bean.ScopeBinding;
import org.wso2.carbon.identity.oauth2.client.authentication.OAuthClientAuthenticator;
import org.wso2.carbon.identity.oauth2.client.authentication.OAuthClientAuthnException;
import org.wso2.carbon.identity.oauth2.config.SpOAuth2ExpiryTimeConfiguration;
import org.wso2.carbon.identity.oauth2.config.exceptions.OAuth2OIDCConfigOrgUsageScopeMgtServerException;
import org.wso2.carbon.identity.oauth2.config.utils.OAuth2OIDCConfigOrgUsageScopeUtils;
import org.wso2.carbon.identity.oauth2.dao.OAuthTokenPersistenceFactory;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2IntrospectionResponseDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2TokenValidationRequestDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2TokenValidationResponseDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuthRevocationRequestDTO;
import org.wso2.carbon.identity.oauth2.fapi.exceptions.FapiConfigMgtException;
import org.wso2.carbon.identity.oauth2.fapi.models.FapiConfig;
import org.wso2.carbon.identity.oauth2.fapi.models.FapiProfileEnum;
import org.wso2.carbon.identity.oauth2.fapi.services.FapiConfigMgtService;
import org.wso2.carbon.identity.oauth2.fapi.utils.FapiUtil;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.model.ClientAuthenticationMethodModel;
import org.wso2.carbon.identity.oauth2.model.ClientCredentialDO;
import org.wso2.carbon.identity.oauth2.model.HttpRequestHeader;
import org.wso2.carbon.identity.oauth2.token.JWTTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.token.OauthTokenIssuer;
import org.wso2.carbon.identity.oauth2.token.bindings.TokenBinder;
import org.wso2.carbon.identity.oauth2.token.bindings.TokenBinding;
import org.wso2.carbon.identity.oauth2.token.handlers.grant.AuthorizationGrantHandler;
import org.wso2.carbon.identity.openidconnect.model.Constants;
import org.wso2.carbon.identity.openidconnect.model.RequestedClaim;
import org.wso2.carbon.identity.organization.management.organization.user.sharing.models.UserAssociation;
import org.wso2.carbon.identity.organization.management.service.constant.OrganizationManagementConstants;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementException;
import org.wso2.carbon.identity.organization.management.service.model.Organization;
import org.wso2.carbon.identity.organization.management.service.util.OrganizationManagementUtil;
import org.wso2.carbon.identity.organization.management.service.util.Utils;
import org.wso2.carbon.identity.organization.resource.hierarchy.traverse.service.exception.OrgResourceHierarchyTraverseException;
import org.wso2.carbon.identity.organization.resource.hierarchy.traverse.service.strategy.FirstFoundAggregationStrategy;
import org.wso2.carbon.idp.mgt.IdentityProviderManagementException;
import org.wso2.carbon.idp.mgt.IdentityProviderManager;
import org.wso2.carbon.idp.mgt.model.SharedIdPResolveType;
import org.wso2.carbon.registry.core.Registry;
import org.wso2.carbon.registry.core.Resource;
import org.wso2.carbon.registry.core.exceptions.RegistryException;
import org.wso2.carbon.user.api.RealmConfiguration;
import org.wso2.carbon.user.api.UserStoreException;
import org.wso2.carbon.user.core.UserCoreConstants;
import org.wso2.carbon.user.core.UserStoreManager;
import org.wso2.carbon.user.core.common.AbstractUserStoreManager;
import org.wso2.carbon.user.core.service.RealmService;
import org.wso2.carbon.user.core.tenant.TenantManager;
import org.wso2.carbon.user.core.util.UserCoreUtil;
import org.wso2.carbon.utils.DiagnosticLog;
import org.wso2.carbon.utils.multitenancy.MultitenantConstants;
import org.wso2.carbon.utils.multitenancy.MultitenantUtils;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.HttpCookie;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStoreException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.sql.Timestamp;
import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import javax.servlet.http.HttpServletRequest;
import javax.ws.rs.core.HttpHeaders;
import javax.xml.namespace.QName;

import static org.wso2.carbon.identity.application.authentication.framework.util.FrameworkConstants.ADD_USER_STORE_DOMAIN_TO_GROUPS_CLAIM;
import static org.wso2.carbon.identity.application.authentication.framework.util.FrameworkConstants.COMMONAUTH_COOKIE;
import static org.wso2.carbon.identity.application.authentication.framework.util.FrameworkConstants.ORGANIZATION_LOGIN_IDP_NAME;
import static org.wso2.carbon.identity.application.authentication.framework.util.FrameworkConstants.USER_ID_CLAIM;
import static org.wso2.carbon.identity.application.mgt.ApplicationConstants.IS_FRAGMENT_APP;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAUTH_BUILD_ISSUER_WITH_HOSTNAME;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth10AEndpoints.OAUTH_AUTHZ_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth10AEndpoints.OAUTH_REQUEST_TOKEN_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth10AEndpoints.OAUTH_TOKEN_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.CIBA_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.DEVICE_AUTHZ_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OAUTH2_AUTHZ_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OAUTH2_CONSENT_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OAUTH2_DCR_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OAUTH2_DISCOVERY_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OAUTH2_ERROR_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OAUTH2_INTROSPECT_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OAUTH2_JWKS_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OAUTH2_PAR_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OAUTH2_REVOKE_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OAUTH2_TOKEN_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OAUTH2_USER_INFO_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OIDC_CONSENT_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OAuth20Endpoints.OIDC_WEB_FINGER_EP_URL;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.OIDCClaims.GROUPS;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.RENEW_TOKEN_WITHOUT_REVOKING_EXISTING_ALLOWED_GRANT_TYPES_CONFIG;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.Scope.OAUTH2;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.SignatureAlgorithms.KID_HASHING_ALGORITHM;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.SignatureAlgorithms.PREVIOUS_KID_HASHING_ALGORITHM;
import static org.wso2.carbon.identity.oauth2.Oauth2ScopeConstants.PERMISSIONS_BINDING_TYPE;
import static org.wso2.carbon.identity.oauth2.device.constants.Constants.DEVICE_SUCCESS_ENDPOINT_PATH;
import static org.wso2.carbon.identity.oauth2.device.constants.Constants.RESPONSE_TYPE_DEVICE;

/**
 * Utility methods for OAuth 2.0 implementation.
 */
public class OAuth2Util {

    public static final String REMOTE_ACCESS_TOKEN = "REMOTE_ACCESS_TOKEN";
    public static final String JWT_ACCESS_TOKEN = "JWT_ACCESS_TOKEN";
    public static final String ACCESS_TOKEN_DO = "AccessTokenDo";
    public static final String OAUTH2_VALIDATION_MESSAGE_CONTEXT = "OAuth2TokenValidationMessageContext";
    public static final String CONFIG_ELEM_OAUTH = "OAuth";
    public static final String OPENID_CONNECT = "OpenIDConnect";
    public static final String ENABLE_OPENID_CONNECT_AUDIENCES = "EnableAudiences";
    public static final String OPENID_CONNECT_AUDIENCE = "audience";
    public static final String OPENID_SCOPE = "openid";

    /*
     * Maintain a separate parameter "OPENID_CONNECT_AUDIENCE_IDENTITY_CONFIG" to get the audience from the identity.xml
     * when user didn't add any audience in the UI while creating service provider.
     */
    public static final String OPENID_CONNECT_AUDIENCE_IDENTITY_CONFIG = "Audience";
    private static final String OPENID_CONNECT_AUDIENCES = "Audiences";
    private static final String DOT_SEPARATER = ".";
    private static final String IDP_ENTITY_ID = "IdPEntityId";
    public static final String OIDC_ROLE_CLAIM_URI = "roles";

    public static final String DEFAULT_TOKEN_TYPE = "Default";

    /*
     * OPTIONAL. A JSON string containing a space-separated list of scopes associated with this token, in the format
     * described in Section 3.3 of OAuth 2.0
     */
    public static final String SCOPE = "scope";
    public static final String INTERNAL_LOGIN_SCOPE = "internal_login";

    /*
     * OPTIONAL. Client identifier for the OAuth 2.0 client that requested this token.
     */
    public static final String CLIENT_ID = "client_id";

    /*
     * OPTIONAL. Human-readable identifier for the resource owner who authorized this token.
     */
    public static final String USERNAME = "username";

    /*
     * OPTIONAL. Type of the token as defined in Section 5.1 of OAuth 2.0
     */
    public static final String TOKEN_TYPE = "token_type";

    /*
     * OPTIONAL. Integer time-stamp, measured in the number of seconds since January 1 1970 UTC, indicating when this
     * token is not to be used before, as defined in JWT
     */
    public static final String NBF = "nbf";

    /*
     * OPTIONAL. Service-specific string identifier or list of string identifiers representing the intended audience for
     * this token, as defined in JWT
     */
    public static final String AUD = "aud";

    /*
     * OPTIONAL. String representing the issuer of this token, as defined in JWT
     */
    public static final String ISS = "iss";

    /*
     * OPTIONAL. String identifier for the token, as defined in JWT
     */
    public static final String JTI = "jti";

    /*
     * OPTIONAL. Subject of the token, as defined in JWT [RFC7519]. Usually a machine-readable identifier of the
     * resource owner who authorized this token.
     */
    public static final String SUB = "sub";

    /*
     * OPTIONAL. Integer time-stamp, measured in the number of seconds since January 1 1970 UTC, indicating when this
     * token will expire, as defined in JWT
     */
    public static final String EXP = "exp";

    /*
     * OPTIONAL. Integer time-stamp, measured in the number of seconds since January 1 1970 UTC, indicating when this
     * token was originally issued, as defined in JWT
     */
    public static final String IAT = "iat";

    /***
     * Constant for user access token expiry time.
     */
    public static final String USER_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS = "userAccessTokenExpireTime";

    /***
     * Constant for refresh token expiry time.
     */
    public static final String REFRESH_TOKEN_EXP_TIME_IN_MILLISECONDS = "refreshTokenExpireTime";

    /***
     * Constant for application access token expiry time.
     */
    public static final String APPLICATION_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS = "applicationAccessTokenExpireTime";

    /**
     * FIdp Role Based authentication application config.
     */
    public static final String FIDP_ROLE_BASED_AUTHZ_APP_CONFIG = "FIdPRoleBasedAuthzApplications.AppName";

    private static final String ENABLE_PPID_FOR_ACCESS_TOKENS = "OAuth.OpenIDConnect.EnablePairwiseSubForAccessToken";

    private static final String INBOUND_AUTH2_TYPE = "oauth2";
    private static final Log log = LogFactory.getLog(OAuth2Util.class);
    private static final Log diagnosticLog = LogFactory.getLog("diagnostics");
    public static final String JWT = "JWT";
    private static long timestampSkew = OAuthServerConfiguration.getInstance().getTimeStampSkewInSeconds() * 1000;
    private static ThreadLocal<Integer> clientTenantId = new ThreadLocal<>();
    private static ThreadLocal<OAuthTokenReqMessageContext> tokenRequestContext = new ThreadLocal<>();
    private static ThreadLocal<OAuthAuthzReqMessageContext> authzRequestContext = new ThreadLocal<>();
    //Precompile PKCE Regex pattern for performance improvement
    private static Pattern pkceCodeVerifierPattern = Pattern.compile("[\\w\\-\\._~]+");
    // System flag to allow the weak keys (key length less than 2048) to be used for the signing.
    private static final String ALLOW_WEAK_RSA_SIGNER_KEY = "allow_weak_rsa_signer_key";
    public static final String JWT_X5T_HEXIFY_REQUIRED = "OAuth.JWTX5tHexifyingRequired";
    public static final String JWT_X5T_S256_ENABLED = "OAuth.JWTX5tS256Enabled";
    public static final String JWT_X5T_ENABLED = "OAuth.JWTX5tEnabled";

    private static Map<Integer, Certificate> publicCerts = new ConcurrentHashMap<Integer, Certificate>();
    private static Map<Integer, Key> privateKeys = new ConcurrentHashMap<Integer, Key>();

    // Supported Signature Algorithms
    private static final String NONE = "NONE";
    private static final String SHA256_WITH_RSA = "SHA256withRSA";
    private static final String SHA384_WITH_RSA = "SHA384withRSA";
    private static final String SHA512_WITH_RSA = "SHA512withRSA";
    private static final String SHA256_WITH_HMAC = "SHA256withHMAC";
    private static final String SHA384_WITH_HMAC = "SHA384withHMAC";
    private static final String SHA512_WITH_HMAC = "SHA512withHMAC";
    private static final String SHA256_WITH_EC = "SHA256withEC";
    private static final String SHA384_WITH_EC = "SHA384withEC";
    private static final String SHA512_WITH_EC = "SHA512withEC";
    private static final String SHA256_WITH_PS = "SHA256withPS";
    private static final String PS256 = "PS256";
    private static final String ES256 = "ES256";
    private static final String RS384 = "RS384";
    private static final String ES384 = "ES384";
    private static final String SHA256 = "SHA-256";
    private static final String SHA384 = "SHA-384";
    private static final String SHA512 = "SHA-512";

    // Supported Client Authentication Methods
    private static final String CLIENT_SECRET_BASIC = "client_secret_basic";
    private static final String CLIENT_SECRET_POST = "client_secret_post";
    private static final String PRIVATE_KEY_JWT = "private_key_jwt";

    public static final String ACCESS_TOKEN_IS_NOT_ACTIVE_ERROR_MESSAGE = "Invalid Access Token. Access token is " +
            "not ACTIVE.";
    public static final String ACTIVE_ACCESS_TOKEN_NOT_FOUND_ERROR_MESSAGE =
            "Invalid Access Token. ACTIVE access token is not found.";
    public static final String IS_EXTENDED_TOKEN = "isExtendedToken";
    public static final String DYNAMIC_TOKEN_DATA_FUNCTION = "dynamicTokenData";
    public static final String ACCESS_TOKEN_JS_OBJECT = "access_token";
    public static final int EXTENDED_REFRESH_TOKEN_DEFAULT_TIME = -2;

    private static final String EXTERNAL_CONSENT_PAGE_CONFIGURATIONS = "external_consent_page_configurations";
    private static final String EXTERNAL_CONSENT_PAGE = "external_consent_page";
    private static final String EXTERNAL_CONSENT_PAGE_URL = "external_consent_page_url";

    private static final String BASIC_AUTHORIZATION_PREFIX = "Basic ";
    private static final String BEARER_AUTHORIZATION_PREFIX = "Bearer ";

    private static final String OIDC_IDP_ENTITY_ID = "IdPEntityId";
    private static final String DEFAULT_IDP_NAME = "default";
    private static final String ENABLE_LEGACY_SESSION_BOUND_TOKEN_BEHAVIOUR =
            "OAuth.EnableLegacySessionBoundTokenBehaviour";
    private static final String ALLOW_SESSION_BOUND_TOKENS_AFTER_IDLE_SESSION_EXPIRY =
            "OAuth.AllowSessionBoundTokensAfterIdleSessionExpiry";
    private static final String DROP_UNREQUESTED_OIDC_SCOPES = "OAuth.DropUnrequestedOIDCScopes";
    private static final String URL_DECODE_BASIC_AUTH_CLIENT_CREDENTIALS =
            "OAuth.URLDecodeBasicAuthClientCredentials";
    private static final String BASIC_AUTH_CREDENTIAL_SEPARATOR = ":";

    private OAuth2Util() {

    }

    /**
     * @return
     */
    public static OAuthAuthzReqMessageContext getAuthzRequestContext() {

        if (log.isDebugEnabled()) {
            log.debug("Retreived OAuthAuthzReqMessageContext from threadlocal");
        }
        return authzRequestContext.get();
    }

    /**
     * @param context
     */
    public static void setAuthzRequestContext(OAuthAuthzReqMessageContext context) {

        authzRequestContext.set(context);
        if (log.isDebugEnabled()) {
            log.debug("Added OAuthAuthzReqMessageContext to threadlocal");
        }
    }

    /**
     *
     */
    public static void clearAuthzRequestContext() {

        authzRequestContext.remove();
        if (log.isDebugEnabled()) {
            log.debug("Cleared OAuthAuthzReqMessageContext");
        }
    }

    /**
     * @return
     */
    public static OAuthTokenReqMessageContext getTokenRequestContext() {

        if (log.isDebugEnabled()) {
            log.debug("Retreived OAuthTokenReqMessageContext from threadlocal");
        }
        return tokenRequestContext.get();
    }

    /**
     * @param context
     */
    public static void setTokenRequestContext(OAuthTokenReqMessageContext context) {

        tokenRequestContext.set(context);
        if (log.isDebugEnabled()) {
            log.debug("Added OAuthTokenReqMessageContext to threadlocal");
        }
    }

    /**
     *
     */
    public static void clearTokenRequestContext() {

        tokenRequestContext.remove();
        if (log.isDebugEnabled()) {
            log.debug("Cleared OAuthTokenReqMessageContext");
        }
    }

    /**
     * @return
     */
    public static int getClientTenatId() {

        if (clientTenantId.get() == null) {
            return -1;
        }
        return clientTenantId.get();
    }

    /**
     * @param tenantId
     */
    public static void setClientTenatId(int tenantId) {

        Integer id = tenantId;
        clientTenantId.set(id);
    }

    /**
     *
     */
    public static void clearClientTenantId() {

        clientTenantId.remove();
    }

    /**
     * Build a comma separated list of scopes passed as a String set by OLTU.
     *
     * @param scopes set of scopes
     * @return Comma separated list of scopes
     */
    public static String buildScopeString(String[] scopes) {

        if (scopes != null) {
            Arrays.sort(scopes);
            return StringUtils.join(scopes, " ");
        }
        return null;
    }

    /**
     * @param scopeStr
     * @return
     */
    public static String[] buildScopeArray(String scopeStr) {

        if (StringUtils.isNotBlank(scopeStr)) {
            scopeStr = scopeStr.trim();
            return scopeStr.split("\\s");
        }
        return new String[0];
    }

    /**
     * Authenticate the OAuth Consumer.
     * This method is deprecated as it uses the tenant present in thread local to retrieve the consumer app.
     * Use {@link #authenticateClient(String, String, String)} instead.
     *
     * @param clientId             Consumer Key/Id
     * @param clientSecretProvided Consumer Secret issued during the time of registration
     * @return true, if the authentication is successful, false otherwise.
     * @throws IdentityOAuthAdminException Error when looking up the credentials from the database
     */
    @Deprecated
    public static boolean authenticateClient(String clientId, String clientSecretProvided)
            throws IdentityOAuthAdminException, IdentityOAuth2Exception, InvalidOAuthClientException {

        OAuthAppDO appDO = OAuth2Util.getAppInformationByClientId(clientId);
        if (appDO == null) {
            if (log.isDebugEnabled()) {
                log.debug("Cannot find a valid application with the provided client_id: " + clientId);
            }
            return false;
        }

        String tenantDomain = null;
        try {
            tenantDomain = appDO.getAppOwner().getTenantDomain();
        } catch (NullPointerException e) {
            // Ignore and proceed.
        }
        if (tenantDomain != null && !isTenantActive(tenantDomain)) {
            log.error("Cannot retrieve application inside deactivated tenant: " + tenantDomain);
            throw new InvalidOAuthClientException("Cannot retrieve application inside deactivated tenant: "
                    + tenantDomain);
        }

        if (StringUtils.isEmpty(clientSecretProvided)) {
            if (log.isDebugEnabled()) {
                log.debug("A blank client secret was provided for client id: " + clientId);
            }
            return false;
        }

        boolean isValid = isClientSecretValid(appDO, clientSecretProvided);
        if (log.isDebugEnabled()) {
            if (isValid) {
                log.debug("Successfully authenticated the client with client id : " + clientId);
            } else {
                log.debug("Provided client : " + clientId +
                        " and client secret do not match with the issued credentials, or the secret is expired.");
            }
        }
        return isValid;
    }

    /**
     * Authenticate the OAuth Consumer.
     *
     * @param clientId             Consumer Key/ Id.
     * @param clientSecretProvided Consumer Secret issued during the time of registration.
     * @param appTenant            Tenant domain of the application.
     * @return true, if the authentication is successful, false otherwise.
     * @throws IdentityOAuthAdminException Error when looking up the credentials from the database
     */
    public static boolean authenticateClient(String clientId, String clientSecretProvided, String appTenant)
            throws IdentityOAuthAdminException, IdentityOAuth2Exception, InvalidOAuthClientException {

        OAuthAppDO appDO = OAuth2Util.getAppInformationByClientId(clientId, appTenant);
        if (appDO == null) {
            if (log.isDebugEnabled()) {
                log.debug("Cannot find a valid application with the provided client_id: " + clientId);
            }
            return false;
        }

        if (StringUtils.isNotEmpty(appTenant) && !isTenantActive(appTenant)) {
            throw new InvalidOAuthClientException("Cannot retrieve application inside deactivated tenant: "
                    + appTenant);
        }

        if (StringUtils.isEmpty(clientSecretProvided)) {
            if (log.isDebugEnabled()) {
                log.debug("A blank client secret was provided for client id: " + clientId);
            }
            return false;
        }

        boolean isValid = isClientSecretValid(appDO, clientSecretProvided);
        if (log.isDebugEnabled()) {
            if (isValid) {
                log.debug("Successfully authenticated the client with client id : " + clientId);
            } else {
                log.debug("Provided client : " + clientId +
                        " and client secret do not match with the issued credentials, or the secret is expired.");
            }
        }
        return isValid;
    }

    public static boolean authenticateClientFromOrgHierarchy(String clientId, String clientSecretProvided,
                                                             String accessingOrgId)
            throws IdentityOAuth2Exception, InvalidOAuthClientException {

        OAuthAppDO appDO;
        appDO = OAuth2Util.getAppInformationFromOrgHierarchy(clientId, accessingOrgId);
        String appTenant = getTenantDomainOfOauthApp(appDO);
        if (appDO == null) {
            if (log.isDebugEnabled()) {
                log.debug("Cannot find a valid application with the provided client_id: " + clientId);
            }
            return false;
        }

        if (StringUtils.isNotEmpty(appTenant) && !isTenantActive(appTenant)) {
            throw new InvalidOAuthClientException("Cannot retrieve application inside deactivated tenant: "
                    + appTenant);
        }

        if (StringUtils.isEmpty(clientSecretProvided)) {
            if (log.isDebugEnabled()) {
                log.debug("A blank client secret was provided for client id: " + clientId);
            }
            return false;
        }

        boolean isValid = isClientSecretValid(appDO, clientSecretProvided);
        if (log.isDebugEnabled()) {
            if (isValid) {
                log.debug("Successfully authenticated the client with client id : " + clientId);
            } else {
                log.debug("Provided client : " + clientId +
                        " and client secret do not match with the issued credentials, or the secret is expired.");
            }
        }
        return isValid;
    }

    /**
     * Checks whether the provided client secret matches an active (non-expired) secret of the application.
     *
     * @param appDO                The application.
     * @param clientSecretProvided The client secret provided at authentication.
     * @return true if the provided secret matches a secret of the application that has not expired.
     * @throws IdentityOAuth2Exception If an error occurs while processing the provided secret.
     */
    private static boolean isClientSecretValid(OAuthAppDO appDO, String clientSecretProvided)
            throws IdentityOAuth2Exception {

        String secretToCompare = clientSecretProvided;
        if (!isClientSecretHashingDisabled()) {
            secretToCompare = getClientSecretPersistenceProcessor().getProcessedClientSecret(clientSecretProvided);
        }

        if (StringUtils.equals(appDO.getOauthConsumerSecret(), secretToCompare)) {
            return !isExpiryTimeInPast(appDO.getOauthConsumerSecretExpiryTime());
        }

        if (CollectionUtils.isNotEmpty(appDO.getAdditionalOauthConsumerSecrets())) {
            for (OAuthConsumerSecretExpiryDO additionalSecret : appDO.getAdditionalOauthConsumerSecrets()) {
                if (StringUtils.equals(additionalSecret.getSecretValue(), secretToCompare)) {
                    return !isExpiryTimeInPast(additionalSecret.getExpiryTime());
                }
            }
        }

        return false;
    }

    private static boolean isTenantActive(String tenantDomain) throws IdentityOAuth2Exception {
        try {
            TenantManager tenantManager = OAuthComponentServiceHolder.getInstance()
                    .getRealmService().getTenantManager();
            int tenantId = tenantManager.getTenantId(tenantDomain);
            return tenantManager.isTenantActive(tenantId);
        } catch (UserStoreException e) {
            String error = "Error in obtaining tenant ID from tenant domain : " + tenantDomain;
            throw new IdentityOAuth2Exception(error, e);
        }
    }

    public static TokenPersistenceProcessor getPersistenceProcessor() {

        TokenPersistenceProcessor persistenceProcessor;
        try {
            persistenceProcessor = OAuthServerConfiguration.getInstance().getPersistenceProcessor();
        } catch (IdentityOAuth2Exception e) {
            String msg = "Error retrieving TokenPersistenceProcessor configured in OAuth.TokenPersistenceProcessor " +
                    "in identity.xml. Defaulting to PlainTextPersistenceProcessor.";
            log.warn(msg);
            if (log.isDebugEnabled()) {
                log.debug(msg, e);
            }
            persistenceProcessor = new PlainTextPersistenceProcessor();
        }
        return persistenceProcessor;
    }

    public static TokenPersistenceProcessor getClientSecretPersistenceProcessor() {

        TokenPersistenceProcessor persistenceProcessor;
        try {
            persistenceProcessor = OAuthServerConfiguration.getInstance().getClientSecretPersistenceProcessor();
        } catch (IdentityOAuth2Exception e) {
            String msg = "Error retrieving TokenPersistenceProcessor configured in " +
                    "OAuth.ClientSecretPersistenceProcessor in identity.xml. " +
                    "Defaulting to PlainTextPersistenceProcessor.";
            log.warn(msg);
            if (log.isDebugEnabled()) {
                log.debug(msg, e);
            }
            persistenceProcessor = getPersistenceProcessor();
        }
        return persistenceProcessor;
    }

    /**
     * Check whether hashing oauth keys (consumer secret, access token, refresh token and authorization code)
     * configuration is disabled or not in identity.xml file.
     *
     * <p>For client-secret-specific hashing decisions use {@link #isClientSecretHashingDisabled()} instead,
     * as it also honours the newer {@code EnableClientSecretHashOnly} configuration.
     *
     * @return Whether hash feature is disabled or not.
     */
    public static boolean isHashDisabled() {

        boolean isHashEnabled = OAuthServerConfiguration.getInstance().isClientSecretHashEnabled();
        return !isHashEnabled;

    }

    /**
     * Check whether the given expiry time is already in the past, allowing for the configured timestamp skew.
     *
     * @param expiryTime Expiry timestamp since epoch in milliseconds. Null denotes never expiring.
     * @return true if the expiry time is in the past, false otherwise.
     */
    public static boolean isExpiryTimeInPast(Long expiryTime) {

        if (expiryTime == null) {
            // Never expires
            return false;
        }
        Instant nowUtc = Instant.now();
        long timeStampSkewInSeconds = OAuthServerConfiguration.getInstance().getTimeStampSkewInSeconds();
        Instant expiryInstantWithSkew = Instant.ofEpochMilli(expiryTime).plusSeconds(timeStampSkewInSeconds);
        return expiryInstantWithSkew.isBefore(nowUtc);
    }

     /**
     * Get the allowed client secret count.
     *
     * @return client secret count.
     */
    public static int getMaxClientSecretCount() {

        return OAuthServerConfiguration.getInstance().getMaxClientSecretCount();
    }

    /**
     * Check whether hashing oauth keys (consumer secret, access token, refresh token and authorization code)
     * configuration is enabled or not in identity.xml file.
     *
     * <p>For client-secret-specific hashing decisions use {@link #isClientSecretHashingEnabled()} instead,
     * as it also honours the newer {@code EnableClientSecretHashOnly} configuration.
     *
     * @return Whether hash feature is enable or not.
     */
    public static boolean isHashEnabled() {

        boolean isHashEnabled = OAuthServerConfiguration.getInstance().isClientSecretHashEnabled();
        return isHashEnabled;
    }

    /**
     * Check whether client secret hashing is effectively enabled — i.e., either the legacy
     * {@code EnableClientSecretHash} flag (which hashes client secret, access token, refresh token and auth code)
     * OR the newer {@code EnableClientSecretHashOnly} flag (which hashes ONLY the client secret) is turned on.
     *
     * <p>Use this for any client-secret-hashing decision. For token / auth-code decisions,
     * keep using {@link #isHashEnabled()} / {@link #isHashDisabled()}.
     *
     * @return Whether client secret hashing is enabled.
     */
    public static boolean isClientSecretHashingEnabled() {

        return isHashEnabled() || OAuthServerConfiguration.getInstance().isClientSecretHashOnlyEnabled();
    }

    /**
     * Check whether client secret hashing is disabled.
     *
     * @return Whether client secret hashing is disabled.
     * @see #isClientSecretHashingEnabled()
     */
    public static boolean isClientSecretHashingDisabled() {

        return !isClientSecretHashingEnabled();
    }

    /**
     * @param clientId             Consumer Key/Id
     * @param clientSecretProvided Consumer Secret issued during the time of registration
     * @return Username of the user which own client id and client secret if authentication is
     * successful. Empty string otherwise.
     * @throws IdentityOAuthAdminException Error when looking up the credentials from the database
     * @deprecated Authenticate the OAuth consumer and return the username of user which own the provided client id
     * and client secret.
     */
    @Deprecated
    public static String getAuthenticatedUsername(String clientId, String clientSecretProvided)
            throws IdentityOAuthAdminException, IdentityOAuth2Exception, InvalidOAuthClientException {

        boolean cacheHit = false;
        String username = null;
        boolean isUsernameCaseSensitive = IdentityUtil.isUserStoreInUsernameCaseSensitive(username);

        if (OAuth2Util.authenticateClient(clientId, clientSecretProvided)) {

            CacheEntry cacheResult =
                    OAuthCache.getInstance().getValueFromCache(new OAuthCacheKey(clientId + ":" + username));
            if (cacheResult != null && cacheResult instanceof ClientCredentialDO) {
                // Ugh. This is fugly. Have to have a generic way of caching a key:value pair
                username = ((ClientCredentialDO) cacheResult).getClientSecret();
                cacheHit = true;
                if (log.isDebugEnabled()) {
                    log.debug("Username was available in the cache : " + username);
                }
            }

            if (username == null) {
                // Cache miss
                OAuthConsumerDAO oAuthConsumerDAO = new OAuthConsumerDAO();
                username = oAuthConsumerDAO.getAuthenticatedUsername(clientId, clientSecretProvided);
                if (log.isDebugEnabled()) {
                    log.debug("Username fetch from the database");
                }
            }

            if (username != null && !cacheHit) {
                /*
                  Using the same ClientCredentialDO to host username. Semantically wrong since ClientCredentialDo
                  accept a client secret and we're storing a username in the secret variable. Do we have to make our
                  own cache key and cache entry class every time we need to put something to it? Ideal solution is
                  to have a generalized way of caching a key:value pair
                 */
                if (isUsernameCaseSensitive) {
                    OAuthCache.getInstance()
                            .addToCacheOnRead(new OAuthCacheKey(clientId + ":" + username),
                                    new ClientCredentialDO(username));
                } else {
                    OAuthCache.getInstance().addToCacheOnRead(
                            new OAuthCacheKey(clientId + ":" + username.toLowerCase()),
                            new ClientCredentialDO(username));
                }
                if (log.isDebugEnabled()) {
                    log.debug("Caching username : " + username);
                }

            }
        }
        return username;
    }

    /**
     * Build the cache key string when storing Authz Code info in cache
     *
     * @param clientId  Client Id representing the client
     * @param authzCode Authorization Code issued to the client
     * @return concatenated <code>String</code> of clientId:authzCode
     */
    public static String buildCacheKeyStringForAuthzCode(String clientId, String authzCode) {

        return clientId + ":" + authzCode;
    }

    /**
     * Build the cache key string when storing token info in cache
     *
     * @param clientId
     * @param scope
     * @param authorizedUser
     * @return
     * @deprecated To make the cache key completely unique the authenticated IDP should also be introduced.
     * Use {@link #buildCacheKeyStringForTokenWithUserId(String, String, String, String, String)} instead.
     */
    @Deprecated
    public static String buildCacheKeyStringForToken(String clientId, String scope, String authorizedUser) {


        AuthenticatedUser authenticatedUser = OAuth2Util.getUserFromUserName(authorizedUser);
        try {
            return clientId + ":" + authenticatedUser.getUserId() + ":" + scope;
        } catch (UserIdNotFoundException e) {
            if (log.isDebugEnabled()) {
                log.debug("Cache could not be built for user: " + authorizedUser, e);
            }
        }
        return null;
    }

    /**
     * Build the cache key string when storing token info in cache.
     *
     * @param clientId         ClientId of the App.
     * @param scope            Scopes used.
     * @param authorizedUser   Authorised user.
     * @param authenticatedIDP Authenticated IdP.
     * @return Cache key string combining the input parameters.
     * @deprecated use {@link #buildCacheKeyStringForTokenWithUserId(String, String, String, String, String)} instead.
     */
    @Deprecated
    public static String buildCacheKeyStringForToken(String clientId, String scope, String authorizedUser,
                                                     String authenticatedIDP) {

        AuthenticatedUser authenticatedUser = OAuth2Util.getUserFromUserName(authorizedUser);
        try {
            return clientId + ":" + authenticatedUser.getUserId() + ":" + scope + ":" + authenticatedIDP;
        } catch (UserIdNotFoundException e) {
            log.error("Cache could not be built for user: " + authorizedUser, e);
        }
        return null;
    }

    /**
     * Build the cache key string when storing token info in cache.
     * Use {@link #buildCacheKeyStringForTokenWithUserId(String, String, String, String, String)} instead.
     *
     * @param clientId              ClientId of the App.
     * @param scope                 Scopes used.
     * @param authorizedUser        Authorised user.
     * @param authenticatedIDP      Authenticated IdP.
     * @param tokenBindingReference Token binding reference.
     * @return Cache key string combining the input parameters.
     */
    @Deprecated
    public static String buildCacheKeyStringForToken(String clientId, String scope, String authorizedUser,
                                                     String authenticatedIDP, String tokenBindingReference) {

        AuthenticatedUser authenticatedUser = OAuth2Util.getUserFromUserName(authorizedUser);
        try {
            return clientId + ":" + authenticatedUser.getUserId() + ":" + scope + ":" + authenticatedIDP + ":"
                    + tokenBindingReference;
        } catch (UserIdNotFoundException e) {
            log.error("Cache could not be built for user: " + authorizedUser, e);
        }
        return null;
    }

    /**
     * Build the cache key string when storing token info of the given user type in cache.
     *
     * @param clientId              ClientId of the App.
     * @param scope                 Scopes used.
     * @param authorizedUser        Authorised user.
     * @param authenticatedIDP      Authenticated IdP.
     * @param tokenBindingReference Token binding reference.
     * @param userType              User type of the token. If it is not one of {@link #getTokenUserTypes()}, it is not
     *                              added to the key.
     * @return Cache key string combining the input parameters.
     * @deprecated use {@link #buildCacheKeyStringForTokenWithUserIdOrgId(String, String, String, String, String,
     * String, String)} instead.
     */
    @Deprecated
    public static String buildCacheKeyStringForToken(String clientId, String scope, String authorizedUser,
                                                     String authenticatedIDP, String tokenBindingReference,
                                                     String userType) {

        return buildUserTypeAwareCacheKeyString(buildCacheKeyStringForToken(clientId, scope, authorizedUser,
                authenticatedIDP, tokenBindingReference), userType);
    }

    /**
     * Build the cache key string when storing token info of the given user type in cache, for the tokens cached
     * against the client, scope, user and authenticated IdP.
     *
     * @param clientId         ClientId of the App.
     * @param scope            Scopes used.
     * @param authorizedUser   Authorised user.
     * @param authenticatedIDP Authenticated IdP.
     * @param userType         User type of the token. If it is not one of {@link #getTokenUserTypes()}, it is not
     *                         added to the key.
     * @return Cache key string combining the input parameters.
     * @deprecated use {@link #buildCacheKeyStringForTokenWithUserIdAndUserType(String, String, String, String,
     * String)} instead.
     */
    @Deprecated
    public static String buildCacheKeyStringForTokenWithUserType(String clientId, String scope, String authorizedUser,
                                                                 String authenticatedIDP, String userType) {

        return buildUserTypeAwareCacheKeyString(buildCacheKeyStringForToken(clientId, scope, authorizedUser,
                authenticatedIDP), userType);
    }

    /**
     * Build the cache key string when storing token info of the given user type in cache, for the tokens cached
     * against the client, scope and user.
     *
     * @param clientId       ClientId of the App.
     * @param scope          Scopes used.
     * @param authorizedUser Authorised user.
     * @param userType       User type of the token. If it is not one of {@link #getTokenUserTypes()}, it is not
     *                       added to the key.
     * @return Cache key string combining the input parameters.
     * @deprecated use {@link #buildCacheKeyStringForTokenWithUserIdAndUserType(String, String, String, String)}
     * instead.
     */
    @Deprecated
    public static String buildCacheKeyStringForTokenWithUserType(String clientId, String scope, String authorizedUser,
                                                                 String userType) {

        return buildUserTypeAwareCacheKeyString(buildCacheKeyStringForToken(clientId, scope, authorizedUser), userType);
    }

    /**
     * Append the user type to a token cache key string, if it is one of {@link #getTokenUserTypes()}. Otherwise, the
     * key is returned as it is. The key without the user type is always cleared along with the keys of the user types,
     * hence the tokens of a user type which is not known are cleared as well.
     *
     * @param cacheKeyString Token cache key string.
     * @param userType       User type of the token.
     * @return Cache key string for the given user type.
     */
    private static String buildUserTypeAwareCacheKeyString(String cacheKeyString, String userType) {

        if (cacheKeyString == null || !getTokenUserTypes().contains(userType)) {
            return cacheKeyString;
        }
        return cacheKeyString + ":" + userType;
    }

    /**
     * Build the cache key string when storing token info in cache.
     *
     * @param clientId              ClientId of the App.
     * @param scope                 Scopes used.
     * @param authorizedUserId      Authorised user.
     * @param authenticatedIDP      Authenticated IdP.
     * @param tokenBindingReference Token binding reference.
     * @return Cache key string combining the input parameters.
     */
    @Deprecated
    public static String buildCacheKeyStringForTokenWithUserId(String clientId, String scope, String authorizedUserId,
                                                               String authenticatedIDP, String tokenBindingReference) {

        String oauthCacheKey =
                clientId + ":" + authorizedUserId + ":" + scope + ":" + authenticatedIDP + ":" + tokenBindingReference;
        if (log.isDebugEnabled()) {
            log.debug(String.format("Building cache key: %s to access OAuthCache.", oauthCacheKey));
        }
        return oauthCacheKey;
    }

    /**
     * Build the cache key string when storing token info in cache.
     *
     * @param clientId              ClientId of the App.
     * @param scope                 Scopes used.
     * @param authorizedUserId      Authorised user.
     * @param authenticatedIDP      Authenticated IdP.
     * @param tokenBindingReference Token binding reference.
     * @return Cache key string combining the input parameters.
     */
    public static String buildCacheKeyStringForTokenWithUserIdOrgId(String clientId, String scope,
                                                                    String authorizedUserId, String authenticatedIDP,
                                                                    String tokenBindingReference,
                                                                    String authorizedOrganization) {

        String oauthCacheKey =
                clientId + ":" + authorizedUserId + ":" + scope + ":" + authenticatedIDP + ":" + tokenBindingReference +
                        ":" + authorizedOrganization;
        if (log.isDebugEnabled()) {
            log.debug(String.format("Building cache key: %s to access OAuthCache.", oauthCacheKey));
        }
        return oauthCacheKey;
    }

    /**
     * Build the cache key string when storing token info of the given user type in cache. A user can hold an active
     * token of each user type (for example APPLICATION and APPLICATION_USER) for the same client, scope and user,
     * hence the tokens are cached against separate keys.
     *
     * @param clientId               ClientId of the App.
     * @param scope                  Scopes used.
     * @param authorizedUserId       Authorised user.
     * @param authenticatedIDP       Authenticated IdP.
     * @param tokenBindingReference  Token binding reference.
     * @param authorizedOrganization Authorized organization.
     * @param userType               User type of the token. If it is not one of {@link #getTokenUserTypes()}, it is
     *                               not added to the key.
     * @return Cache key string combining the input parameters.
     */
    public static String buildCacheKeyStringForTokenWithUserIdOrgId(String clientId, String scope,
                                                                    String authorizedUserId, String authenticatedIDP,
                                                                    String tokenBindingReference,
                                                                    String authorizedOrganization, String userType) {

        String cacheKeyString = buildCacheKeyStringForTokenWithUserIdOrgId(clientId, scope, authorizedUserId,
                authenticatedIDP, tokenBindingReference, authorizedOrganization);
        return buildUserTypeAwareCacheKeyString(cacheKeyString, userType);
    }

    /**
     * Build the cache key string when storing token info of the given user type in cache, for the tokens cached
     * against the client, scope, user and authenticated IdP.
     *
     * @param clientId         ClientId of the App.
     * @param scope            Scopes used.
     * @param authorizedUserId Authorised user.
     * @param authenticatedIDP Authenticated IdP.
     * @param userType         User type of the token. If it is not one of {@link #getTokenUserTypes()}, it is not
     *                         added to the key.
     * @return Cache key string combining the input parameters.
     */
    public static String buildCacheKeyStringForTokenWithUserIdAndUserType(String clientId, String scope,
                                                                          String authorizedUserId,
                                                                          String authenticatedIDP, String userType) {

        String cacheKeyString = buildCacheKeyStringForTokenWithUserId(clientId, scope, authorizedUserId,
                authenticatedIDP);
        return buildUserTypeAwareCacheKeyString(cacheKeyString, userType);
    }

    /**
     * Build the cache key string when storing token info of the given user type in cache, for the tokens cached
     * against the client, scope and user.
     *
     * @param clientId         ClientId of the App.
     * @param scope            Scopes used.
     * @param authorizedUserId Authorised user.
     * @param userType         User type of the token. If it is not one of {@link #getTokenUserTypes()}, it is not
     *                         added to the key.
     * @return Cache key string combining the input parameters.
     */
    public static String buildCacheKeyStringForTokenWithUserIdAndUserType(String clientId, String scope,
                                                                          String authorizedUserId, String userType) {

        String cacheKeyString = clientId + ":" + authorizedUserId + ":" + scope;
        return buildUserTypeAwareCacheKeyString(cacheKeyString, userType);
    }

    /**
     * Get the user types of the tokens issued by the grant handlers, and the configured user types. The user types
     * issued by the product, APPLICATION and APPLICATION_USER, are always included.
     *
     * @return Token user types.
     */
    public static Set<String> getTokenUserTypes() {

        return OAuthServerConfiguration.getInstance().getTokenUserTypes();
    }

    /**
     * Build the cache key string when storing token info in cache.
     *
     * @param clientId         ClientId of the App.
     * @param scope            Scopes used.
     * @param authorizedUserId Authorised user.
     * @param authenticatedIDP Authenticated IdP.
     * @return Cache key string combining the input parameters.
     */
    public static String buildCacheKeyStringForTokenWithUserId(String clientId, String scope, String authorizedUserId,
                                                               String authenticatedIDP) {

        return clientId + ":" + authorizedUserId + ":" + scope + ":" + authenticatedIDP;
    }

    @SuppressFBWarnings("WEAK_MESSAGE_DIGEST_MD5")
    public static String getTokenBindingReference(String tokenBindingValue) {

        if (StringUtils.isBlank(tokenBindingValue)) {
            return null;
        }
        return DigestUtils.md5Hex(tokenBindingValue);
    }

    /**
     * Get token binding reference string from OAuthTokenReqMessageContext.
     * Returns NONE if token binding is not enabled or token binding reference is not available.
     *
     * @param tokReqMsgCtx OAuthTokenReqMessageContext.
     * @return token binding reference.
     */
    public static String getTokenBindingReferenceString(OAuthTokenReqMessageContext tokReqMsgCtx) {

        if (tokReqMsgCtx.getTokenBinding() == null) {
            if (log.isDebugEnabled()) {
                log.debug("Token binding data is null.");
            }
            return NONE;
        }
        if (StringUtils.isBlank(tokReqMsgCtx.getTokenBinding().getBindingReference())) {
            return NONE;
        }
        return tokReqMsgCtx.getTokenBinding().getBindingReference();
    }

    public static AccessTokenDO validateAccessTokenDO(AccessTokenDO accessTokenDO) {

        long validityPeriodMillis = accessTokenDO.getValidityPeriodInMillis();
        long issuedTime = accessTokenDO.getIssuedTime().getTime();

        //check the validity of cached OAuth2AccessToken Response
        long accessTokenValidityMillis = getTimeToExpire(issuedTime, validityPeriodMillis);

        if (accessTokenValidityMillis > 1000) {
            long refreshValidityPeriodMillis = OAuthServerConfiguration.getInstance()
                    .getRefreshTokenValidityPeriodInSeconds() * 1000;
            long refreshTokenValidityMillis = getTimeToExpire(issuedTime, refreshValidityPeriodMillis);
            if (refreshTokenValidityMillis > 1000) {
                //Set new validity period to response object
                accessTokenDO.setValidityPeriodInMillis(accessTokenValidityMillis);
                accessTokenDO.setRefreshTokenValidityPeriodInMillis(refreshTokenValidityMillis);
                //Set issued time period to response object
                accessTokenDO.setIssuedTime(new Timestamp(issuedTime));
                return accessTokenDO;
            }
        }
        //returns null if cached OAuth2AccessToken response object is expired
        return null;
    }

    public static boolean checkAccessTokenPartitioningEnabled() {

        return OAuthServerConfiguration.getInstance().isAccessTokenPartitioningEnabled();
    }

    public static boolean checkUserNameAssertionEnabled() {

        return OAuthServerConfiguration.getInstance().isUserNameAssertionEnabled();
    }

    public static String getAccessTokenPartitioningDomains() {

        return OAuthServerConfiguration.getInstance().getAccessTokenPartitioningDomains();
    }

    public static Map<String, String> getAvailableUserStoreDomainMappings() throws
            IdentityOAuth2Exception {
        // TreeMap is used to ignore the case sensitivity of key. Because when user logged in, the case of the
        // username is ignored.
        Map<String, String> userStoreDomainMap = new TreeMap<String, String>(String.CASE_INSENSITIVE_ORDER);
        String domainsStr = getAccessTokenPartitioningDomains();
        if (domainsStr != null) {
            String[] userStoreDomainsArr = domainsStr.split(",");
            for (String userStoreDomains : userStoreDomainsArr) {
                String[] mapping = userStoreDomains.trim().split(":"); //A:foo.com , B:bar.com
                if (mapping.length < 2) {
                    throw new IdentityOAuth2Exception("Domain mapping has not defined correctly");
                }
                userStoreDomainMap.put(mapping[1].trim(), mapping[0].trim()); //key=domain & value=mapping
            }
        }
        return userStoreDomainMap;
    }

    /**
     * Returns the mapped user store if a mapping is defined for this user store in AccessTokenPartitioningDomains
     * element in identity.xml, or the original userstore domain if the mapping is not available.
     *
     * @param userStoreDomain
     * @return
     * @throws IdentityOAuth2Exception
     */
    public static String getMappedUserStoreDomain(String userStoreDomain) throws IdentityOAuth2Exception {

        String mappedUserStoreDomain = userStoreDomain;

        Map<String, String> availableDomainMappings = OAuth2Util.getAvailableUserStoreDomainMappings();
        if (userStoreDomain != null && availableDomainMappings.containsKey(userStoreDomain)) {
            mappedUserStoreDomain = availableDomainMappings.get(userStoreDomain);
        }

        return mappedUserStoreDomain;
    }

    /**
     * Returns the updated table name using user store domain if a mapping is defined for this users store in
     * AccessTokenPartitioningDomains element in identity.xml,
     * or the original table name if the mapping is not available.
     * <p>
     * Updated table name derived by appending a underscore and mapped user store domain name to the origin table name.
     *
     * @param userStoreDomain
     * @return
     * @throws IdentityOAuth2Exception
     */
    public static String getPartitionedTableByUserStore(String tableName, String userStoreDomain)
            throws IdentityOAuth2Exception {

        if (StringUtils.isNotBlank(tableName) && StringUtils.isNotBlank(userStoreDomain) &&
                !IdentityUtil.getPrimaryDomainName().equalsIgnoreCase(userStoreDomain)) {
            String mappedUserStoreDomain = OAuth2Util.getMappedUserStoreDomain(userStoreDomain);
            tableName = tableName + "_" + mappedUserStoreDomain;
        }

        return tableName;
    }

    /**
     * Returns the updated sql using user store domain if access token partitioning enabled & username assertion enabled
     * or the original sql otherwise.
     * <p>
     * Updated sql derived by replacing original table names IDN_OAUTH2_ACCESS_TOKEN & IDN_OAUTH2_ACCESS_TOKEN_SCOPE
     * with the updated table names which derived using {@code getPartitionedTableByUserStore()} method.
     *
     * @param sql
     * @param userStoreDomain
     * @return
     * @throws IdentityOAuth2Exception
     */
    public static String getTokenPartitionedSqlByUserStore(String sql, String userStoreDomain)
            throws IdentityOAuth2Exception {

        String partitionedSql = sql;

        if (OAuth2Util.checkAccessTokenPartitioningEnabled() && OAuth2Util.checkUserNameAssertionEnabled()) {

            String partitionedAccessTokenTable = OAuth2Util.getPartitionedTableByUserStore(OAuthConstants.
                    ACCESS_TOKEN_STORE_TABLE, userStoreDomain);

            String accessTokenScopeTable = "IDN_OAUTH2_ACCESS_TOKEN_SCOPE";
            String partitionedAccessTokenScopeTable = OAuth2Util.getPartitionedTableByUserStore(accessTokenScopeTable,
                    userStoreDomain);

            if (log.isDebugEnabled()) {
                log.debug("PartitionedAccessTokenTable: " + partitionedAccessTokenTable +
                        " & PartitionedAccessTokenScopeTable: " + partitionedAccessTokenScopeTable +
                        " for user store domain: " + userStoreDomain);
            }

            String wordBoundaryRegex = "\\b";
            partitionedSql = sql.replaceAll(wordBoundaryRegex + OAuthConstants.ACCESS_TOKEN_STORE_TABLE
                    + wordBoundaryRegex, partitionedAccessTokenTable);
            partitionedSql = partitionedSql.replaceAll(wordBoundaryRegex + accessTokenScopeTable + wordBoundaryRegex,
                    partitionedAccessTokenScopeTable);
            partitionedSql = partitionedSql.replaceAll(
                    wordBoundaryRegex + OAuthConstants.ACCESS_TOKEN_STORE_ATTRIBUTES_TABLE + wordBoundaryRegex,
                    partitionedAccessTokenTable);
            if (log.isDebugEnabled()) {
                log.debug("Original SQL: " + sql);
                log.debug("Partitioned SQL: " + partitionedSql);
            }
        }

        return partitionedSql;
    }

    /**
     * Returns the updated sql using username.
     * <p>
     * If the username contains the domain separator, updated sql derived using
     * {@code getTokenPartitionedSqlByUserStore()} method. Returns the original sql otherwise.
     *
     * @param sql
     * @param username
     * @return
     * @throws IdentityOAuth2Exception
     */
    public static String getTokenPartitionedSqlByUserId(String sql, String username) throws IdentityOAuth2Exception {

        String partitionedSql = sql;

        if (OAuth2Util.checkAccessTokenPartitioningEnabled() && OAuth2Util.checkUserNameAssertionEnabled()) {
            if (log.isDebugEnabled()) {
                log.debug("Calculating partitioned sql for username: " + username);
            }

            String userStore = null;
            if (username != null) {
                String[] strArr = username.split(UserCoreConstants.DOMAIN_SEPARATOR);
                if (strArr != null && strArr.length > 1) {
                    userStore = strArr[0];
                }
            }

            partitionedSql = OAuth2Util.getTokenPartitionedSqlByUserStore(sql, userStore);
        }

        return partitionedSql;
    }

    /**
     * Returns the updated sql using token.
     * <p>
     * If the token contains the username appended, updated sql derived using
     * {@code getTokenPartitionedSqlByUserId()} method. Returns the original sql otherwise.
     *
     * @param sql
     * @param token
     * @return
     * @throws IdentityOAuth2Exception
     */
    public static String getTokenPartitionedSqlByToken(String sql, String token) throws IdentityOAuth2Exception {

        String partitionedSql = sql;

        if (OAuth2Util.checkAccessTokenPartitioningEnabled() && OAuth2Util.checkUserNameAssertionEnabled()) {
            if (log.isDebugEnabled()) {
                if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                    log.debug("Calculating partitioned sql for token: " + token);
                } else {
                    // Avoid logging token since its a sensitive information.
                    log.debug("Calculating partitioned sql for token");
                }
            }

            String userId = OAuth2Util.getUserIdFromAccessToken(token); //i.e: 'foo.com/admin' or 'admin'
            partitionedSql = OAuth2Util.getTokenPartitionedSqlByUserId(sql, userId);
        }

        return partitionedSql;
    }

    public static String getUserStoreDomainFromUserId(String userId)
            throws IdentityOAuth2Exception {

        String userStoreDomain = null;

        if (userId != null) {
            String[] strArr = userId.split(UserCoreConstants.DOMAIN_SEPARATOR);
            if (strArr != null && strArr.length > 1) {
                userStoreDomain = getMappedUserStoreDomain(strArr[0]);
            }
        }
        return userStoreDomain;
    }

    public static String getUserStoreDomainFromAccessToken(String apiKey)
            throws IdentityOAuth2Exception {

        String userStoreDomain = null;
        String userId;
        String decodedKey = new String(Base64.decodeBase64(apiKey.getBytes(Charsets.UTF_8)), Charsets.UTF_8);
        String[] tmpArr = decodedKey.split(":");
        if (tmpArr != null) {
            userId = tmpArr[1];
            if (userId != null) {
                userStoreDomain = getUserStoreDomainFromUserId(userId);
            }
        }
        return userStoreDomain;
    }

    @Deprecated
    public static String getAccessTokenStoreTableFromUserId(String userId)
            throws IdentityOAuth2Exception {

        String accessTokenStoreTable = OAuthConstants.ACCESS_TOKEN_STORE_TABLE;
        String userStore;
        if (userId != null) {
            String[] strArr = userId.split(UserCoreConstants.DOMAIN_SEPARATOR);
            if (strArr.length > 1) {
                userStore = strArr[0];
                accessTokenStoreTable =
                        OAuth2Util.getPartitionedTableByUserStore(OAuthConstants.ACCESS_TOKEN_STORE_TABLE, userStore);
            }
        }
        return accessTokenStoreTable;
    }

    @Deprecated
    public static String getAccessTokenStoreTableFromAccessToken(String apiKey)
            throws IdentityOAuth2Exception {

        String userId = getUserIdFromAccessToken(apiKey); //i.e: 'foo.com/admin' or 'admin'
        return OAuth2Util.getAccessTokenStoreTableFromUserId(userId);
    }

    public static String getUserIdFromAccessToken(String apiKey) {

        String userId = null;
        String decodedKey = new String(Base64.decodeBase64(apiKey.getBytes(Charsets.UTF_8)), Charsets.UTF_8);
        String[] tmpArr = decodedKey.split(":");
        if (tmpArr != null && tmpArr.length > 1) {
            userId = tmpArr[1];
        }
        return userId;
    }

    /**
     * Get token expire time in milliseconds.
     *
     * @param accessTokenDO Access token data object.
     * @return expire time in milliseconds.
     * @deprecated Instead use {@link #getTokenExpireTimeMillis(AccessTokenDO, boolean)}.
     */
    @Deprecated
    public static long getTokenExpireTimeMillis(AccessTokenDO accessTokenDO) {

        return getTokenExpireTimeMillis(accessTokenDO, true);
    }

    /**
     * Get token expire time in milliseconds.
     *
     * @param accessTokenDO Access token data object.
     * @param considerSkew  Consider time stamp skew when calculating expire time.
     * @return expire time in milliseconds.
     */
    public static long getTokenExpireTimeMillis(AccessTokenDO accessTokenDO, boolean considerSkew) {

        if (accessTokenDO == null) {
            throw new IllegalArgumentException("accessTokenDO is " + "\'NULL\'");
        }

        long accessTokenValidity = getAccessTokenExpireMillis(accessTokenDO, considerSkew);
        long refreshTokenValidity = getRefreshTokenExpireTimeMillis(accessTokenDO);

        if (accessTokenValidity > 1000 && (refreshTokenValidity > 1000 || refreshTokenValidity < 0)) {
            return accessTokenValidity;
        }
        return 0;
    }

    public static long getRefreshTokenExpireTimeMillis(AccessTokenDO accessTokenDO) {

        if (accessTokenDO == null) {
            throw new IllegalArgumentException("accessTokenDO is " + "\'NULL\'");
        }

        long refreshTokenValidityPeriodMillis = accessTokenDO.getRefreshTokenValidityPeriodInMillis();

        if (refreshTokenValidityPeriodMillis < 0) {
            if (log.isDebugEnabled()) {
                log.debug("Refresh Token has infinite lifetime");
            }
            return -1;
        }

        long refreshTokenIssuedTime = accessTokenDO.getRefreshTokenIssuedTime().getTime();
        long refreshTokenValidity = getTimeToExpire(refreshTokenIssuedTime, refreshTokenValidityPeriodMillis);
        if (refreshTokenValidity > 1000) {
            return refreshTokenValidity;
        }
        return 0;
    }

    /**
     * Get access token expire time in milliseconds.
     *
     * @param accessTokenDO Access token data object.
     * @return expire time in milliseconds.
     * @deprecated {@link #getAccessTokenExpireMillis(AccessTokenDO, boolean)}.
     */
    @Deprecated
    public static long getAccessTokenExpireMillis(AccessTokenDO accessTokenDO) {

        return getAccessTokenExpireMillis(accessTokenDO, true);
    }

    /**
     * Get access token expire time in milliseconds.
     *
     * @param accessTokenDO Access token data object.
     * @param considerSkew  Consider time stamp skew when calculating expire time.
     * @return expire time in milliseconds.
     */
    public static long getAccessTokenExpireMillis(AccessTokenDO accessTokenDO, boolean considerSkew) {

        if (accessTokenDO == null) {
            throw new IllegalArgumentException("accessTokenDO is " + "\'NULL\'");
        }
        long validityPeriodMillis = accessTokenDO.getValidityPeriodInMillis();

        if (validityPeriodMillis < 0) {
            if (log.isDebugEnabled()) {
                if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                    log.debug("Access Token(hashed) : " + DigestUtils.sha256Hex(accessTokenDO.getAccessToken()) +
                            " has infinite lifetime");
                } else {
                    log.debug("Access Token has infinite lifetime");
                }
            }
            return -1;
        }

        long issuedTime = accessTokenDO.getIssuedTime().getTime();
        long validityMillis = getTimeToExpire(issuedTime, validityPeriodMillis, considerSkew);
        if (validityMillis > 1000) {
            return validityMillis;
        } else {
            return 0;
        }
    }

    @Deprecated
    public static long calculateValidityInMillis(long issuedTimeInMillis, long validityPeriodMillis) {

        return getTimeToExpire(issuedTimeInMillis, validityPeriodMillis);
    }

    /**
     * Util method to calculate the validity period after applying skew corrections.
     *
     * @param issuedTimeInMillis
     * @param validityPeriodMillis
     * @return skew corrected validity period in milliseconds
     * @deprecated use {@link #getTimeToExpire(long, long, boolean)}.
     */
    @Deprecated
    public static long getTimeToExpire(long issuedTimeInMillis, long validityPeriodMillis) {

        return getTimeToExpire(issuedTimeInMillis, validityPeriodMillis, true);
    }

    /**
     * Util method to calculate the validity period.
     *
     * @param issuedTimeInMillis   Issued time in milliseconds.
     * @param validityPeriodMillis Validity period in milliseconds.
     * @param considerSkew         Consider timestamp skew when calculating exipry time.
     * @return skew corrected validity period in milliseconds.
     */
    public static long getTimeToExpire(long issuedTimeInMillis, long validityPeriodMillis, boolean considerSkew) {

        if (considerSkew) {
            return issuedTimeInMillis + validityPeriodMillis - (System.currentTimeMillis() - timestampSkew);
        }
        return issuedTimeInMillis + validityPeriodMillis - (System.currentTimeMillis());
    }

    public static int getTenantId(String tenantDomain) throws IdentityOAuth2Exception {

        RealmService realmService = OAuthComponentServiceHolder.getInstance().getRealmService();
        try {
            return realmService.getTenantManager().getTenantId(tenantDomain);
        } catch (UserStoreException e) {
            String error = "Error in obtaining tenant ID from tenant domain : " + tenantDomain;
            throw new IdentityOAuth2Exception(error, e);
        }
    }

    public static String getTenantDomain(int tenantId) throws IdentityOAuth2Exception {

        RealmService realmService = OAuthComponentServiceHolder.getInstance().getRealmService();
        try {
            return realmService.getTenantManager().getDomain(tenantId);
        } catch (UserStoreException e) {
            String error = "Error in obtaining tenant domain from tenant ID : " + tenantId;
            throw new IdentityOAuth2Exception(error, e);
        }
    }

    public static int getTenantIdFromUserName(String username) throws IdentityOAuth2Exception {

        String domainName = MultitenantUtils.getTenantDomain(username);
        return getTenantId(domainName);
    }

    @SuppressFBWarnings("WEAK_MESSAGE_DIGEST_MD5")
    public static String hashScopes(String[] scope) {

        return DigestUtils.md5Hex(OAuth2Util.buildScopeString(scope));
    }

    @SuppressFBWarnings("WEAK_MESSAGE_DIGEST_MD5")
    public static String hashScopes(String scope) {

        if (scope != null) {
            //first converted to an array to sort the scopes
            return DigestUtils.md5Hex(OAuth2Util.buildScopeString(buildScopeArray(scope)));
        } else {
            return null;
        }
    }

    public static AuthenticatedUser getUserFromUserName(String username) throws IllegalArgumentException {

        if (StringUtils.isNotBlank(username)) {
            String tenantDomain = MultitenantUtils.getTenantDomain(username);
            String tenantAwareUsername = MultitenantUtils.getTenantAwareUsername(username);
            String tenantAwareUsernameWithNoUserDomain = UserCoreUtil.removeDomainFromName(tenantAwareUsername);
            String userStoreDomain = IdentityUtil.extractDomainFromName(username).toUpperCase();
            AuthenticatedUser user = new AuthenticatedUser();
            user.setUserName(tenantAwareUsernameWithNoUserDomain);
            user.setTenantDomain(tenantDomain);
            user.setUserStoreDomain(userStoreDomain);

            return user;
        }
        throw new IllegalArgumentException("Cannot create user from empty user name");
    }

    /**
     * Builds the server base URL for use as the OIDC issuer identifier. The URL is
     * {@code https://host:port} for the super-tenant, or {@code https://host:port/t/{tenant}} for
     * other tenants.
     *
     * @param tenantDomain tenant domain for which the issuer URL is required.
     * @return absolute public base URL for the given tenant.
     * @throws IdentityOAuth2Exception if the URL cannot be constructed.
     */
    public static String buildBaseIssuerUrl(String tenantDomain) throws IdentityOAuth2Exception {

        try {
            return ServiceURLBuilder.create().setTenant(tenantDomain).build().getAbsolutePublicURL();
        } catch (URLBuilderException e) {
            throw new IdentityOAuth2Exception(
                    "Error while building base issuer URL for tenant: " + tenantDomain, e);
        }
    }

    public static String getIDTokenIssuer() {

        String issuer = OAuthServerConfiguration.getInstance().getOpenIDConnectIDTokenIssuerIdentifier();
        if (StringUtils.isBlank(issuer)) {
            issuer = OAuthURL.getOAuth2TokenEPUrl();
        }
        return issuer;
    }

    public static boolean isOrganizationValidAndActive(String organizationId) throws IdentityOAuth2Exception {

        try {
            boolean organizationExistById = OAuth2ServiceComponentHolder.getInstance().getOrganizationManager()
                    .isOrganizationExistById(organizationId);
            if (!organizationExistById) {
                return false;
            }
            Organization organization = OAuth2ServiceComponentHolder.getInstance().getOrganizationManager()
                    .getOrganization(organizationId, false, false);
            if (organization == null) {
                return false;
            }
            return OrganizationManagementConstants.OrganizationStatus.ACTIVE.name().equals(organization.getStatus());
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception(e.getMessage(), e);
        }
    }

    /**
     * OAuth URL related utility functions.
     */
    public static class OAuthURL {

        public static String getOAuth1RequestTokenUrl() {

            String oauth1RequestTokenUrl = OAuthServerConfiguration.getInstance().getOAuth1RequestTokenUrl();
            if (StringUtils.isBlank(oauth1RequestTokenUrl)) {
                oauth1RequestTokenUrl = IdentityUtil.getServerURL(OAUTH_REQUEST_TOKEN_EP_URL, true, true);
            }
            return oauth1RequestTokenUrl;
        }

        public static String getOAuth1AuthorizeUrl() {

            String oauth1AuthorizeUrl = OAuthServerConfiguration.getInstance().getOAuth1AuthorizeUrl();
            if (StringUtils.isBlank(oauth1AuthorizeUrl)) {
                oauth1AuthorizeUrl = IdentityUtil.getServerURL(OAUTH_AUTHZ_EP_URL, true, true);
            }
            return oauth1AuthorizeUrl;
        }

        public static String getOAuth1AccessTokenUrl() {

            String oauth1AccessTokenUrl = OAuthServerConfiguration.getInstance().getOAuth1AccessTokenUrl();
            if (StringUtils.isBlank(oauth1AccessTokenUrl)) {
                oauth1AccessTokenUrl = IdentityUtil.getServerURL(OAUTH_TOKEN_EP_URL, true, true);
            }
            return oauth1AccessTokenUrl;
        }

        public static String getOAuth2AuthzEPUrl() {

            return buildUrl(OAUTH2_AUTHZ_EP_URL, OAuthServerConfiguration.getInstance()::getOAuth2AuthzEPUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2AuthzEPUrlV2);
        }

        public static String getOAuth2ParEPUrl() {

            return buildUrl(OAUTH2_PAR_EP_URL, OAuthServerConfiguration.getInstance()::getOAuth2ParEPUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2ParEPUrlV2);
        }

        public static String getOAuth2TokenEPUrl() {

            return buildUrl(OAUTH2_TOKEN_EP_URL, OAuthServerConfiguration.getInstance()::getOAuth2TokenEPUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2TokenEPUrlV2);
        }

        public static String getOAuth2MTLSParEPUrl() {

            return buildUrlWithHostname(OAUTH2_PAR_EP_URL, OAuthServerConfiguration.getInstance()::getOAuth2ParEPUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2ParEPUrlV2,
                    IdentityUtil.getProperty(OAuthConstants.MTLS_HOSTNAME));
        }

        /**
         * This method is used to get token endpoint URL when mTLS is enabled.
         *
         * @return token endpoint URL when mTLS is enabled.
         */
        public static String getOAuth2MTLSTokenEPUrl() {

            return buildUrlWithHostname(OAUTH2_TOKEN_EP_URL,
                    OAuthServerConfiguration.getInstance()::getOAuth2TokenEPUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2TokenEPUrlV2,
                    IdentityUtil.getProperty(OAuthConstants.MTLS_HOSTNAME));
        }

        /**
         * This method is used to get the resolved URL for the OAuth2 Registration Endpoint.
         *
         * @param tenantDomain Tenant Domain.
         * @return String of the resolved URL for the Registration endpoint.
         * @throws URISyntaxException URI Syntax Exception.
         */
        public static String getOAuth2DCREPUrl(String tenantDomain) throws URISyntaxException {

            String oauth2TokenEPUrl =
                    buildUrl(OAUTH2_DCR_EP_URL, OAuthServerConfiguration.getInstance()::getOAuth2DCREPUrl,
                            OAuthServerConfiguration.getInstance()::getOauth2DCREPUrlV2);

            if (!IdentityTenantUtil.isTenantQualifiedUrlsEnabled() && isNotSuperTenant(tenantDomain)) {
                //Append tenant domain to path when the tenant-qualified url mode is disabled.
                oauth2TokenEPUrl = appendTenantDomainAsPathParamInLegacyMode(oauth2TokenEPUrl, tenantDomain);
            }
            return oauth2TokenEPUrl;
        }

        /**
         * This method is used to get the resolved URL for the JWKS Page.
         *
         * @param tenantDomain Tenant Domain.
         * @return String of the resolved URL for the JWKS page.
         * @throws URISyntaxException URI Syntax Exception.
         */
        public static String getOAuth2JWKSPageUrl(String tenantDomain) throws URISyntaxException {

            String auth2JWKSPageUrl = buildUrl(OAUTH2_JWKS_EP_URL,
                    OAuthServerConfiguration.getInstance()::getOAuth2JWKSPageUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2JWKSPageUrlV2);

            if (!IdentityTenantUtil.isTenantQualifiedUrlsEnabled() && isNotSuperTenant(tenantDomain)) {
                //Append tenant domain to path when the tenant-qualified url mode is disabled.
                auth2JWKSPageUrl = appendTenantDomainAsPathParamInLegacyMode(auth2JWKSPageUrl, tenantDomain);
            }
            return auth2JWKSPageUrl;
        }

        public static String getOidcWebFingerEPUrl() {

            return buildUrl(OIDC_WEB_FINGER_EP_URL, OAuthServerConfiguration.getInstance()::getOidcWebFingerEPUrl,
                    OAuthServerConfiguration.getInstance()::getOidcWebFingerEPUrlV2);
        }

        public static String getOidcDiscoveryEPUrl(String tenantDomain) throws URISyntaxException {

            String oidcDiscoveryEPUrl = buildUrl(OAUTH2_DISCOVERY_EP_URL,
                    OAuthServerConfiguration.getInstance()::getOidcDiscoveryUrl,
                    OAuthServerConfiguration.getInstance()::getOidcDiscoveryUrlV2);

            if (!IdentityTenantUtil.isTenantQualifiedUrlsEnabled() && isNotSuperTenant(tenantDomain)) {
                //Append tenant domain to path when the tenant-qualified url mode is disabled.
                oidcDiscoveryEPUrl = appendTenantDomainAsPathParamInLegacyMode(oidcDiscoveryEPUrl, tenantDomain);
            }
            return oidcDiscoveryEPUrl;
        }

        public static String getOAuth2UserInfoEPUrl() {

            return buildUrl(OAUTH2_USER_INFO_EP_URL, OAuthServerConfiguration.getInstance()::getOauth2UserInfoEPUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2UserInfoEPUrlV2);
        }

        /**
         * Get oauth2 revocation endpoint URL.
         *
         * @return Revocation Endpoint URL.
         */
        public static String getOAuth2RevocationEPUrl() {

            return buildUrl(OAUTH2_REVOKE_EP_URL, OAuthServerConfiguration.getInstance()::getOauth2RevocationEPUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2RevocationEPUrlV2);
        }

        /**
         * Get oauth2 introspection endpoint URL.
         *
         * @return Introspection Endpoint URL.
         */
        public static String getOAuth2IntrospectionEPUrl() {

            return buildUrl(OAUTH2_INTROSPECT_EP_URL,
                    OAuthServerConfiguration.getInstance()::getOauth2IntrospectionEPUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2IntrospectionEPUrlV2);
        }

        /**
         * This method is used to get the resolved URL for the OAuth2 introspection endpoint.
         *
         * @param tenantDomain Tenant Domain.
         * @return String of the resolved URL for the introspection endpoint.
         * @throws URISyntaxException URI Syntax Exception.
         */
        public static String getOAuth2IntrospectionEPUrl(String tenantDomain) throws URISyntaxException {

            String getOAuth2IntrospectionEPUrl = buildUrl(OAUTH2_INTROSPECT_EP_URL,
                    OAuthServerConfiguration.getInstance()::getOauth2IntrospectionEPUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2IntrospectionEPUrlV2);

            if (!IdentityTenantUtil.isTenantQualifiedUrlsEnabled() && isNotSuperTenant(tenantDomain)) {
                // Append tenant domain to path when the tenant-qualified url mode is disabled.
                getOAuth2IntrospectionEPUrl =
                        appendTenantDomainAsPathParamInLegacyMode(getOAuth2IntrospectionEPUrl, tenantDomain);
            }
            return getOAuth2IntrospectionEPUrl;
        }

        public static String getOIDCConsentPageUrl() {

            return buildUrl(OIDC_CONSENT_EP_URL, OAuthServerConfiguration.getInstance()::getOIDCConsentPageUrl,
                    OAuthServerConfiguration.getInstance()::getOIDCConsentPageUrlV2);
        }

        public static String getOAuth2ConsentPageUrl() {

            return buildUrl(OAUTH2_CONSENT_EP_URL, OAuthServerConfiguration.getInstance()::getOauth2ConsentPageUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2ConsentPageUrlV2);
        }

        public static String getOAuth2ErrorPageUrl() {

            return buildUrl(OAUTH2_ERROR_EP_URL, OAuthServerConfiguration.getInstance()::getOauth2ErrorPageUrl,
                    OAuthServerConfiguration.getInstance()::getOauth2ErrorPageUrlV2);
        }

        private static String appendTenantDomainAsPathParamInLegacyMode(String url, String tenantDomain)
                throws URISyntaxException {

            URI uri = new URI(url);
            URI uriModified = new URI(uri.getScheme(), uri.getUserInfo(), uri.getHost(), uri.getPort(), ("/t/" +
                    tenantDomain + uri.getPath()), uri.getQuery(), uri.getFragment());
            return uriModified.toString();
        }

        public static String getDeviceAuthzEPUrl() {

            return buildUrl(DEVICE_AUTHZ_EP_URL, OAuthServerConfiguration.getInstance()::getDeviceAuthzEPUrl,
                    OAuthServerConfiguration.getInstance()::getDeviceAuthzEPUrlV2);
        }

        public static String getCibaEPUrl() {

            return buildUrl(CIBA_EP_URL, null, null);
        }
    }

    /**
     * This method is used to generate the device flow authentication completed page URI.
     *
     * @param appName      Service provider name.
     * @param tenantDomain Tenant domain.
     * @return Redirection URI
     */
    public static String getDeviceFlowCompletionPageURI(String appName, String tenantDomain)
            throws IdentityOAuth2Exception {

        try {
            String pageURI = ServiceURLBuilder.create().addPath(DEVICE_SUCCESS_ENDPOINT_PATH)
                    .build().getAbsolutePublicURL();
            URIBuilder uriBuilder = new URIBuilder(pageURI);
            uriBuilder.addParameter(org.wso2.carbon.identity.oauth2.device.constants.Constants.APP_NAME, appName);
            if (!IdentityTenantUtil.isTenantQualifiedUrlsEnabled() && isNotSuperTenant(tenantDomain)) {
                // Append tenant domain to path when the tenant-qualified url mode is disabled.
                uriBuilder.addParameter(FrameworkUtils.TENANT_DOMAIN, tenantDomain);
            }
            return uriBuilder.build().toString();
        } catch (URISyntaxException | URLBuilderException e) {
            throw new IdentityOAuth2Exception("Error occurred when getting the device flow  authentication completed" +
                    " page URI.", e);
        }
    }

    /**
     * Builds a URL with a given context in both the tenant-qualified url supported mode and the legacy mode.
     * Returns the absolute URL build from the default context in the tenant-qualified url supported mode. Gives
     * precedence to the file configurations in the legacy mode and returns the absolute url build from file
     * configuration context.
     *
     * @param defaultContext                Default URL context.
     * @param getValueFromFileBasedConfig   File-based Configuration.
     * @param getValueFromFileBasedConfigV2 File-based Configuration V2.
     * @return Absolute URL.
     */
    private static String buildUrl(String defaultContext, Supplier<String> getValueFromFileBasedConfig,
                                   Supplier<String> getValueFromFileBasedConfigV2) {

        String oauth2EndpointURLInFile = null;
        String oauth2EndpointURLV2InFile = null;
        if (getValueFromFileBasedConfig != null) {
            oauth2EndpointURLInFile = getValueFromFileBasedConfig.get();
        }
        if (getValueFromFileBasedConfigV2 != null) {
            oauth2EndpointURLV2InFile = getValueFromFileBasedConfigV2.get();
        }
        return buildServiceUrl(defaultContext, oauth2EndpointURLInFile, oauth2EndpointURLV2InFile);
    }

    /**
     * Builds a URL with a given context in both the tenant-qualified url supported mode and the legacy mode.
     * Returns the absolute URL build from the default context in the tenant-qualified url supported mode. Gives
     * precedence to the file configurations in the legacy mode and returns the absolute url build from file
     * configuration context.
     *
     * @param defaultContext              Default URL context.
     * @param getValueFromFileBasedConfig File-based Configuration.
     * @param hostname                    hostname of the service
     * @return Absolute URL.
     * @Deprecated use @link #buildUrlWithHostname(String, Supplier, Supplier, String) instead.
     */
    @Deprecated
    private static String buildUrlWithHostname(String defaultContext, Supplier<String> getValueFromFileBasedConfig,
                                               String hostname) {

        return buildUrlWithHostname(defaultContext, getValueFromFileBasedConfig, null, hostname);
    }

    /**
     * Builds a URL with a given context in both the tenant-qualified url supported mode and the legacy mode.
     * Returns the absolute URL build from the default context in the tenant-qualified url supported mode. Gives
     * precedence to the file configurations in the legacy mode and returns the absolute url build from file
     * configuration context.
     *
     * @param defaultContext              Default URL context.
     * @param getValueFromFileBasedConfig File-based Configuration.
     * @param hostname                    hostname of the service
     * @return Absolute URL.
     */
    private static String buildUrlWithHostname(String defaultContext, Supplier<String> getValueFromFileBasedConfig,
                                               Supplier<String> getValueFromFileBasedConfigV2, String hostname) {

        String oauth2EndpointURLInFile = null;
        String oauth2EndpointURLV2InFile = null;
        if (getValueFromFileBasedConfig != null) {
            oauth2EndpointURLInFile = getValueFromFileBasedConfig.get();
        }
        if (getValueFromFileBasedConfigV2 != null) {
            oauth2EndpointURLV2InFile = getValueFromFileBasedConfigV2.get();
        }
        return hostname != null ?
                buildServiceUrlWithHostname(defaultContext, oauth2EndpointURLInFile, oauth2EndpointURLV2InFile,
                        hostname) : buildServiceUrl(defaultContext, oauth2EndpointURLInFile, oauth2EndpointURLV2InFile);
    }

    /**
     * Returns the public service url given the default context and the url picked from the configuration based on
     * the 'tenant_context.enable_tenant_qualified_urls' mode set in deployment.toml.
     *
     * @param defaultContext          default url context path
     * @param oauth2EndpointURLInFile url picked from the file configuration
     * @return absolute public url of the service if 'enable_tenant_qualified_urls' is 'true', else returns the url
     * from the file config
     * @Deprecated use @link #buildServiceUrl(String, String, String) instead.
     */
    @Deprecated
    public static String buildServiceUrl(String defaultContext, String oauth2EndpointURLInFile) {

        return buildServiceUrl(defaultContext, oauth2EndpointURLInFile, null);
    }

    /**
     * Returns the public service url given the default context and the url picked from the configuration based on
     * the 'tenant_context.enable_tenant_qualified_urls' mode set in deployment.toml.
     *
     * @param defaultContext            default url context path
     * @param oauth2EndpointURLInFile   url picked from the file configuration
     * @param oauth2EndpointURLV2InFile url picked from the file configuration for V2
     * @return absolute public url of the service if 'enable_tenant_qualified_urls' is 'true', else returns the url
     * from the file config
     */
    public static String buildServiceUrl(String defaultContext, String oauth2EndpointURLInFile,
                                         String oauth2EndpointURLV2InFile) {

        if (IdentityTenantUtil.shouldUseTenantQualifiedURLs()) {
            if (StringUtils.isNotBlank(oauth2EndpointURLV2InFile)) {
                return oauth2EndpointURLV2InFile;
            }
            try {
                String organizationId = PrivilegedCarbonContext.getThreadLocalCarbonContext().getOrganizationId();
                return ServiceURLBuilder.create().addPath(defaultContext).setOrganization(organizationId).build()
                        .getAbsolutePublicURL();
            } catch (URLBuilderException e) {
                throw new OAuthRuntimeException("Error while building url for context: " + defaultContext);
            }
        } else if (StringUtils.isNotBlank(oauth2EndpointURLInFile)) {
            // Use the value configured in the file.
            return oauth2EndpointURLInFile;
        }
        // Use the default context.
        try {
            return ServiceURLBuilder.create().addPath(defaultContext).build().getAbsolutePublicURL();
        } catch (URLBuilderException e) {
            throw new OAuthRuntimeException("Error while building url for context: " + defaultContext);
        }
    }

    /**
     * Returns the public service url given the default context and the url picked from the configuration based on
     * the 'tenant_context.enable_tenant_qualified_urls' mode set in deployment.toml.
     *
     * @param defaultContext          default url context path
     * @param oauth2EndpointURLInFile url picked from the file configuration
     * @param hostname                hostname of the service
     * @return absolute public url of the service if 'enable_tenant_qualified_urls' is 'true', else returns the url
     * from the file config
     * @Deprecated use @link #buildServiceUrlWithHostname(String, String, String, String) instead.
     */
    @Deprecated
    public static String buildServiceUrlWithHostname(String defaultContext, String oauth2EndpointURLInFile,
                                                     String hostname) {

        return buildServiceUrlWithHostname(defaultContext, oauth2EndpointURLInFile, null, hostname);
    }

    /**
     * Returns the public service url given the default context and the url picked from the configuration based on
     * the 'tenant_context.enable_tenant_qualified_urls' mode set in deployment.toml.
     *
     * @param defaultContext          default url context path
     * @param oauth2EndpointURLInFile url picked from the file configuration
     * @param hostname                hostname of the service
     * @return absolute public url of the service if 'enable_tenant_qualified_urls' is 'true', else returns the url
     * from the file config
     */
    public static String buildServiceUrlWithHostname(String defaultContext, String oauth2EndpointURLInFile,
                                                     String oauth2EndpointURLInFileV2, String hostname) {

        if (IdentityTenantUtil.shouldUseTenantQualifiedURLs()) {
            if (StringUtils.isNotBlank(oauth2EndpointURLInFileV2)) {
                return oauth2EndpointURLInFileV2;
            }
            try {
                String organizationId = PrivilegedCarbonContext.getThreadLocalCarbonContext().getOrganizationId();
                return ServiceURLBuilder.create().addPath(defaultContext).setOrganization(organizationId)
                        .build(hostname).getAbsolutePublicURL();
            } catch (URLBuilderException e) {
                throw new OAuthRuntimeException("Error while building url for context: " + defaultContext, e);
            }
        } else if (StringUtils.isNotBlank(oauth2EndpointURLInFile)) {
            // Use the value configured in the file.
            return oauth2EndpointURLInFile;
        }
        // Use the default context.
        try {
            return ServiceURLBuilder.create().addPath(defaultContext).build(hostname).getAbsolutePublicURL();
        } catch (URLBuilderException e) {
            throw new OAuthRuntimeException("Error while building url for context: " + defaultContext, e);
        }
    }

    private static boolean isNotSuperTenant(String tenantDomain) {

        return (StringUtils.isNotBlank(tenantDomain) &&
                !MultitenantConstants.SUPER_TENANT_DOMAIN_NAME.equals(tenantDomain));
    }

    public static boolean isOIDCAuthzRequest(Set<String> scope) {

        return scope.contains(OAuthConstants.Scope.OPENID);
    }

    public static boolean isOIDCAuthzRequest(String[] scope) {

        for (String openidscope : scope) {
            if (openidscope.equals(OAuthConstants.Scope.OPENID)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Verifies if the PKCE code verifier is upto specification as per RFC 7636
     *
     * @param codeVerifier PKCE Code Verifier sent with the token request
     * @return
     */
    public static boolean validatePKCECodeVerifier(String codeVerifier) {

        Matcher pkceCodeVerifierMatcher = pkceCodeVerifierPattern.matcher(codeVerifier);
        if (!pkceCodeVerifierMatcher.matches() || (codeVerifier.length() < 43 || codeVerifier.length() > 128)) {
            return false;
        }
        return true;
    }

    /**
     * Verifies if the codeChallenge is upto specification as per RFC 7636
     *
     * @param codeChallenge
     * @param codeChallengeMethod
     * @return
     */
    public static boolean validatePKCECodeChallenge(String codeChallenge, String codeChallengeMethod) {

        if (codeChallengeMethod == null || OAuthConstants.OAUTH_PKCE_PLAIN_CHALLENGE.equals(codeChallengeMethod)) {
            return validatePKCECodeVerifier(codeChallenge);
        } else if (OAuthConstants.OAUTH_PKCE_S256_CHALLENGE.equals(codeChallengeMethod)) {
            // SHA256 code challenge is 256 bits that is 256 / 6 ~= 43
            // See https://tools.ietf.org/html/rfc7636#section-3
            if (codeChallenge != null && codeChallenge.trim().length() == 43) {
                return true;
            }
        }
        //provided code challenge method is wrong
        return false;
    }

    @Deprecated
    public static boolean doPKCEValidation(String referenceCodeChallenge, String codeVerifier, String challengeMethod,
                                           OAuthAppDO oAuthAppDO) throws IdentityOAuth2Exception {

        return validatePKCE(referenceCodeChallenge, codeVerifier, challengeMethod, oAuthAppDO);
    }

    public static boolean validatePKCE(String referenceCodeChallenge, String verificationCode, String challengeMethod,
                                       OAuthAppDO oAuthApp) throws IdentityOAuth2Exception {

        if (oAuthApp != null && oAuthApp.isPkceMandatory() || referenceCodeChallenge != null) {
            DiagnosticLog.DiagnosticLogBuilder diagnosticLogBuilder = null;
            if (LoggerUtils.isDiagnosticLogsEnabled()) {
                diagnosticLogBuilder = new DiagnosticLog.DiagnosticLogBuilder(
                        OAuthConstants.LogConstants.OAUTH_INBOUND_SERVICE,
                        OAuthConstants.LogConstants.ActionIDs.VALIDATE_PKCE);
                diagnosticLogBuilder.logDetailLevel(DiagnosticLog.LogDetailLevel.APPLICATION)
                        .resultStatus(DiagnosticLog.ResultStatus.FAILED);
                if (oAuthApp != null) {
                    diagnosticLogBuilder.inputParam(LogConstants.InputKeys.CLIENT_ID, oAuthApp.getOauthConsumerKey());
                }
                diagnosticLogBuilder.inputParam("verification code", verificationCode)
                        .inputParam("code challenge", referenceCodeChallenge)
                        .inputParam("challenge method", challengeMethod);
            }

            //As per RFC 7636 Fallback to 'plain' if no code_challenge_method parameter is sent
            if (challengeMethod == null || challengeMethod.trim().length() == 0) {
                challengeMethod = "plain";
            }

            //if app with no PKCE code verifier arrives
            if ((verificationCode == null || verificationCode.trim().length() == 0)) {
                //if pkce is mandatory, throw error
                if (oAuthApp.isPkceMandatory()) {
                    // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                    if (diagnosticLogBuilder != null) {
                        diagnosticLogBuilder.resultMessage("No PKCE code verifier found. PKCE is mandatory for the " +
                                "application.");
                        LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                    }
                    throw new IdentityOAuth2Exception("No PKCE code verifier found.PKCE is mandatory for this " +
                            "oAuth 2.0 application.");
                } else {
                    //PKCE is optional, see if the authz code was requested with a PKCE challenge
                    if (referenceCodeChallenge == null || referenceCodeChallenge.trim().length() == 0) {
                        //since no PKCE challenge was provided
                        if (diagnosticLogBuilder != null) {
                            // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                            diagnosticLogBuilder.resultMessage("PKCE challenge is not provided.");
                            LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                        }
                        return true;
                    } else {
                        // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                        if (diagnosticLogBuilder != null) {
                            diagnosticLogBuilder.resultMessage("Empty PKCE code_verifier sent. This authorization " +
                                    "code requires a PKCE verification to obtain an access token.");
                            LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                        }
                        throw new IdentityOAuth2Exception("Empty PKCE code_verifier sent. This authorization code " +
                                "requires a PKCE verification to obtain an access token.");
                    }
                }
            }
            //verify that the code verifier is upto spec as per RFC 7636
            if (!validatePKCECodeVerifier(verificationCode)) {
                // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                if (diagnosticLogBuilder != null) {
                    diagnosticLogBuilder.resultMessage("Code verifier used is not up to RFC 7636 specifications.");
                    LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                }
                throw new IdentityOAuth2Exception("Code verifier used is not up to RFC 7636 specifications.");
            }
            if (OAuthConstants.OAUTH_PKCE_PLAIN_CHALLENGE.equals(challengeMethod)) {
                //if the current application explicitly doesn't support plain, throw exception
                if (!oAuthApp.isPkceSupportPlain()) {
                    // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                    if (diagnosticLogBuilder != null) {
                        diagnosticLogBuilder.resultMessage("This application does not allow 'plain' transformation " +
                                "algorithm.");
                        LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                    }
                    throw new IdentityOAuth2Exception(
                            "This application does not allow 'plain' transformation algorithm.");
                }
                if (!referenceCodeChallenge.equals(verificationCode)) {
                    // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                    if (diagnosticLogBuilder != null) {
                        diagnosticLogBuilder.resultMessage("Reference code challenge does not match with " +
                                "verification code.");
                        LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                    }
                    return false;
                }
            } else if (OAuthConstants.OAUTH_PKCE_S256_CHALLENGE.equals(challengeMethod)) {

                try {
                    MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");

                    byte[] hash = messageDigest.digest(verificationCode.getBytes(StandardCharsets.US_ASCII));
                    //Trim the base64 string to remove trailing CR LF characters.
                    String referencePKCECodeChallenge = new String(Base64.encodeBase64URLSafe(hash),
                            StandardCharsets.UTF_8).trim();
                    if (!referencePKCECodeChallenge.equals(referenceCodeChallenge)) {
                        // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                        if (diagnosticLogBuilder != null) {
                            diagnosticLogBuilder.resultMessage("Reference code challenge does not match with " +
                                    "verification code.");
                            LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                        }
                        return false;
                    }
                } catch (NoSuchAlgorithmException e) {
                    if (log.isDebugEnabled()) {
                        log.debug("Failed to create SHA256 Message Digest.");
                    }
                    // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                    if (diagnosticLogBuilder != null) {
                        diagnosticLogBuilder.resultMessage("System error occurred.");
                        LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                    }
                    return false;
                }
            } else {
                //Invalid OAuth2 token response
                if (diagnosticLogBuilder != null) {
                    // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                    diagnosticLogBuilder.resultMessage("Invalid PKCE Code Challenge Method.");
                    LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                }
                throw new IdentityOAuth2Exception("Invalid OAuth2 Token Response. Invalid PKCE Code Challenge Method '"
                        + challengeMethod + "'");
            }
        }
        // PKCE validation successful.
        if (LoggerUtils.isDiagnosticLogsEnabled()) {
            LoggerUtils.triggerDiagnosticLogEvent(new DiagnosticLog.DiagnosticLogBuilder(
                    OAuthConstants.LogConstants.OAUTH_INBOUND_SERVICE,
                    OAuthConstants.LogConstants.ActionIDs.VALIDATE_PKCE)
                    .inputParam(LogConstants.InputKeys.CLIENT_ID, oAuthApp.getOauthConsumerKey())
                    .logDetailLevel(DiagnosticLog.LogDetailLevel.APPLICATION)
                    .resultStatus(DiagnosticLog.ResultStatus.SUCCESS)
                    .resultMessage("PKCE validation is successful for the token request."));
        }
        return true;
    }

    @Deprecated
    public static boolean isPKCESupportEnabled() {

        return OAuth2ServiceComponentHolder.isPkceEnabled();
    }

    /**
     * To check whether the given response type is for Implicit flow.
     *
     * @param responseType response type
     * @return true if the response type is for Implicit flow
     */
    public static boolean isImplicitResponseType(String responseType) {

        return (StringUtils.isNotBlank(responseType) && (OAuthConstants.ID_TOKEN).equals(responseType) ||
                (OAuthConstants.TOKEN).equals(responseType) || (OAuthConstants.IDTOKEN_TOKEN).equals(responseType));
    }

    /**
     * To check whether the given response type is for Hybrid flow.
     *
     * @param responseType response type
     * @return true if the response type is for Hybrid flow.
     */
    public static boolean isHybridResponseType(String responseType) {

        return (StringUtils.isNotBlank(responseType) && (OAuthConstants.CODE_TOKEN).equals(responseType) ||
                (OAuthConstants.CODE_IDTOKEN).equals(responseType) || (OAuthConstants.CODE_IDTOKEN_TOKEN).equals
                (responseType));
    }

    /**
     * To populate the database in the very first server startup.
     *
     * @param tenantId tenant id
     */
    public static void initiateOIDCScopes(int tenantId) {

        try {
            String tenantDomain = IdentityTenantUtil.getTenantDomain(tenantId);
            if (OrganizationManagementUtil.isOrganization(tenantId) &&
                    Utils.isClaimAndOIDCScopeInheritanceEnabled(tenantDomain)) {
                return;
            }
            List<ScopeDTO> scopeClaimsList = OAuth2ServiceComponentHolder.getInstance().getOIDCScopesClaims();
            ClaimMetadataManagementService claimService = OAuth2ServiceComponentHolder.getInstance()
                    .getClaimMetadataManagementService();
            List<ExternalClaim> oidcDialectClaims = claimService.getExternalClaims(OAuthConstants.OIDC_DIALECT,
                    tenantDomain);
            Set<String> oidcClaimsMappedToScopes = scopeClaimsList.stream()
                    .flatMap(scopeDTO -> Arrays.stream(scopeDTO.getClaim()))
                    .collect(Collectors.toSet());
            for (ExternalClaim oidcClaim : oidcDialectClaims) {
                if (oidcClaimsMappedToScopes.contains(oidcClaim.getClaimURI())) {
                    claimService.updateExternalClaim(oidcClaim, tenantDomain);
                }
            }
            OAuthTokenPersistenceFactory.getInstance().getScopeClaimMappingDAO().initScopeClaimMapping(tenantId,
                    scopeClaimsList);
        } catch (IdentityOAuth2ClientException e) {
            if (log.isDebugEnabled()) {
                log.debug(e.getMessage(), e);
            }
        } catch (IdentityOAuth2Exception | ClaimMetadataException | OrganizationManagementException e) {
            log.error(e.getMessage(), e);
        }
    }

    /**
     * This method is used to get the OIDC claim to local claim mapping for a given tenant domain.
     *
     * `@param` tenantDomain Tenant domain.
     * `@return` Map of OIDC claim to local claim mapping.
     */
    public static Map<String, LocalClaim> getOidcClaimToLocalClaimMap(String tenantDomain) {

        ClaimMetadataManagementService claimMetadataManagementService =
                OAuth2ServiceComponentHolder.getInstance().getClaimMetadataManagementService();
        Map<String, LocalClaim> mappedLocalClaims = getLocalClaimMap(tenantDomain);
        try {
            List<ExternalClaim> oidcClaims =
                    claimMetadataManagementService.getExternalClaims(OAuthConstants.OIDC_DIALECT, tenantDomain);
            if (oidcClaims != null) {
                Map<String, LocalClaim> oidcClaimToLocalClaimMap = new HashMap<>();
                for (ExternalClaim oidcClaim : oidcClaims) {
                    LocalClaim mappedLocalClaim = mappedLocalClaims.get(oidcClaim.getMappedLocalClaim());
                    if (mappedLocalClaim != null) {
                        oidcClaimToLocalClaimMap.put(oidcClaim.getClaimURI(), mappedLocalClaim);
                    }
                }
                return oidcClaimToLocalClaimMap;
            }
            return new HashMap<>();
        } catch (ClaimMetadataException e) {
            log.error("Error reading OIDC claims of tenant: " + tenantDomain, e);
            return new HashMap<>();
        }
    }

    public static Map<String, LocalClaim> getLocalClaimMap(String tenantDomain) {

        ClaimMetadataManagementService claimMetadataManagementService =
                OAuth2ServiceComponentHolder.getInstance().getClaimMetadataManagementService();
        try {
            return claimMetadataManagementService.getLocalClaims(tenantDomain).stream()
                    .collect(Collectors.toMap(LocalClaim::getClaimURI, localClaim -> localClaim));
        } catch (ClaimMetadataException e) {
            log.error("Error reading claim metadata for tenant: " + tenantDomain, e);
            return new HashMap<>();
        }
    }

    public static List<String> getOIDCScopes(String tenantDomain) {

        List<String> scopes = new ArrayList<>();
        try {
            int tenantId = OAuthComponentServiceHolder.getInstance().getRealmService().getTenantManager()
                    .getTenantId(tenantDomain);
            // Get the scopes from the cache or the db
            List<ScopeDTO> scopesDTOList = OAuthTokenPersistenceFactory.getInstance().getScopeClaimMappingDAO().
                    getScopes(tenantId);

            if (CollectionUtils.isNotEmpty(scopesDTOList)) {
                for (ScopeDTO scope : scopesDTOList) {
                    scopes.add(scope.getName());
                }
            }

        } catch (UserStoreException | IdentityOAuth2Exception e) {
            log.error("Error while retrieving OIDC scopes.", e);
        }
        return scopes;
    }

    public static AccessTokenDO getAccessTokenDOfromTokenIdentifier(String accessTokenIdentifier) throws
            IdentityOAuth2Exception {

        return getAccessTokenDOFromTokenIdentifier(accessTokenIdentifier, false);
    }

    public static AccessTokenDO getAccessTokenDOFromTokenIdentifier(String accessTokenIdentifier,
                                                                    boolean includeExpired)
            throws IdentityOAuth2Exception {

        boolean cacheHit = false;
        AccessTokenDO accessTokenDO = null;

        // As the server implementation knows about the PersistenceProcessor Processed Access Token,
        // we are converting before adding to the cache.
        String processedToken = getPersistenceProcessor().getProcessedAccessTokenIdentifier(accessTokenIdentifier);

        // check the cache, if caching is enabled.
        OAuthCacheKey cacheKey = new OAuthCacheKey(accessTokenIdentifier);
        CacheEntry result = OAuthCache.getInstance().getValueFromCache(cacheKey);
        // cache hit, do the type check.
        if (result != null && result instanceof AccessTokenDO) {
            accessTokenDO = (AccessTokenDO) result;
            cacheHit = true;
            if (log.isDebugEnabled() && IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                log.debug("Hit OAuthCache for accessTokenIdentifier: " + accessTokenIdentifier);
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("Hit OAuthCache with accessTokenIdentifier");
                }
            }
        }

        // cache miss, load the access token info from the database.
        if (accessTokenDO == null) {
            accessTokenDO = OAuthTokenPersistenceFactory.getInstance().getAccessTokenDAO()
                    .getAccessToken(accessTokenIdentifier, includeExpired);
        } else {
            if (log.isDebugEnabled()) {
                log.debug("Retrieved active access token from OAuthCache for token Identifier: " +
                        accessTokenDO.getTokenId());
            }
        }

        if (accessTokenDO == null) {
            // this means the token is not active so we can't proceed further
            throw new IllegalArgumentException(ACCESS_TOKEN_IS_NOT_ACTIVE_ERROR_MESSAGE);
        }

        // Add the token back to the cache in the case of a cache miss but don't add to cache when OAuth2 token
        // hashing feature enabled inorder to reduce the complexity.
        if (!cacheHit & OAuth2Util.isHashDisabled()) {
            OAuthCache.getInstance().addToCacheOnRead(cacheKey, accessTokenDO);
            if (log.isDebugEnabled()) {
                log.debug("Access Token Info object was added back to the cache.");
            }
        }

        return accessTokenDO;
    }

    public static String getClientIdForAccessToken(String accessTokenIdentifier) throws IdentityOAuth2Exception {

        AccessTokenDO accessTokenDO = getAccessTokenDOfromTokenIdentifier(accessTokenIdentifier);
        return accessTokenDO.getConsumerKey();
    }

    /***
     * Read the configuration file at server start up.
     * @param tenantId
     * @deprecated due to UI implementation.
     */
    @Deprecated
    public static void initTokenExpiryTimesOfSps(int tenantId) {

        try {
            Registry registry = OAuth2ServiceComponentHolder.getRegistryService().getConfigSystemRegistry(tenantId);
            if (!registry.resourceExists(OAuthConstants.TOKEN_EXPIRE_TIME_RESOURCE_PATH)) {
                Resource resource = registry.newResource();
                registry.put(OAuthConstants.TOKEN_EXPIRE_TIME_RESOURCE_PATH, resource);
            }
        } catch (RegistryException e) {
            log.error("Error while creating registry collection for :" + OAuthConstants.TOKEN_EXPIRE_TIME_RESOURCE_PATH,
                    e);
        }
    }

    /***
     * Return the SP-token Expiry time configuration object when consumer key is given.
     * @param consumerKey
     * @param tenantId
     * @return A SpOAuth2ExpiryTimeConfiguration Object
     * @deprecated due to UI implementation
     */
    @Deprecated
    public static SpOAuth2ExpiryTimeConfiguration getSpTokenExpiryTimeConfig(String consumerKey, int tenantId) {

        SpOAuth2ExpiryTimeConfiguration spTokenTimeObject = new SpOAuth2ExpiryTimeConfiguration();
        try {
            if (log.isDebugEnabled()) {
                log.debug("SP wise token expiry time feature is applied for tenant id : " + tenantId
                        + "and consumer key : " + consumerKey);
            }
            IdentityTenantUtil.initializeRegistry(tenantId, getTenantDomain(tenantId));
            Registry registry = IdentityTenantUtil.getConfigRegistry(tenantId);
            if (registry.resourceExists(OAuthConstants.TOKEN_EXPIRE_TIME_RESOURCE_PATH)) {
                Resource resource = registry.get(OAuthConstants.TOKEN_EXPIRE_TIME_RESOURCE_PATH);
                String jsonString = "{}";
                Object consumerKeyObject = resource.getProperties().get(consumerKey);
                if (consumerKeyObject instanceof List) {
                    if (!((List) consumerKeyObject).isEmpty()) {
                        jsonString = ((List) consumerKeyObject).get(0).toString();
                    }
                }
                JSONObject spTimeObject = new JSONObject(jsonString);
                if (spTimeObject.length() > 0) {
                    if (spTimeObject.has(USER_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS) &&
                            !spTimeObject.isNull(USER_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS)) {
                        try {
                            spTokenTimeObject.setUserAccessTokenExpiryTime(Long.parseLong(spTimeObject
                                    .get(USER_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS).toString()));
                            if (log.isDebugEnabled()) {
                                log.debug("The user access token expiry time :" + spTimeObject
                                        .get(USER_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS).toString() +
                                        "  for application id : " + consumerKey);
                            }
                        } catch (NumberFormatException e) {
                            String errorMsg = String.format(
                                    "Invalid value provided as user access token expiry time for consumer " +
                                            "key %s, tenant id : %d. Given value: %s, Expected a long value",
                                    consumerKey, tenantId,
                                    spTimeObject.get(USER_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS).toString());
                            log.error(errorMsg, e);
                        }
                    } else {
                        spTokenTimeObject.setUserAccessTokenExpiryTime(OAuthServerConfiguration.getInstance()
                                .getUserAccessTokenValidityPeriodInSeconds() * 1000);
                    }

                    if (spTimeObject.has(APPLICATION_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS) &&
                            !spTimeObject.isNull(APPLICATION_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS)) {
                        try {
                            spTokenTimeObject.setApplicationAccessTokenExpiryTime(Long.parseLong(spTimeObject
                                    .get(APPLICATION_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS).toString()));
                            if (log.isDebugEnabled()) {
                                log.debug("The application access token expiry time :" + spTimeObject
                                        .get(APPLICATION_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS).toString() +
                                        "  for application id : " + consumerKey);
                            }
                        } catch (NumberFormatException e) {
                            String errorMsg = String.format(
                                    "Invalid value provided as application access token expiry time for consumer " +
                                            "key %s, tenant id : %d. Given value: %s, Expected a long value ",
                                    consumerKey, tenantId,
                                    spTimeObject.get(APPLICATION_ACCESS_TOKEN_EXP_TIME_IN_MILLISECONDS).toString());
                            log.error(errorMsg, e);
                        }
                    } else {
                        spTokenTimeObject.setApplicationAccessTokenExpiryTime(OAuthServerConfiguration.getInstance()
                                .getApplicationAccessTokenValidityPeriodInSeconds() * 1000);
                    }

                    if (spTimeObject.has(REFRESH_TOKEN_EXP_TIME_IN_MILLISECONDS) &&
                            !spTimeObject.isNull(REFRESH_TOKEN_EXP_TIME_IN_MILLISECONDS)) {
                        try {
                            spTokenTimeObject.setRefreshTokenExpiryTime(Long.parseLong(spTimeObject
                                    .get(REFRESH_TOKEN_EXP_TIME_IN_MILLISECONDS).toString()));
                            if (log.isDebugEnabled()) {
                                log.debug("The refresh token expiry time :" + spTimeObject
                                        .get(REFRESH_TOKEN_EXP_TIME_IN_MILLISECONDS).toString() +
                                        " for application id : " + consumerKey);
                            }

                        } catch (NumberFormatException e) {
                            String errorMsg = String.format(
                                    "Invalid value provided as refresh token expiry time for consumer key %s, tenant " +
                                            "id : %d. Given value: %s, Expected a long value",
                                    consumerKey, tenantId,
                                    spTimeObject.get(REFRESH_TOKEN_EXP_TIME_IN_MILLISECONDS).toString());
                            log.error(errorMsg, e);
                        }
                    } else {
                        spTokenTimeObject.setRefreshTokenExpiryTime(OAuthServerConfiguration.getInstance()
                                .getRefreshTokenValidityPeriodInSeconds() * 1000);
                    }
                }
            }
        } catch (RegistryException e) {
            log.error("Error while getting data from the registry.", e);
        } catch (IdentityException e) {
            log.error("Error while getting the tenant domain from tenant id : " + tenantId, e);
        }
        return spTokenTimeObject;
    }

    /**
     * Retrieve audience configured for the particular service provider.
     *
     * @param clientId
     * @param oAuthAppDO
     * @return
     */
    public static List<String> getOIDCAudience(String clientId, OAuthAppDO oAuthAppDO) {

        List<String> oidcAudiences = getDefinedCustomOIDCAudiences(oAuthAppDO);
        // Need to add client_id as an audience value according to the spec.
        if (!oidcAudiences.contains(clientId)) {
            oidcAudiences.add(0, clientId);
        } else {
            Collections.swap(oidcAudiences, oidcAudiences.indexOf(clientId), 0);
        }
        return oidcAudiences;
    }

    private static List<String> getDefinedCustomOIDCAudiences(OAuthAppDO oAuthAppDO) {

        List<String> audiences = new ArrayList<>();

        // Priority should be given to service provider specific audiences over globally configured ones.
        if (OAuth2ServiceComponentHolder.isAudienceEnabled()) {
            audiences = getAudienceListFromOAuthAppDO(oAuthAppDO);
            if (CollectionUtils.isNotEmpty(audiences)) {
                if (log.isDebugEnabled()) {
                    log.debug("OIDC Audiences " + audiences + " had been retrieved for the client_id: " +
                            oAuthAppDO.getOauthConsumerKey());
                }
                return audiences;
            }
        }

        IdentityConfigParser configParser = IdentityConfigParser.getInstance();
        OMElement oauthElem = configParser.getConfigElement(CONFIG_ELEM_OAUTH);
        if (oauthElem == null) {
            log.warn("Error in OAuth Configuration: <OAuth> configuration element is not available in identity.xml.");
            return audiences;
        }

        OMElement oidcConfig = oauthElem.getFirstChildWithName(new QName(IdentityCoreConstants.
                IDENTITY_DEFAULT_NAMESPACE, OPENID_CONNECT));
        if (oidcConfig == null) {
            log.warn("Error in OAuth Configuration: <OpenIDConnect> element is not available in identity.xml.");
            return audiences;
        }

        OMElement audienceConfig = oidcConfig.getFirstChildWithName(new QName(IdentityCoreConstants.
                IDENTITY_DEFAULT_NAMESPACE, OPENID_CONNECT_AUDIENCES));
        if (audienceConfig == null) {
            return audiences;
        }

        Iterator iterator = audienceConfig.getChildrenWithName(new QName(IdentityCoreConstants.
                IDENTITY_DEFAULT_NAMESPACE, OPENID_CONNECT_AUDIENCE_IDENTITY_CONFIG));
        while (iterator.hasNext()) {
            OMElement supportedAudience = (OMElement) iterator.next();
            String supportedAudienceName;
            if (supportedAudience != null) {
                supportedAudienceName = IdentityUtil.fillURLPlaceholders(supportedAudience.getText());
                if (StringUtils.isNotBlank(supportedAudienceName)) {
                    audiences.add(supportedAudienceName);
                }
            }
        }
        return audiences;
    }

    private static List<String> getAudienceListFromOAuthAppDO(OAuthAppDO oAuthAppDO) {

        if (oAuthAppDO.getAudiences() == null) {
            return new ArrayList<>();
        } else {
            return new ArrayList<>(Arrays.asList(oAuthAppDO.getAudiences()));
        }
    }

    /**
     * Returns oauth token issuer registered in the service provider app
     *
     * @param clientId client id of the oauth app
     * @return oauth token issuer
     * @throws IdentityOAuth2Exception
     * @throws InvalidOAuthClientException
     */
    public static OauthTokenIssuer getOAuthTokenIssuerForOAuthApp(String clientId)
            throws IdentityOAuth2Exception, InvalidOAuthClientException {

        OAuthAppDO appDO;
        try {
            String accessingOrgId = PrivilegedCarbonContext.getThreadLocalCarbonContext()
                    .getAccessingOrganizationId();
            if (StringUtils.isNotEmpty(accessingOrgId)) {
                appDO = getAppInformationFromOrgHierarchy(clientId, accessingOrgId);
            } else {
                String tenantDomain = IdentityTenantUtil.resolveTenantDomain();
                appDO = getAppInformationByClientId(clientId, tenantDomain);
            }
        } catch (IdentityOAuth2Exception e) {
            throw new IdentityOAuth2Exception("Error while retrieving app information for clientId: " + clientId, e);
        }
        return getOAuthTokenIssuerForOAuthApp(appDO);
    }

    /**
     * Returns oauth token issuer registered in the service provider app.
     *
     * @param appDO oauth app data object
     * @return oauth token issuer
     * @throws IdentityOAuth2Exception
     * @throws InvalidOAuthClientException
     */
    public static OauthTokenIssuer getOAuthTokenIssuerForOAuthApp(OAuthAppDO appDO) throws IdentityOAuth2Exception {

        OauthTokenIssuer oauthIdentityTokenGenerator;
        if (appDO.getTokenType() != null) {
            oauthIdentityTokenGenerator = OAuthServerConfiguration.getInstance()
                    .addAndReturnTokenIssuerInstance(appDO.getTokenType());
            if (oauthIdentityTokenGenerator == null) {
                //get server level configured token issuer
                oauthIdentityTokenGenerator = OAuthServerConfiguration.getInstance().getIdentityOauthTokenIssuer();
            }
        } else {
            oauthIdentityTokenGenerator = OAuthServerConfiguration.getInstance().getIdentityOauthTokenIssuer();
            if (log.isDebugEnabled()) {
                log.debug("Token type is not set for service provider app with client Id: " +
                        appDO.getOauthConsumerKey() + ". Hence the default Identity OAuth token issuer will be used. "
                        + "No custom token generator is set.");
            }
        }
        return oauthIdentityTokenGenerator;
    }

    /**
     * Get Oauth application information. Internally it uses the tenant present in the carbon context.
     * This method is deprecated as it uses the tenant present in thread local to retrieve the client.
     * Use {@link #getAppInformationByClientId(String, String)} instead.
     *
     * @param clientId Client id of the application.
     * @return Oauth app information.
     * @throws IdentityOAuth2Exception     Error while retrieving the application.
     * @throws InvalidOAuthClientException If an application not found for the given client ID.
     */
    @Deprecated
    public static OAuthAppDO getAppInformationByClientId(String clientId)
            throws IdentityOAuth2Exception, InvalidOAuthClientException {

        OAuthAppDO oAuthAppDO = AppInfoCache.getInstance().getValueFromCache(clientId);
        if (oAuthAppDO != null) {
            return oAuthAppDO;
        } else {
            oAuthAppDO = new OAuthAppDAO().getAppInformation(clientId, IdentityTenantUtil.getLoginTenantId());
            if (oAuthAppDO != null) {
                AppInfoCache.getInstance().addToCacheOnRead(clientId, oAuthAppDO);
            }
            return oAuthAppDO;
        }
    }

    /**
     * Get Oauth application information.
     *
     * @param clientId     Client id of the application.
     * @param tenantDomain Tenant domain of the application.
     * @return Oauth app information.
     * @throws IdentityOAuth2Exception     Error while retrieving the application.
     * @throws InvalidOAuthClientException If an application not found for the given client ID.
     */
    public static OAuthAppDO getAppInformationByClientId(String clientId, String tenantDomain)
            throws IdentityOAuth2Exception, InvalidOAuthClientException {

        OAuthAppDO oAuthAppDO = AppInfoCache.getInstance().getValueFromCache(clientId, tenantDomain);
        if (oAuthAppDO == null) {
            oAuthAppDO = new OAuthAppDAO().getAppInformation(clientId, IdentityTenantUtil.getTenantId(tenantDomain));
            if (oAuthAppDO != null) {
                if (!AuthzUtil.isLegacyAuthzRuntime() && oAuthAppDO.getAppOwner() != null &&
                        StringUtils.isNotEmpty(oAuthAppDO.getAppOwner().getTenantDomain())) {
                    AppInfoCache.getInstance().addToCacheOnRead(clientId, oAuthAppDO,
                            oAuthAppDO.getAppOwner().getTenantDomain());
                } else {
                    AppInfoCache.getInstance().addToCacheOnRead(clientId, oAuthAppDO, tenantDomain);
                }
            }
        }
        return oAuthAppDO;
    }

    /**
     * Get Oauth application information for a given client id. This method doesn't utilize the tenant and
     * treats the client ID as unique across the server.
     *
     * @param clientId Client id of the application.
     * @return Oauth app information.
     * @throws IdentityOAuth2Exception     Error while retrieving the application.
     * @throws InvalidOAuthClientException If an application not found for the given client ID.
     */
    public static OAuthAppDO getAppInformationByClientIdOnly(String clientId)
            throws IdentityOAuth2Exception, InvalidOAuthClientException {

        OAuthAppDO oAuthAppDO = AppInfoCache.getInstance().getValueFromCache(clientId);
        if (oAuthAppDO == null) {
            OAuthAppDO[] appList = new OAuthAppDAO().getAppsForConsumerKey(clientId);
            if (appList == null || appList.length != 1) {
                String message = OAuthConstants.OAuthError.AuthorizationResponsei18nKey.APPLICATION_NOT_FOUND;
                if (log.isDebugEnabled()) {
                    log.debug("Cannot find an unique application associated with the given client ID: " + clientId);
                }
                throw new InvalidOAuthClientException(message);
            }
            oAuthAppDO = appList[0];
            AppInfoCache.getInstance().addToCacheOnRead(clientId, oAuthAppDO);
        }
        return oAuthAppDO;
    }

    /**
     * Get Oauth application information from organization hierarchy.
     *
     * @param clientId        Client id of the application.
     * @param accessingOrgId  Organization Id of the accessing organization.
     * @return Oauth app information.
     * @throws IdentityOAuth2Exception     Error while retrieving the application.
     * @throws InvalidOAuthClientException If an application not found for the given client ID in org hierarchy.
     */
    public static OAuthAppDO getAppInformationFromOrgHierarchy(String clientId, String accessingOrgId)
            throws IdentityOAuth2Exception, InvalidOAuthClientException {

        try {
            OAuthAppDO oauthAppDO = OAuth2ServiceComponentHolder.getInstance().getOrgResourceResolverService()
                    .getResourcesFromOrgHierarchy(accessingOrgId,
                            LambdaExceptionUtils.rethrowFunction(
                                    orgId -> getAppInformation(clientId, orgId)),
                            new FirstFoundAggregationStrategy<>());
            if (oauthAppDO == null) {
                throw new InvalidOAuthClientException("Application not found for clientId: " + clientId +
                        " in the organization hierarchy of organization ID: " + accessingOrgId);
            }
            return oauthAppDO;
        } catch (OrgResourceHierarchyTraverseException e) {
            throw new IdentityOAuth2Exception("Error while retrieving application info for clientId: " + clientId +
                    " from organization hierarchy of organization ID: " + accessingOrgId, e);
        }
    }

    /**
     * Get Oauth application information.
     *
     * @param clientId       Client id of the application.
     * @param organizationId Organization Id of the application.
     * @return Oauth app information.
     * @throws IdentityOAuth2Exception Error while retrieving the application.
     */
    public static Optional<OAuthAppDO> getAppInformation(String clientId, String organizationId)
            throws IdentityOAuth2Exception {

        String tenantDomain;
        try {
            tenantDomain = OAuthComponentServiceHolder.getInstance().getOrganizationManager()
                    .resolveTenantDomain(organizationId);
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception("Error while resolving tenant domain for the organization ID: " +
                    organizationId, e);
        }

        OAuthAppDO oAuthAppDO = AppInfoCache.getInstance().getValueFromCache(clientId, tenantDomain);
        if (oAuthAppDO != null) {
            return Optional.of(oAuthAppDO);
        }
        try {
            oAuthAppDO = new OAuthAppDAO().getAppInformation(clientId, IdentityTenantUtil.getTenantId(tenantDomain));
            if (oAuthAppDO != null) {
                AppInfoCache.getInstance().addToCacheOnRead(clientId, oAuthAppDO, tenantDomain);
                return Optional.of(oAuthAppDO);
            }
            return Optional.empty();
        } catch (InvalidOAuthClientException e) {
            if (log.isDebugEnabled()) {
                log.debug("Application not found for clientId: " + clientId + " in tenantDomain: " +
                        tenantDomain, e);
            }
            return Optional.empty();
        }
    }

    /**
     * Get Oauth application information given an access token DO.
     *
     * @param accessTokenDO Access token data object.
     * @return Oauth app information.
     * @throws IdentityOAuth2Exception     Error while retrieving the application.
     * @throws InvalidOAuthClientException If an application not found for the given client ID.
     */
    public static OAuthAppDO getAppInformationByAccessTokenDO(AccessTokenDO accessTokenDO)
            throws IdentityOAuth2Exception, InvalidOAuthClientException {

        String clientId = accessTokenDO.getConsumerKey();

        OAuthAppDO oAuthAppDO = AppInfoCache.getInstance().getValueFromCache(clientId);
        if (oAuthAppDO == null) {
            oAuthAppDO = new OAuthAppDAO().getAppInformation(clientId, accessTokenDO);
            if (oAuthAppDO != null) {
                if (!AuthzUtil.isLegacyAuthzRuntime() && oAuthAppDO.getAppOwner() != null &&
                        StringUtils.isNotEmpty(oAuthAppDO.getAppOwner().getTenantDomain())) {
                    AppInfoCache.getInstance().addToCacheOnRead(clientId, oAuthAppDO,
                            oAuthAppDO.getAppOwner().getTenantDomain());
                } else {
                    AppInfoCache.getInstance().addToCacheOnRead(clientId, oAuthAppDO);
                }
            }
        }
        return oAuthAppDO;
    }

    /**
     * Get the tenant domain of an oauth application
     *
     * @param oAuthAppDO
     * @return
     */
    public static String getTenantDomainOfOauthApp(OAuthAppDO oAuthAppDO) {

        String tenantDomain = MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;
        if (oAuthAppDO != null && oAuthAppDO.getUser() != null) {
            tenantDomain = oAuthAppDO.getUser().getTenantDomain();
        }
        return tenantDomain;
    }

    /**
     * This is used to get the tenant domain of an application by clientId. Internally it uses the tenant present in
     * the carbon context.
     *
     * @param clientId Consumer key of Application.
     * @return Tenant Domain.
     * @throws IdentityOAuth2Exception     Error while retrieving the application.
     * @throws InvalidOAuthClientException If an application not found for the given client ID.
     */
    public static String getTenantDomainOfOauthApp(String clientId)
            throws IdentityOAuth2Exception, InvalidOAuthClientException {

        OAuthAppDO oAuthAppDO = getAppInformationByClientId(clientId);
        return getTenantDomainOfOauthApp(oAuthAppDO);
    }

    /**
     * This is used to get the tenant domain of an application by clientId. Internally it uses the tenant present in
     * the carbon context.
     *
     * @param clientId Consumer key of Application.
     * @return Tenant Domain.
     * @throws IdentityOAuth2Exception     Error while retrieving the application.
     * @throws InvalidOAuthClientException If an application not found for the given client ID.
     */
    public static String getTenantDomainOfOauthApp(String clientId, String tenantDomain)
            throws IdentityOAuth2Exception, InvalidOAuthClientException {

        String accessingOrgId = PrivilegedCarbonContext.getThreadLocalCarbonContext().getAccessingOrganizationId();
        OAuthAppDO oAuthAppDO;
        if (StringUtils.isNotEmpty(accessingOrgId)) {
            oAuthAppDO = getAppInformationFromOrgHierarchy(clientId, accessingOrgId);
        } else {
            oAuthAppDO = getAppInformationByClientId(clientId, tenantDomain);
        }
        return getTenantDomainOfOauthApp(oAuthAppDO);
    }

    /**
     * Get all the OAuth applications for the client ID.
     *
     * @param clientId Client ID.
     * @return Array of OAuthApp data objects.
     * @throws IdentityOAuth2Exception     If an error occurred while retrieving the applications.
     * @throws InvalidOAuthClientException If an application not found for the given client ID.
     */
    public static OAuthAppDO[] getAppsForClientId(String clientId)
            throws IdentityOAuth2Exception, InvalidOAuthClientException {

        return new OAuthAppDAO().getAppsForConsumerKey(clientId);
    }

    /**
     * Get the client secret of the application.
     * This method is deprecated as it uses the tenant present in thread local to retrieve the client.
     * Use {@link #getClientSecret(String, String)} instead.
     *
     * @param consumerKey Consumer Key provided by the user.
     * @return Consumer Secret.
     * @throws IdentityOAuth2Exception     Error when loading the application.
     * @throws InvalidOAuthClientException Error when loading the application.
     */
    @Deprecated
    public static String getClientSecret(String consumerKey) throws IdentityOAuth2Exception,
            InvalidOAuthClientException {

        OAuthAppDO oAuthAppDO = getAppInformationByClientId(consumerKey);
        if (oAuthAppDO == null) {
            throw new InvalidOAuthClientException("Unable to retrieve app information for consumer key: "
                    + consumerKey);
        }
        return oAuthAppDO.getOauthConsumerSecret();
    }

    /**
     * Get the client secret of the application.
     *
     * @param consumerKey  Consumer Key provided by the user.
     * @param tenantDomain Tenant domain of the application.
     * @return Consumer Secret.
     * @throws IdentityOAuth2Exception     Error when loading the application.
     * @throws InvalidOAuthClientException Error when loading the application.
     */
    public static String getClientSecret(String consumerKey, String tenantDomain) throws IdentityOAuth2Exception,
            InvalidOAuthClientException {

        OAuthAppDO oAuthAppDO = getAppInformationByClientId(consumerKey, tenantDomain);
        if (oAuthAppDO == null) {
            throw new InvalidOAuthClientException("Unable to retrieve app information for consumer key: "
                    + consumerKey + " and tenant: " + tenantDomain);
        }
        return oAuthAppDO.getOauthConsumerSecret();
    }

    /**
     * This method map signature algorithm define in identity.xml to nimbus
     * signature algorithm
     *
     * @param signatureAlgorithm name of the signature algorithm
     * @return mapped JWSAlgorithm name
     * @throws IdentityOAuth2Exception
     */
    @Deprecated
    public static String mapSignatureAlgorithm(String signatureAlgorithm) throws IdentityOAuth2Exception {

        return mapSignatureAlgorithmForJWSAlgorithm(signatureAlgorithm).getName();
    }

    /**
     * This method maps the encryption algorithm name defined in identity.xml to a respective
     * nimbus encryption algorithm.
     *
     * @param encryptionAlgorithm name of the encryption algorithm
     * @return mapped JWEAlgorithm
     * @throws IdentityOAuth2Exception
     */
    public static JWEAlgorithm mapEncryptionAlgorithmForJWEAlgorithm(String encryptionAlgorithm)
            throws IdentityOAuth2Exception {

        // Parse method in JWEAlgorithm is used to get a JWEAlgorithm object from the algorithm name.
        JWEAlgorithm jweAlgorithm = JWEAlgorithm.parse(encryptionAlgorithm);

        // Parse method returns a new JWEAlgorithm with requirement set to null if unknown algorithm name is passed.
        if (jweAlgorithm.getRequirement() != null) {
            return jweAlgorithm;
        } else {
            throw new IdentityOAuth2Exception("Unsupported Encryption Algorithm: " + encryptionAlgorithm);
        }
    }

    /**
     * This method maps the encryption method name defined in identity.xml to a respective nimbus
     * encryption method.
     *
     * @param encryptionMethod name of the encryption method
     * @return mapped EncryptionMethod
     * @throws IdentityOAuth2Exception
     */
    public static EncryptionMethod mapEncryptionMethodForJWEAlgorithm(String encryptionMethod)
            throws IdentityOAuth2Exception {

        // Parse method in EncryptionMethod is used to get a EncryptionMethod object from the method name.
        EncryptionMethod method = EncryptionMethod.parse(encryptionMethod);

        // Parse method returns a new EncryptionMethod with requirement set to null if unknown method name is passed.
        if (method.getRequirement() != null) {
            return method;
        } else {
            log.error("Unsupported Encryption Method in identity.xml");
            throw new IdentityOAuth2Exception("Unsupported Encryption Method: " + encryptionMethod);
        }
    }

    /**
     * This method map signature algorithm define in identity.xml to nimbus
     * signature algorithm
     *
     * @param signatureAlgorithm name of the signature algorithm
     * @return mapped JWSAlgorithm
     * @throws IdentityOAuth2Exception
     */
    public static JWSAlgorithm mapSignatureAlgorithmForJWSAlgorithm(String signatureAlgorithm)
            throws IdentityOAuth2Exception {

        if (NONE.equalsIgnoreCase(signatureAlgorithm)) {
            return new JWSAlgorithm(JWSAlgorithm.NONE.getName());
        } else if (SHA256_WITH_RSA.equals(signatureAlgorithm)) {
            return JWSAlgorithm.RS256;
        } else if (SHA384_WITH_RSA.equals(signatureAlgorithm) || RS384.equals(signatureAlgorithm)) {
            return JWSAlgorithm.RS384;
        } else if (SHA512_WITH_RSA.equals(signatureAlgorithm)) {
            return JWSAlgorithm.RS512;
        } else if (SHA256_WITH_HMAC.equals(signatureAlgorithm)) {
            return JWSAlgorithm.HS256;
        } else if (SHA384_WITH_HMAC.equals(signatureAlgorithm)) {
            return JWSAlgorithm.HS384;
        } else if (SHA512_WITH_HMAC.equals(signatureAlgorithm)) {
            return JWSAlgorithm.HS512;
        } else if (SHA256_WITH_EC.equals(signatureAlgorithm) || ES256.equals(signatureAlgorithm)) {
            return JWSAlgorithm.ES256;
        } else if (SHA384_WITH_EC.equals(signatureAlgorithm) || ES384.equals(signatureAlgorithm)) {
            return JWSAlgorithm.ES384;
        } else if (SHA512_WITH_EC.equals(signatureAlgorithm)) {
            return JWSAlgorithm.ES512;
        } else if (SHA256_WITH_PS.equals(signatureAlgorithm) || PS256.equals(signatureAlgorithm)) {
            return JWSAlgorithm.PS256;
        } else {
            log.error("Unsupported Signature Algorithm in identity.xml");
            throw new IdentityOAuth2Exception("Unsupported Signature Algorithm in identity.xml");
        }
    }

    /**
     * Check if audiences are enabled by reading configuration file at server startup.
     *
     * @return
     */
    public static boolean checkAudienceEnabled() {

        boolean isAudienceEnabled = false;
        IdentityConfigParser configParser = IdentityConfigParser.getInstance();
        OMElement oauthElem = configParser.getConfigElement(CONFIG_ELEM_OAUTH);

        if (oauthElem == null) {
            log.warn("Error in OAuth Configuration. OAuth element is not available.");
            return isAudienceEnabled;
        }
        OMElement configOpenIDConnect = oauthElem
                .getFirstChildWithName(new QName(IdentityCoreConstants.IDENTITY_DEFAULT_NAMESPACE, OPENID_CONNECT));

        if (configOpenIDConnect == null) {
            log.warn("Error in OAuth Configuration. OpenID element is not available.");
            return isAudienceEnabled;
        }
        OMElement configAudience = configOpenIDConnect.getFirstChildWithName(
                new QName(IdentityCoreConstants.IDENTITY_DEFAULT_NAMESPACE, ENABLE_OPENID_CONNECT_AUDIENCES));

        if (configAudience != null) {
            String configAudienceValue = configAudience.getText();
            if (StringUtils.isNotBlank(configAudienceValue)) {
                isAudienceEnabled = Boolean.parseBoolean(configAudienceValue);
            }
        }
        return isAudienceEnabled;
    }

    /**
     * Generate the unique user domain value in the format of "FEDERATED:idp_name".
     *
     * @param authenticatedIDP : Name of the IDP, which authenticated the user.
     * @return
     */
    public static String getFederatedUserDomain(String authenticatedIDP) {

        if (IdentityUtil.isNotBlank(authenticatedIDP)) {
            return OAuthConstants.UserType.FEDERATED_USER_DOMAIN_PREFIX +
                    OAuthConstants.UserType.FEDERATED_USER_DOMAIN_SEPARATOR + authenticatedIDP;
        } else {
            return OAuthConstants.UserType.FEDERATED_USER_DOMAIN_PREFIX;
        }
    }

    /**
     * Validate Id token signature
     *
     * @param idToken Id token
     * @return validation state
     */
    public static boolean validateIdToken(String idToken) {

        boolean isJWTSignedWithSPKey = OAuthServerConfiguration.getInstance().isJWTSignedWithSPKey();
        String tenantDomain;
        try {
            SignedJWT signedJWTIdToken = SignedJWT.parse(idToken);
            IdentityUtil.validateJWTDepth(idToken);
            String clientId = signedJWTIdToken.getJWTClaimsSet().getAudience().get(0);
            if (isJWTSignedWithSPKey) {
                OAuthAppDO oAuthAppDO = OAuth2Util.getAppInformationByClientId(clientId);
                tenantDomain = OAuth2Util.getTenantDomainOfOauthApp(oAuthAppDO);
            } else {
                //It is not sending tenant domain with the subject in id_token by default, So to work this as
                //expected, need to enable the option "Use tenant domain in local subject identifier" in SP config
                tenantDomain =
                        MultitenantUtils.getTenantDomain(SignedJWT.parse(idToken).getJWTClaimsSet().getSubject());
            }
            if (StringUtils.isEmpty(tenantDomain)) {
                return false;
            }
            RSAPublicKey publicKey = (RSAPublicKey) IdentityKeyStoreResolver.getInstance().getCertificate(tenantDomain,
                    IdentityKeyStoreResolverConstants.InboundProtocol.OAUTH).getPublicKey();
            SignedJWT signedJWT = SignedJWT.parse(idToken);
            JWSVerifier verifier = new RSASSAVerifier(publicKey);

            return signedJWT.verify(verifier);
        } catch (JOSEException | ParseException e) {
            if (log.isDebugEnabled()) {
                log.debug("Error occurred while validating id token signature.");
            }
            return false;
        } catch (Exception e) {
            log.error("Error occurred while validating id token signature.");
            return false;
        }
    }

    /**
     * This method maps signature algorithm define in identity.xml to digest algorithms to generate the at_hash
     *
     * @param signatureAlgorithm
     * @return the mapped digest algorithm
     * @throws IdentityOAuth2Exception
     */
    public static String mapDigestAlgorithm(Algorithm signatureAlgorithm) throws IdentityOAuth2Exception {

        if (JWSAlgorithm.RS256.equals(signatureAlgorithm) || JWSAlgorithm.HS256.equals(signatureAlgorithm) ||
                JWSAlgorithm.ES256.equals(signatureAlgorithm) || JWSAlgorithm.PS256.equals(signatureAlgorithm)) {
            return SHA256;
        } else if (JWSAlgorithm.RS384.equals(signatureAlgorithm) || JWSAlgorithm.HS384.equals(signatureAlgorithm) ||
                JWSAlgorithm.ES384.equals(signatureAlgorithm)) {
            return SHA384;
        } else if (JWSAlgorithm.RS512.equals(signatureAlgorithm) || JWSAlgorithm.HS512.equals(signatureAlgorithm) ||
                JWSAlgorithm.ES512.equals(signatureAlgorithm)) {
            return SHA512;
        } else {
            throw new RuntimeException("Provided signature algorithm: " + signatureAlgorithm +
                    " is not supported");
        }
    }

    /**
     * This is the generic Encryption function which calls algorithm specific encryption function
     * depending on the algorithm name.
     *
     * @param jwtClaimsSet        contains JWT body
     * @param encryptionAlgorithm JWT encryption algorithm
     * @param spTenantDomain      Service provider tenant domain
     * @param clientId            ID of the client
     * @return encrypted JWT token
     * @throws IdentityOAuth2Exception
     * @deprecated replaced by
     * {@link #encryptJWT(JWTClaimsSet, JWSAlgorithm, String, JWEAlgorithm, EncryptionMethod, String, String)}
     */
    @Deprecated
    public static JWT encryptJWT(JWTClaimsSet jwtClaimsSet, JWEAlgorithm encryptionAlgorithm,
                                 EncryptionMethod encryptionMethod, String spTenantDomain, String clientId)
            throws IdentityOAuth2Exception {

        if (isRSAAlgorithm(encryptionAlgorithm)) {
            return encryptWithRSA(jwtClaimsSet, encryptionAlgorithm, encryptionMethod, spTenantDomain, clientId);
        } else {
            throw new RuntimeException("Provided encryption algorithm: " + encryptionAlgorithm +
                    " is not supported");
        }
    }

    /**
     * This is the generic Encryption function which calls algorithm specific encryption function
     * depending on the algorithm name.
     *
     * @param jwtClaimsSet        JwtClaimsSet to encrypt
     * @param signatureAlgorithm  Signature algorithm
     * @param signingTenantDomain Tenant Domain for signing
     * @param encryptionAlgorithm JWT encryption algorithm
     * @param spTenantDomain      Service provider tenant domain
     * @param clientId            ID of the client
     * @return encrypted JWT token
     * @throws IdentityOAuth2Exception
     */
    public static JWT encryptJWT(JWTClaimsSet jwtClaimsSet, JWSAlgorithm signatureAlgorithm, String signingTenantDomain,
                                 JWEAlgorithm encryptionAlgorithm, EncryptionMethod encryptionMethod,
                                 String spTenantDomain, String clientId)
            throws IdentityOAuth2Exception {

        if (isSupportedAlgorithm(encryptionAlgorithm)) {
            if (log.isDebugEnabled()) {
                log.debug(String.format("Signing JWT before encryption using the algorithm: %s ."
                        , signatureAlgorithm));
            }
            SignedJWT signedJwt = (SignedJWT) OAuth2Util.signJWT(jwtClaimsSet, signatureAlgorithm, signingTenantDomain);
            if (log.isDebugEnabled()) {
                log.debug(String.format("Encrypting JWT using encryption algorithm: %s .", encryptionAlgorithm));
            }
            return encryptWithSPCertificate(signedJwt, encryptionAlgorithm, encryptionMethod, spTenantDomain, clientId);
        } else {
            throw new RuntimeException("Provided encryption algorithm: " + encryptionAlgorithm +
                    " is not supported");
        }
    }

    /**
     * Encrypt JWT id token using RSA algorithm.
     *
     * @param jwtClaimsSet        contains JWT body
     * @param encryptionAlgorithm JWT signing algorithm
     * @param spTenantDomain      Service provider tenant domain
     * @param clientId            ID of the client
     * @return encrypted JWT token
     * @throws IdentityOAuth2Exception
     * @deprecated replaced by {@link #encryptWithSPCertificate(
     *                                  SignedJWT, JWEAlgorithm, EncryptionMethod, String, String)}
     */
    @Deprecated
    private static JWT encryptWithRSA(JWTClaimsSet jwtClaimsSet, JWEAlgorithm encryptionAlgorithm,
                                      EncryptionMethod encryptionMethod, String spTenantDomain, String clientId)
            throws IdentityOAuth2Exception {

        if (StringUtils.isBlank(spTenantDomain)) {
            spTenantDomain = MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;
            if (log.isDebugEnabled()) {
                log.debug("Assigned super tenant domain as signing domain when encrypting id token for " +
                        "client_id: " + clientId);
            }
        }
        String jwksUri = getSPJwksUrl(clientId, spTenantDomain);
        Certificate publicCert;
        String thumbPrint;

        if (StringUtils.isBlank(jwksUri)) {
            if (log.isDebugEnabled()) {
                log.debug(String.format("Jwks uri is not configured for the service provider associated with " +
                        "client_id: %s. Checking for x509 certificate", clientId));
            }
            publicCert = getX509CertOfOAuthApp(clientId, spTenantDomain);
            thumbPrint = getThumbPrint(publicCert);

        } else {
            if (log.isDebugEnabled()) {
                log.debug(String.format("Fetching public keys for the client %s from jwks uri %s", clientId, jwksUri));
            }
            publicCert = getPublicCertFromJWKS(jwksUri);
            thumbPrint = getJwkThumbPrint(publicCert);
        }
        Key publicKey = publicCert.getPublicKey();
        return encryptWithPublicKey(publicKey, jwtClaimsSet, encryptionAlgorithm, encryptionMethod,
                spTenantDomain, clientId, thumbPrint);
    }

    /**
     * Encrypt JWT id token using RSA algorithm.
     *
     * @param signedJwt           contains signed JWT body
     * @param encryptionAlgorithm JWT encryption algorithm
     * @param encryptionMethod    JWT encryption method
     * @param spTenantDomain      Service provider tenant domain
     * @param clientId            ID of the client
     * @return encrypted JWT token
     * @throws IdentityOAuth2Exception
     */
    private static JWT encryptWithSPCertificate(SignedJWT signedJwt, JWEAlgorithm encryptionAlgorithm,
                                      EncryptionMethod encryptionMethod, String spTenantDomain, String clientId)
            throws IdentityOAuth2Exception {

        try {
            if (StringUtils.isBlank(spTenantDomain)) {
                spTenantDomain = MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;
                if (log.isDebugEnabled()) {
                    log.debug(String.format("Assigned super tenant domain as signing domain when encrypting id token " +
                            "for client_id: %s .", clientId));
                }
            }
            String jwksUri = getSPJwksUrl(clientId, spTenantDomain);

            if (StringUtils.isBlank(jwksUri)) {
                if (log.isDebugEnabled()) {
                    log.debug(String.format("Jwks uri is not configured for the service provider associated with " +
                            "client_id: %s , Checking for x509 certificate.", clientId));
                }
                return encryptUsingSPX509Certificate(signedJwt, encryptionAlgorithm, encryptionMethod, spTenantDomain,
                        clientId);
            } else {
                if (log.isDebugEnabled()) {
                    log.debug(String.format("Jwks uri is configured for the service provider associated with" +
                            " client %s from jwks uri %s .", clientId, jwksUri));
                }
                return encryptUsingJwksPublicKey(signedJwt, encryptionAlgorithm, encryptionMethod, spTenantDomain,
                        clientId, jwksUri);
            }

        } catch (JOSEException | ParseException e) {
            throw new IdentityOAuth2Exception("Error occurred while encrypting JWT for the client_id: " + clientId
                    + " with the tenant domain: " + spTenantDomain, e);
        }
    }

    /**
     * Encrypt jwt using service provider's configured X509 certificate
     *
     * @param signedJwt           contains signed JWT body
     * @param encryptionAlgorithm JWT signing algorithm
     * @param encryptionMethod    Encryption method
     * @param spTenantDomain      Service provider tenant domain
     * @param clientId            ID of the client
     * @return
     * @throws IdentityOAuth2Exception
     */
    private static JWT encryptUsingSPX509Certificate(SignedJWT signedJwt, JWEAlgorithm encryptionAlgorithm,
                                                     EncryptionMethod encryptionMethod, String spTenantDomain,
                                                     String clientId) throws IdentityOAuth2Exception {

        Certificate publicCert = getX509CertOfOAuthApp(clientId, spTenantDomain);
        if (publicCert == null) {
            throw new IdentityOAuth2Exception("Error while retrieving X509 cert from oauth app with "
                    + "client_id: " + clientId + " of tenantDomain: " + spTenantDomain);
        }
        Key publicKey = publicCert.getPublicKey();
        if (publicKey == null) {
            throw new IdentityOAuth2Exception("Error while retrieving public key from X509 cert of oauth app with "
                    + "client_id: " + clientId + " of tenantDomain: " + spTenantDomain);
        }
        String kid = getThumbPrint(publicCert);
        return encryptWithPublicKey(publicKey, signedJwt, encryptionAlgorithm, encryptionMethod,
                spTenantDomain, clientId, kid);
    }

    /**
     * Encrypt jwt using publickey fetched from jwks
     *
     * @param signedJwt           contains signed JWT body
     * @param encryptionAlgorithm JWT signing algorithm
     * @param encryptionMethod    Encryption method
     * @param spTenantDomain      Service provider tenant domain
     * @param clientId            ID of the client
     * @param jwksUri             jwks url
     * @return
     * @throws IdentityOAuth2Exception
     * @throws JOSEException
     * @throws ParseException
     */
    private static JWT encryptUsingJwksPublicKey(SignedJWT signedJwt, JWEAlgorithm encryptionAlgorithm,
                                                 EncryptionMethod encryptionMethod, String spTenantDomain,
                                                 String clientId, String jwksUri)
            throws IdentityOAuth2Exception, JOSEException, ParseException {

        JWK encryptionJwk = getEncryptionJWKFromJWKS(jwksUri, encryptionAlgorithm);
        Key publicKey = RSAKey.parse(encryptionJwk.toJSONString()).toRSAPublicKey();
        String kid = getKidValueFromJwk(encryptionJwk);
        return encryptWithPublicKey(publicKey, signedJwt, encryptionAlgorithm, encryptionMethod,
                spTenantDomain, clientId, kid);
    }

    /**
     * Get kid value from the jwk
     *
     * @param encryptionJwk Encryption jwk
     * @return
     */
    private static String getKidValueFromJwk(JWK encryptionJwk) {

        String kid;
        Certificate publicCert;
        if (encryptionJwk.getKeyID() != null) {
            if (log.isDebugEnabled()) {
                log.debug(String.format("Kid value is available in jwk %s .", encryptionJwk.getKeyID()));
            }
            kid = encryptionJwk.getKeyID();
        } else {
            if (log.isDebugEnabled()) {
                log.debug("Kid value is not available in jwk, attempting to set x5c thumbprint as kid.");
            }
            try {
                publicCert = getPublicCertFromJWK(encryptionJwk);
                kid = getJwkThumbPrint(publicCert);
            } catch (IdentityOAuth2Exception e) {
                log.error("Failed to set x5c thumbprint as kid value.", e);
                kid = null;
            }
        }
        return kid;
    }

    /**
     * Get encryption jwk from JWKS list when JWKS Uri is given.
     *
     * @param jwksUri             - JWKS Uri
     * @param encryptionAlgorithm encryption algorithm
     * @return - encryption JWK from the jwks url
     * @throws IdentityOAuth2Exception - IdentityOAuth2Exception
     */
    private static JWK getEncryptionJWKFromJWKS(String jwksUri, JWEAlgorithm encryptionAlgorithm)
            throws IdentityOAuth2Exception {

        if (log.isDebugEnabled()) {
            log.debug(String.format("Attempting to retrieve encryption jwk from the Jwks uri: %s , algorithm : %s",
                    jwksUri, encryptionAlgorithm));
        }
        try {
            JWKSet publicKeys = JWKSet.load(new URL(jwksUri));
            // Get the first key, use as enc and alg from the list
            JWKMatcher keyMatcherWithAlgAndEncryptionUse =
                    new JWKMatcher.Builder().algorithm(encryptionAlgorithm).keyUse(KeyUse.ENCRYPTION).build();
            List<JWK> jwkList = new JWKSelector(keyMatcherWithAlgAndEncryptionUse).select(publicKeys);

            if (jwkList.isEmpty()) {
                // If empty, then get the first key, use as enc from the list
                JWKMatcher keyMatcherWithEncryptionUse = new JWKMatcher.Builder().keyUse(KeyUse.ENCRYPTION).build();
                jwkList = new JWKSelector(keyMatcherWithEncryptionUse).select(publicKeys);

                if (jwkList.isEmpty()) {
                    // failover defaults to ->, then get the first key, use as sig from the list
                    JWKMatcher keyMatcherWithSignatureUse = new JWKMatcher.Builder().keyUse(KeyUse.SIGNATURE).build();
                    jwkList = new JWKSelector(keyMatcherWithSignatureUse).select(publicKeys);
                }
            }

            if (jwkList.isEmpty()) {
                throw new IdentityOAuth2Exception(String.format("Failed to retrieve valid jwk from " +
                        "jwks uri: %s, algorithm : %s ", jwksUri, encryptionAlgorithm));
            } else {
                return jwkList.get(0);
            }
        } catch (ParseException | IOException e) {
            throw new IdentityOAuth2Exception(String.format("Failed to retrieve jwk from jwks uri: %s, algorithm : %s",
                    jwksUri, encryptionAlgorithm), e);
        }
    }

    /**
     * Get public certificate from JWK
     *
     * @param jwk
     * @return
     * @throws IdentityOAuth2Exception
     */
    private static X509Certificate getPublicCertFromJWK(JWK jwk) throws IdentityOAuth2Exception {

        if (log.isDebugEnabled()) {
            log.debug(String.format("Attempting to retrieve public certificate from the Jwk kid: %s ."
                    , jwk.getKeyID()));
        }
        X509Certificate certificate;
        if (jwk != null && jwk.getParsedX509CertChain() != null) {
            certificate = jwk.getParsedX509CertChain().get(0);
            if (log.isDebugEnabled()) {
                log.debug(String.format("Retrieved the public signing certificate successfully from the " +
                        "jwk : %s .", jwk));
            }
            return certificate;
        }
        throw new IdentityOAuth2Exception("Failed to retrieve public certificate from jwk due to null.");
    }

    /**
     * Encrypt the JWT token with with given public key.
     *
     * @param publicKey           public key used to encrypt
     * @param jwtClaimsSet        contains JWT body
     * @param encryptionAlgorithm JWT signing algorithm
     * @param spTenantDomain      Service provider tenant domain
     * @param clientId            ID of the client
     * @param thumbPrint          value used as 'kid'
     * @return encrypted JWT token
     * @throws IdentityOAuth2Exception
     * @deprecated replaced by
     * {@link #encryptWithPublicKey(Key, SignedJWT, JWEAlgorithm, EncryptionMethod, String, String, String)}
     */
    @Deprecated
    private static JWT encryptWithPublicKey(Key publicKey, JWTClaimsSet jwtClaimsSet,
                                            JWEAlgorithm encryptionAlgorithm, EncryptionMethod encryptionMethod,
                                            String spTenantDomain, String clientId,
                                            String thumbPrint) throws IdentityOAuth2Exception {

        JWEHeader.Builder headerBuilder = new JWEHeader.Builder(encryptionAlgorithm, encryptionMethod);

        try {
            headerBuilder.keyID(thumbPrint);
            JWEHeader header = headerBuilder.build();
            EncryptedJWT encryptedJWT = new EncryptedJWT(header, jwtClaimsSet);

            if (log.isDebugEnabled()) {
                log.debug("Encrypting JWT using the algorithm: " + encryptionAlgorithm + ", method: " +
                        encryptionMethod + ", tenant: " + spTenantDomain + " & header: " + header.toString());
            }

            JWEEncrypter encrypter = new RSAEncrypter((RSAPublicKey) publicKey);
            encryptedJWT.encrypt(encrypter);
            return encryptedJWT;
        } catch (JOSEException e) {
            throw new IdentityOAuth2Exception("Error occurred while encrypting JWT for the client_id: " + clientId
                    + " with the tenant domain: " + spTenantDomain, e);
        }
    }

    /**
     * Encrypt the JWT token with given public key.
     *
     * @param publicKey           public key used to encrypt
     * @param signedJwt           contains signed JWT body
     **@param encryptionAlgorithm JWT encryption algorithm
     * @param encryptionMethod    JWT encryption Method
     * @param spTenantDomain      Service provider tenant domain
     * @param clientId            ID of the client
     * @param kid                 value used as 'kid'
     * @return encrypted JWT token
     * @throws IdentityOAuth2Exception
     */
    private static JWT encryptWithPublicKey(Key publicKey, SignedJWT signedJwt,
                                            JWEAlgorithm encryptionAlgorithm, EncryptionMethod encryptionMethod,
                                            String spTenantDomain, String clientId,
                                            String kid) throws IdentityOAuth2Exception {

        JWEHeader.Builder headerBuilder = new JWEHeader.Builder(encryptionAlgorithm, encryptionMethod);

        try {
            if (StringUtils.isNotBlank(kid)) {
                headerBuilder.keyID(kid);
            }
            headerBuilder.contentType(JWT); // Required to indicate nested JWT.
            JWEHeader header = headerBuilder.build();

            JWEObject jweObject = new JWEObject(header, new Payload(signedJwt));
            // Encrypt with the recipient's public key validating the encrypter type
            jweObject.encrypt(validateEncrypterMode(encryptionAlgorithm, publicKey));

            EncryptedJWT encryptedJWT = EncryptedJWT.parse(jweObject.serialize());

            if (log.isDebugEnabled()) {
                log.debug("Encrypting JWT using the algorithm: " + encryptionAlgorithm + ", method: " +
                        encryptionMethod + ", tenant: " + spTenantDomain + " & header: " + header.toString());
            }

            return encryptedJWT;
        } catch (JOSEException | ParseException e) {
            throw new IdentityOAuth2Exception("Error occurred while encrypting JWT for the client_id: " + clientId
                    + " with the tenant domain: " + spTenantDomain, e);
        }
    }

    /**
     * Validate and get the Encrypter type.
     *
     * @param encryptionAlgorithm SP configured Encryption Algorithm
     * @param publicKey           public key
     * @return JWEEncrypter       encrypter type
     * @throws JOSEException
     */
    private static JWEEncrypter validateEncrypterMode(JWEAlgorithm encryptionAlgorithm, Key publicKey)
            throws JOSEException {

        if (log.isDebugEnabled()) {
            log.debug("Validating encrypter mode for algorithm: " + encryptionAlgorithm);
        }
        // Use built-in Nimbus Encryptor for supported algorithms
         if (JWEAlgorithm.ECDH_ES_A256KW.equals(encryptionAlgorithm) ||
                JWEAlgorithm.ECDH_ES_A192KW.equals(encryptionAlgorithm) ||
                JWEAlgorithm.ECDH_ES_A128KW.equals(encryptionAlgorithm)) {
            return new ECDHEncrypter((ECPublicKey) publicKey);
         }
        return new RSAEncrypter((RSAPublicKey) publicKey);
    }

    /**
     * Create JWSSigner using the server level configurations and return.
     *
     * @param privateKey RSA Private key.
     * @return JWSSigner
     */
    public static JWSSigner createJWSSigner(RSAPrivateKey privateKey) {

        boolean allowWeakKey = Boolean.parseBoolean(System.getProperty(ALLOW_WEAK_RSA_SIGNER_KEY));
        if (allowWeakKey && log.isDebugEnabled()) {
            log.debug("System flag 'allow_weak_rsa_signer_key' is  enabled. So weak keys (key length less than 2048) " +
                    " will be allowed for signing.");
        }
        return new RSASSASigner(privateKey, allowWeakKey);
    }

    /**
     * Generic Signing function
     *
     * @param jwtClaimsSet       contains JWT body
     * @param signatureAlgorithm JWT signing algorithm
     * @param tenantDomain       tenant domain
     * @return signed JWT token
     * @throws IdentityOAuth2Exception
     */
    public static JWT signJWT(JWTClaimsSet jwtClaimsSet, JWSAlgorithm signatureAlgorithm, String tenantDomain)
            throws IdentityOAuth2Exception {

        if (JWSAlgorithm.RS256.equals(signatureAlgorithm) || JWSAlgorithm.RS384.equals(signatureAlgorithm) ||
                JWSAlgorithm.RS512.equals(signatureAlgorithm) || JWSAlgorithm.PS256.equals(signatureAlgorithm)) {
            return signJWTWithRSA(jwtClaimsSet, signatureAlgorithm, tenantDomain);
        } else if (JWSAlgorithm.HS256.equals(signatureAlgorithm) || JWSAlgorithm.HS384.equals(signatureAlgorithm) ||
                JWSAlgorithm.HS512.equals(signatureAlgorithm)) {
            // return signWithHMAC(jwtClaimsSet,jwsAlgorithm,request); implementation need to be done
            throw new RuntimeException("Provided signature algorithm: " + signatureAlgorithm +
                    " is not supported");
        } else {
            // return signWithEC(jwtClaimsSet,jwsAlgorithm,request); implementation need to be done
            throw new RuntimeException("Provided signature algorithm: " + signatureAlgorithm +
                    " is not supported");
        }
    }

    /**
     * sign JWT token from RSA algorithm
     *
     * @param jwtClaimsSet       contains JWT body
     * @param signatureAlgorithm JWT signing algorithm
     * @param tenantDomain       tenant domain
     * @return signed JWT token
     * @throws IdentityOAuth2Exception
     */
    //TODO: Can make this private after removing deprecated "signJWTWithRSA" methods in DefaultIDTokenBuilder
    public static JWT signJWTWithRSA(JWTClaimsSet jwtClaimsSet, JWSAlgorithm signatureAlgorithm, String tenantDomain)
            throws IdentityOAuth2Exception {

        try {
            if (StringUtils.isBlank(tenantDomain)) {
                tenantDomain = MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;
                if (log.isDebugEnabled()) {
                    log.debug("Assign super tenant domain as signing domain.");
                }
            }

            if (log.isDebugEnabled()) {
                log.debug("Signing JWT using the algorithm: " + signatureAlgorithm + " & key of the tenant: " +
                        tenantDomain);
            }

            Key privateKey = getPrivateKey(tenantDomain);
            JWSSigner signer = OAuth2Util.createJWSSigner((RSAPrivateKey) privateKey);
            JWSHeader.Builder headerBuilder = new JWSHeader.Builder((JWSAlgorithm) signatureAlgorithm);
            headerBuilder.keyID(getKID(getCertificate(tenantDomain), signatureAlgorithm, tenantDomain));
            Certificate certificate = getCertificate(tenantDomain);

            if (isJWTX5tHexifyingRequired()) {
                // Handle x5t.
                if (IdentityUtil.getProperty(JWT_X5T_ENABLED) == null) {
                    int tenantId = IdentityTenantUtil.getTenantId(tenantDomain);
                    headerBuilder.x509CertThumbprint(new Base64URL(getThumbPrint(tenantDomain, tenantId)));
                } else if (Boolean.parseBoolean(IdentityUtil.getProperty(JWT_X5T_ENABLED))) {
                    /* When x5t enable is set, set the hexified SHA-1 for x5t header parameter. */
                    headerBuilder.x509CertThumbprint(new Base64URL(getThumbPrintWithPrevAlgorithm(certificate, true)));
                }
                // Handle x5t#s256.
                if (OAuth2Util.isX5tS256Enabled()) {
                    String certThumbPrint = OAuth2Util.getThumbPrint(certificate, true);
                    headerBuilder.x509CertSHA256Thumbprint(new Base64URL(certThumbPrint));
                }
            } else {
                // Handle x5t.
                if (OAuth2Util.isX5tEnabled()) {
                    headerBuilder.x509CertThumbprint(new Base64URL(getThumbPrintWithPrevAlgorithm(certificate, false)));
                }
                // Handle x5t#s256.
                if (OAuth2Util.isX5tS256Enabled()) {
                    String certThumbPrint = OAuth2Util.getThumbPrint(certificate, false);
                    headerBuilder.x509CertSHA256Thumbprint(new Base64URL(certThumbPrint));
                }
            }
            SignedJWT signedJWT = new SignedJWT(headerBuilder.build(), jwtClaimsSet);
            signedJWT.sign(signer);
            return signedJWT;
        } catch (JOSEException e) {
            throw new IdentityOAuth2Exception("Error occurred while signing JWT", e);
        }
    }

    /**
     * Method to obtain the tenant's private key for OAuth2 protocol.
     * This could be the primary keystore private key, tenant keystore private key,
     * or a custom keystore private key.
     *
     * @param tenantDomain Tenant Domain as a String.
     * @return Private key for OAuth2 protocol in the tenant domain.
     * @throws IdentityOAuth2Exception When failed to obtain the private key for the requested tenant.
     */
    public static Key getPrivateKey(String tenantDomain) throws IdentityOAuth2Exception {
        try {
            return IdentityKeyStoreResolver.getInstance().getPrivateKey(
                    tenantDomain, IdentityKeyStoreResolverConstants.InboundProtocol.OAUTH);
        } catch (IdentityKeyStoreResolverException e) {
            throw new IdentityOAuth2Exception("Error while obtaining private key", e);
        }
    }

    public static Key getPrivateKey(String tenantDomain, int tenantId) throws IdentityOAuth2Exception {

        return getPrivateKey(tenantDomain);
    }

    /**
     * Helper method to add algo into to JWT_HEADER to signature verification.
     *
     * @param certThumbprint
     * @param signatureAlgorithm
     * @return
     */
    public static String getKID(String certThumbprint, JWSAlgorithm signatureAlgorithm) {

        return certThumbprint + "_" + signatureAlgorithm.toString();
    }

    /**
     * Method to obtain 'kid' value for the signing key to be included the JWT header.
     *
     * @param certificate        Signing Certificate.
     * @param signatureAlgorithm relevant signature algorithm.
     * @return KID value as a String.
     */
    public static String getKID(Certificate certificate, JWSAlgorithm signatureAlgorithm, String tenantDomain)
            throws IdentityOAuth2Exception {

        return OAuth2ServiceComponentHolder.getKeyIDProvider().getKeyId(certificate, signatureAlgorithm, tenantDomain);
    }

    /**
     * Method to obtain 'kid' value generated with SHA-1 alg for the signing key to be included the JWT header.
     *
     * @param certificate        Signing Certificate.
     * @param signatureAlgorithm relevant signature algorithm.
     * @return KID value as a String.
     * @throws IdentityOAuth2Exception
     */
    public static String getPreviousKID(Certificate certificate, JWSAlgorithm signatureAlgorithm, String tenantDomain)
            throws IdentityOAuth2Exception {

        return OAuth2ServiceComponentHolder.getKeyIDProvider()
                .getPreviousKeyId(certificate, signatureAlgorithm, tenantDomain);
    }

    /**
     * Helper method to add public certificate to JWT_HEADER to signature verification.
     *
     * @param tenantDomain
     * @param tenantId
     * @throws IdentityOAuth2Exception
     */
    public static String getThumbPrint(String tenantDomain, int tenantId) throws IdentityOAuth2Exception {

        try {

            Certificate certificate = getCertificate(tenantDomain, tenantId);

            // TODO: maintain a hashmap with tenants' pubkey thumbprints after first initialization
            return getThumbPrint(certificate);

        } catch (Exception e) {
            String error = "Error in obtaining certificate for tenant " + tenantDomain;
            throw new IdentityOAuth2Exception(error, e);
        }
    }

    /**
     * Helper method to add public certificate to JWT_HEADER to signature verification.
     * This creates thumbPrints directly from given certificates
     *
     * @param certificate
     * @param alias
     * @return
     * @throws IdentityOAuth2Exception
     */
    public static String getThumbPrint(Certificate certificate, String alias) throws IdentityOAuth2Exception {

        return getThumbPrint(certificate);
    }

    /**
     * Method to obtain certificate thumbprint with default SHA-256 algorithm.
     *
     * @param certificate java.security.cert type certificate.
     * @return Certificate thumbprint as a String.
     * @throws IdentityOAuth2Exception When failed to obtain the thumbprint.
     */
    public static String getThumbPrint(Certificate certificate) throws IdentityOAuth2Exception {

        return getThumbPrintWithAlgorithm(certificate, KID_HASHING_ALGORITHM, true);
    }

    /**
     * Method to obtain certificate thumbprint with default SHA-256 algorithm hexified or not.
     *
     * @param certificate java.security.cert type certificate.
     * @return Certificate thumbprint as a String.
     * @param requireHexifying True, if thumbprint needs to be hexified before encoding.
     * @throws IdentityOAuth2Exception When failed to obtain the thumbprint.
     */
    public static String getThumbPrint(Certificate certificate, boolean requireHexifying)
            throws IdentityOAuth2Exception {

        return getThumbPrintWithAlgorithm(certificate, KID_HASHING_ALGORITHM, requireHexifying);
    }

    public static String getThumbPrintWithPrevAlgorithm(Certificate certificate)
            throws IdentityOAuth2Exception {

        return getThumbPrintWithAlgorithm(certificate, PREVIOUS_KID_HASHING_ALGORITHM, true);
    }

    /**
     * Method to obtain certificate thumbprint with SHA-1 algorithm.
     *
     * @param certificate      java.security.cert type certificate.
     * @param requireHexifying True, if thumbprint needs to be hexified before encoding. It should not be hexified
     *                         if used for the x5t value.
     * @return Certificate thumbprint as a String.
     * @throws IdentityOAuth2Exception When failed to obtain the thumbprint.
     */
    public static String getThumbPrintWithPrevAlgorithm(Certificate certificate, boolean requireHexifying)
            throws IdentityOAuth2Exception {

        return getThumbPrintWithAlgorithm(certificate, PREVIOUS_KID_HASHING_ALGORITHM, requireHexifying);
    }

    private static String getThumbPrintWithAlgorithm(Certificate certificate, String algorithm,
                                                     boolean requireHexifying) throws IdentityOAuth2Exception {

        try {
            MessageDigest digestValue = MessageDigest.getInstance(algorithm);
            byte[] der = certificate.getEncoded();
            digestValue.update(der);
            byte[] digestInBytes = digestValue.digest();
            String thumbprint;
            if (requireHexifying) {
                thumbprint = new String(new Base64(0, null, true).encode(
                        hexify(digestInBytes).getBytes(Charsets.UTF_8)), Charsets.UTF_8);
            } else {
                thumbprint = new String(new Base64(0, null, true).encode(digestInBytes), Charsets.UTF_8);
            }
            if (log.isDebugEnabled()) {
                log.debug(String.format("Thumbprint value: %s calculated for Certificate: %s using algorithm: %s",
                        thumbprint, certificate, digestValue.getAlgorithm()));
            }
            return thumbprint;
        } catch (CertificateEncodingException e) {
            String error = "Error occurred while encoding thumbPrint from certificate.";
            throw new IdentityOAuth2Exception(error, e);
        } catch (NoSuchAlgorithmException e) {
            String error = String.format("Error in obtaining %s thumbprint from certificate.", algorithm);
            throw new IdentityOAuth2Exception(error, e);
        }
    }

    private static boolean isRSAAlgorithm(JWEAlgorithm algorithm) {

        return (JWEAlgorithm.RSA_OAEP.equals(algorithm) || JWEAlgorithm.RSA1_5.equals(algorithm) ||
                JWEAlgorithm.RSA_OAEP_256.equals(algorithm));
    }

    private static boolean isSupportedAlgorithm(JWEAlgorithm algorithm) {

        return (JWEAlgorithm.ECDH_ES_A128KW.equals(algorithm) || JWEAlgorithm.ECDH_ES_A192KW.equals(algorithm) ||
                JWEAlgorithm.ECDH_ES_A256KW.equals(algorithm) || JWEAlgorithm.RSA_OAEP.equals(algorithm) ||
                JWEAlgorithm.RSA1_5.equals(algorithm) || JWEAlgorithm.RSA_OAEP_256.equals(algorithm) ||
                JWEAlgorithm.RSA_OAEP_384.equals(algorithm) || JWEAlgorithm.RSA_OAEP_512.equals(algorithm));
    }

    /**
     * Method to obtain the public certificate for the tenant domain.
     * This could be the primary keystore public cert, tenant keystore public cert,
     * or a custom keystore public cert.
     *
     * @param tenantDomain Tenant domain of the certificate.
     * @return Public certificate of the tenant domain.
     * @throws IdentityOAuth2Exception When failed to obtain the certificate for the requested tenant.
     */
    public static Certificate getCertificate(String tenantDomain) throws IdentityOAuth2Exception {

        try {
            return IdentityKeyStoreResolver.getInstance().getCertificate(
                    tenantDomain, IdentityKeyStoreResolverConstants.InboundProtocol.OAUTH);
        } catch (IdentityKeyStoreResolverException e) {
            throw new IdentityOAuth2Exception("Error while obtaining public certificate.", e);
        }
    }

    /**
     * Method to obtain Default Signing certificate for the tenant.
     *
     * @param tenantDomain Tenant Domain as a String.
     * @param tenantId     Tenant ID as an integer.
     * @return Default Signing Certificate of the tenant domain.
     * @throws IdentityOAuth2Exception When failed to obtain the certificate for the requested tenant.
     */
    public static Certificate getCertificate(String tenantDomain, int tenantId) throws IdentityOAuth2Exception {

        return getCertificate(tenantDomain);
    }

    /**
     * Retrieves the public certificate for a specified alias within the tenant domain.
     * This can be used to fetch the trusted client public certificate from the primary, tenant, or
     * OAuth custom keystore.
     *
     * @param tenantDomain Tenant domain of the certificate.
     * @param alias        Alias of the certificate.
     * @return Public certificate of the tenant domain.
     * @throws IdentityOAuth2Exception When failed to obtain the certificate for the requested tenant.
     */
    public static Certificate getCertificate(String tenantDomain, String alias) throws IdentityOAuth2Exception {

        try {
            return IdentityKeyStoreResolver.getInstance()
                    .getKeyStore(tenantDomain, IdentityKeyStoreResolverConstants.InboundProtocol.OAUTH)
                    .getCertificate(alias);
        } catch (IdentityKeyStoreResolverException | KeyStoreException e) {
            String error =
                    String.format("Error while obtaining public certificate for the alias %s in the tenant domain %s",
                            alias, tenantDomain);
            throw new IdentityOAuth2Exception(error, e);
        }
    }

    /**
     * Helper method to hexify a byte array.
     * TODO:need to verify the logic
     *
     * @param bytes
     * @return hexadecimal representation
     */
    private static String hexify(byte bytes[]) {

        char[] hexDigits = {'0', '1', '2', '3', '4', '5', '6', '7',
                +'8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

        StringBuilder buf = new StringBuilder(bytes.length * 2);

        for (int i = 0; i < bytes.length; ++i) {
            buf.append(hexDigits[(bytes[i] & 0xf0) >> 4]);
            buf.append(hexDigits[bytes[i] & 0x0f]);
        }

        return buf.toString();
    }

    /**
     * Returns essential claims according to claim type: id_token/userinfo .
     *
     * @param essentialClaims
     * @param claimType
     * @return essential claims list
     */
    public static List<String> getEssentialClaims(String essentialClaims, String claimType) {

        JSONObject jsonObjectClaims = new JSONObject(essentialClaims);
        List<String> essentialClaimsList = new ArrayList<>();
        if (jsonObjectClaims.toString().contains(claimType)) {
            JSONObject newJSON = jsonObjectClaims.getJSONObject(claimType);
            if (newJSON != null) {
                Iterator<?> keys = newJSON.keys();
                while (keys.hasNext()) {
                    String key = (String) keys.next();
                    if (!newJSON.isNull(key)) {
                        String value = newJSON.get(key).toString();
                        JSONObject jsonObjectValues = new JSONObject(value);
                        Iterator<?> claimKeyValues = jsonObjectValues.keys();
                        while (claimKeyValues.hasNext()) {
                            String claimKey = (String) claimKeyValues.next();
                            String claimValue = jsonObjectValues.get(claimKey).toString();
                            if (Boolean.parseBoolean(claimValue) &&
                                    claimKey.equals(OAuthConstants.OAuth20Params.ESSENTIAL)) {
                                essentialClaimsList.add(key);
                            }
                        }
                    }
                }
            }
        }
        return essentialClaimsList;
    }

    /**
     * Returns the domain name convert to upper case if the domain is not not empty, else return primary domain name.
     *
     * @param userStoreDomain
     * @return
     */
    public static String getSanitizedUserStoreDomain(String userStoreDomain) {

        if (StringUtils.isNotBlank(userStoreDomain)) {
            userStoreDomain = userStoreDomain.toUpperCase();
        } else {
            userStoreDomain = IdentityUtil.getPrimaryDomainName();
        }
        return userStoreDomain;
    }

    /**
     * Returns the mapped user store domain representation federated users according to the MapFederatedUsersToLocal
     * configuration in the identity.xml file.
     *
     * @param authenticatedUser
     * @return
     * @throws IdentityOAuth2Exception
     */
    public static String getUserStoreForFederatedUser(AuthenticatedUser authenticatedUser) throws
            IdentityOAuth2Exception {

        if (authenticatedUser == null) {
            throw new IllegalArgumentException("Authenticated user cannot be null");
        }

        String userStoreDomain = OAuth2Util.getUserStoreDomainFromUserId(authenticatedUser.toString());
        if (!OAuthServerConfiguration.getInstance().isMapFederatedUsersToLocal() && authenticatedUser.
                isFederatedUser()) {
            userStoreDomain = FrameworkConstants.FEDERATED_IDP_NAME;

        }
        return userStoreDomain;
    }

    /**
     * Returns Base64 encoded token which have username appended.
     *
     * @param authenticatedUser
     * @param token
     * @return
     */
    public static String addUsernameToToken(AuthenticatedUser authenticatedUser, String token) {

        if (authenticatedUser == null) {
            throw new IllegalArgumentException("Authenticated user cannot be null");
        }

        if (StringUtils.isBlank(token)) {
            throw new IllegalArgumentException("Token cannot be blank");
        }

        String usernameForToken = authenticatedUser.toString();
        if (!OAuthServerConfiguration.getInstance().isMapFederatedUsersToLocal() &&
                authenticatedUser.isFederatedUser()) {
            usernameForToken = OAuth2Util.getFederatedUserDomain(authenticatedUser.getFederatedIdPName());
            usernameForToken = usernameForToken + UserCoreConstants.DOMAIN_SEPARATOR + authenticatedUser.
                    getAuthenticatedSubjectIdentifier();
        }

        //use ':' for token & userStoreDomain separation
        String tokenStrToEncode = token + ":" + usernameForToken;
        return Base64Utils.encode(tokenStrToEncode.getBytes(Charsets.UTF_8));
    }

    /**
     * Validates the json provided.
     *
     * @param redirectURL redirect url
     * @return true if a valid json
     */
    public static boolean isValidJson(String redirectURL) {

        try {
            new JSONObject(redirectURL);
        } catch (JSONException ex) {
            return false;
        }
        return true;
    }

    /**
     * This method returns essential:true claims list from the request parameter of OIDC authorization request
     *
     * @param claimRequestor                  claimrequestor is either id_token or  userinfo
     * @param requestedClaimsFromRequestParam claims defined in the value of the request parameter
     * @return the claim list which have attribute vale essentail :true
     */
    public static List<String> essentialClaimsFromRequestParam(String claimRequestor, Map<String, List<RequestedClaim>>
            requestedClaimsFromRequestParam) {

        List<String> essentialClaimsfromRequestParam = new ArrayList<>();
        List<RequestedClaim> claimsforClaimRequestor = requestedClaimsFromRequestParam.get(claimRequestor);
        if (CollectionUtils.isNotEmpty(claimsforClaimRequestor)) {
            for (RequestedClaim claimforClaimRequestor : claimsforClaimRequestor) {
                String claim = claimforClaimRequestor.getName();
                if (claimforClaimRequestor.isEssential()) {
                    essentialClaimsfromRequestParam.add(claim);
                }
            }
        }
        return essentialClaimsfromRequestParam;
    }

    /* Get authorized user from the {@link AccessTokenDO}. When getting authorized user we also make sure flag to
     * determine whether the user is federated or not is set.
     *
     * @param accessTokenDO accessTokenDO
     * @return user
     */
    public static AuthenticatedUser getAuthenticatedUser(AccessTokenDO accessTokenDO) {

        AuthenticatedUser authenticatedUser = null;
        if (accessTokenDO != null) {
            authenticatedUser = accessTokenDO.getAuthzUser();
        }
        if (authenticatedUser != null) {
            authenticatedUser.setFederatedUser(isFederatedUser(authenticatedUser));
        }
        return authenticatedUser;
    }

    /**
     * Get Authenticated user object.
     *
     * @param userId       User id of the user.
     * @param tenantDomain Tenant domain of the user.
     * @param clientId     Client id of the application.
     * @return An Authenticated user object.
     * @throws IdentityOAuth2Exception Throws if an error occurred while getting the authenticated user.
     */
    public static AuthenticatedUser getAuthenticatedUser(String userId, String tenantDomain, String clientId)
            throws IdentityOAuth2Exception {

        try {
            RealmService realmService = OAuthComponentServiceHolder.getInstance().getRealmService();
            int tenantId = realmService.getTenantManager().getTenantId(tenantDomain);

            User user = OAuthUtil.getUserFromTenant(userId, tenantId);
            if (user == null) {
                throw new IdentityOAuth2ClientException(OAuth2ErrorCodes.INVALID_REQUEST,
                        "Invalid User Id provided for the request. Unable to find the user for given " +
                                "user id : " + userId + " tenant id : " + tenantId);
            }
            return getAuthenticatedUser(userId, user.getUserName(), tenantDomain,
                    user.getUserStoreDomain(), clientId, null);
        } catch (UserStoreException | IdentityOAuth2Exception e) {
            throw new IdentityOAuth2Exception(OAuth2ErrorCodes.INVALID_REQUEST,
                    "Use mapped local subject is mandatory but a local user couldn't be found");
        }
    }

    /**
     * Get Authenticated user object.
     *
     * @param userId       User id of the user.
     * @param tenantDomain Tenant domain of the user.
     * @param clientId     Client id of the application.
     * @return An Authenticated user object.
     * @throws IdentityOAuth2Exception Throws if an error occurred while getting the authenticated user.
     */
    public static AuthenticatedUser getAuthenticatedUser(String userId, String tenantDomain, String userAccessingOrg,
                                                         String userResidentOrg, String clientId)
            throws IdentityOAuth2Exception {

        try {
            RealmService realmService = OAuthComponentServiceHolder.getInstance().getRealmService();
            String userResidentOrgHandle = OAuth2ServiceComponentHolder.getInstance().getOrganizationManager()
                    .resolveTenantDomain(userResidentOrg);
            int userResidentOrgTenantId = realmService.getTenantManager().getTenantId(userResidentOrgHandle);

            User user = OAuthUtil.getUserFromTenant(userId, userResidentOrgTenantId);
            if (user == null) {
                throw new IdentityOAuth2ClientException(OAuth2ErrorCodes.INVALID_REQUEST,
                        "Invalid User Id provided for the request. Unable to find the user for given " +
                                "user id : " + userId + " organization : " + userResidentOrg);
            }
            return getAuthenticatedUser(userId, user.getUserName(), tenantDomain, userAccessingOrg, userResidentOrg,
                    user.getUserStoreDomain(), clientId, null);
        } catch (UserStoreException | IdentityOAuth2Exception e) {
            throw new IdentityOAuth2Exception(OAuth2ErrorCodes.INVALID_REQUEST,
                    "Use mapped local subject is mandatory but a local user couldn't be found");
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception(
                    "Error while resolving tenant domain for user resident organization: " + userResidentOrg, e);
        }
    }

    private static UserAssociation getUserAssociation(String userId, String userResidentOrg)
            throws IdentityOAuth2Exception {

        try {
            return OAuthComponentServiceHolder.getInstance()
                    .getOrganizationUserSharingService().getUserAssociation(userId, userResidentOrg);
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception("Error while retrieving user association for user: " + userId, e);
        }
    }

    /**
     * Get Authenticated user using user id and tenant domain.
     *
     * @param userId          User id of the user.
     * @param userName        Username of the user.
     * @param tenantDomain    Tenant domain of the user.
     * @param userStoreDomain User store domain of the user.
     * @param clientId        Client id of the application.
     * @return An Authenticated user object.
     * @throws IdentityOAuth2Exception Throws if an error occurred while getting the authenticated user.
     */
    public static AuthenticatedUser getAuthenticatedUser(String userId, String userName,
                                                         String tenantDomain, String userStoreDomain, String clientId,
                                                         String subjectIdentifier)
            throws IdentityOAuth2Exception {

        AuthenticatedUser authenticatedImpersonatingUser = new AuthenticatedUser();
        authenticatedImpersonatingUser.setUserId(userId);
        authenticatedImpersonatingUser.setAuthenticatedSubjectIdentifier(subjectIdentifier != null ? subjectIdentifier :
                getAuthenticatedSubjectIdentifier(userId, userName, tenantDomain, userStoreDomain,
                        clientId));
        authenticatedImpersonatingUser.setUserName(userName);
        authenticatedImpersonatingUser.setUserStoreDomain(userStoreDomain);
        authenticatedImpersonatingUser.setTenantDomain(tenantDomain);
        return authenticatedImpersonatingUser;
    }

    /**
     * Get Authenticated user using user id and tenant domain.
     *
     * @param userId          User id of the user.
     * @param userName        Username of the user.
     * @param tenantDomain    Tenant domain of the user.
     * @param userStoreDomain User store domain of the user.
     * @param clientId        Client id of the application.
     * @return An Authenticated user object.
     * @throws IdentityOAuth2Exception Throws if an error occurred while getting the authenticated user.
     */
    public static AuthenticatedUser getAuthenticatedUser(String userId, String userName,
                                                         String tenantDomain, String userAccessingOrg,
                                                         String userResidentOrg, String userStoreDomain,
                                                         String clientId, String subjectIdentifier)
            throws IdentityOAuth2Exception {

        AuthenticatedUser authenticatedImpersonatingUser = new AuthenticatedUser();
        authenticatedImpersonatingUser.setAuthenticatedSubjectIdentifier(subjectIdentifier != null ? subjectIdentifier :
                getAuthenticatedSubjectIdentifier(userId, userName, tenantDomain, userResidentOrg, userStoreDomain,
                        clientId));
        authenticatedImpersonatingUser.setUserName(userName);
        authenticatedImpersonatingUser.setUserStoreDomain(userStoreDomain);
        authenticatedImpersonatingUser.setTenantDomain(tenantDomain);

        if (userResidentOrg != null) {
            UserAssociation association = getUserAssociation(userId, userResidentOrg);
            if (association != null) {
                // User from a different org.
                userResidentOrg = association.getUserResidentOrganizationId();
                userId = association.getAssociatedUserId();
                try {
                    if (OrganizationManagementUtil.isOrganization(userResidentOrg)) {
                        // Org is another sub org.
                        authenticatedImpersonatingUser.setFederatedUser(true);
                        authenticatedImpersonatingUser.setFederatedIdPName(ORGANIZATION_LOGIN_IDP_NAME);
                        authenticatedImpersonatingUser.setUserResidentOrganization(userResidentOrg);
                        authenticatedImpersonatingUser.setAccessingOrganization(userAccessingOrg);
                    }
                } catch (OrganizationManagementException e) {
                    throw new IdentityOAuth2ClientException(OAuth2ErrorCodes.INVALID_REQUEST,
                            "Invalid User Id provided for the request. Unable to find the user for given " +
                                    "user id : " + userId + " organization : " + userResidentOrg, e);
                }
            } else {
                // User from the same sub org.
                authenticatedImpersonatingUser.setFederatedUser(true);
                authenticatedImpersonatingUser.setFederatedIdPName(ORGANIZATION_LOGIN_IDP_NAME);
                authenticatedImpersonatingUser.setUserResidentOrganization(userResidentOrg);
                authenticatedImpersonatingUser.setAccessingOrganization(userAccessingOrg);
            }
        }
        // User from parent org.
        authenticatedImpersonatingUser.setUserId(userId);
        return authenticatedImpersonatingUser;
    }

    /**
     * Returns the user subject identifier
     *
     * @param userName        User name.
     * @param tenantDomain    Tenant domain.
     * @param userStoreDomain User store domain.
     * @param clientId        Client id.
     * @return Authenticated user subject identifier.
     * @throws IdentityOAuth2Exception Throws if an error occurred while getting the authenticated user.
     */
    public static String getAuthenticatedSubjectIdentifier(String userId, String userName, String tenantDomain,
                                                           String userStoreDomain, String clientId)
            throws IdentityOAuth2Exception {

        String authenticatedSubjectIdentifier = userId;
        try {
            ServiceProvider serviceProvider = OAuth2ServiceComponentHolder.getApplicationMgtService()
                    .getServiceProviderByClientId(clientId, OAUTH2, tenantDomain);
            String subjectClaimUri = serviceProvider.getLocalAndOutBoundAuthenticationConfig()
                    .getSubjectClaimUri();
            if (subjectClaimUri != null) {
                String subjectClaimValue = getClaimValue(IdentityUtil.addDomainToName(userName, userStoreDomain),
                        OAuth2ServiceComponentHolder.getInstance().getRealmService().getTenantUserRealm(
                                        IdentityTenantUtil.getTenantId(tenantDomain))
                                .getUserStoreManager(), subjectClaimUri);

                if (subjectClaimValue != null) {
                    authenticatedSubjectIdentifier = subjectClaimValue;
                }
            }

            boolean useUserStoreDomainInLocalSubjectIdentifier
                    = serviceProvider.getLocalAndOutBoundAuthenticationConfig()
                    .isUseUserstoreDomainInLocalSubjectIdentifier();
            boolean useTenantDomainInLocalSubjectIdentifier
                    = serviceProvider.getLocalAndOutBoundAuthenticationConfig()
                    .isUseTenantDomainInLocalSubjectIdentifier();
            if (useUserStoreDomainInLocalSubjectIdentifier && StringUtils.isNotEmpty(userStoreDomain)) {
                authenticatedSubjectIdentifier = IdentityUtil.addDomainToName(authenticatedSubjectIdentifier,
                        userStoreDomain);
            }
            if (useTenantDomainInLocalSubjectIdentifier && StringUtils.isNotEmpty(tenantDomain) &&
                    StringUtils.countMatches(authenticatedSubjectIdentifier,
                            UserCoreConstants.TENANT_DOMAIN_COMBINER) < 2) {
                authenticatedSubjectIdentifier = UserCoreUtil.addTenantDomainToEntry(authenticatedSubjectIdentifier,
                        tenantDomain);
            }
        } catch (IdentityApplicationManagementException | UserStoreException e) {
            throw new IdentityOAuth2Exception("Error while obtaining subject identifier for user: " + userName, e);
        }
        return authenticatedSubjectIdentifier;
    }

    /**
     * Returns the user subject identifier
     *
     * @param userName        User name.
     * @param tenantDomain    Tenant domain.
     * @param userStoreDomain User store domain.
     * @param clientId        Client id.
     * @return Authenticated user subject identifier.
     * @throws IdentityOAuth2Exception Throws if an error occurred while getting the authenticated user.
     */
    public static String getAuthenticatedSubjectIdentifier(String userId, String userName, String tenantDomain,
                                                           String userResidentOrg, String userStoreDomain,
                                                           String clientId)
            throws IdentityOAuth2Exception {

        String authenticatedSubjectIdentifier = userId;
        try {
            ServiceProvider serviceProvider = OAuth2ServiceComponentHolder.getApplicationMgtService()
                    .getServiceProviderByClientId(clientId, OAUTH2, tenantDomain);
            String subjectClaimUri = serviceProvider.getLocalAndOutBoundAuthenticationConfig()
                    .getSubjectClaimUri();
            if (subjectClaimUri != null) {
                String userResidentOrgHandle = OAuth2ServiceComponentHolder.getInstance()
                        .getOrganizationManager().resolveTenantDomain(userResidentOrg);
                String subjectClaimValue = getClaimValue(IdentityUtil.addDomainToName(userName, userStoreDomain),
                        OAuth2ServiceComponentHolder.getInstance().getRealmService().getTenantUserRealm(
                                        IdentityTenantUtil.getTenantId(userResidentOrgHandle))
                                .getUserStoreManager(), subjectClaimUri);

                if (subjectClaimValue != null) {
                    authenticatedSubjectIdentifier = subjectClaimValue;
                }
            }

            boolean useUserStoreDomainInLocalSubjectIdentifier
                    = serviceProvider.getLocalAndOutBoundAuthenticationConfig()
                    .isUseUserstoreDomainInLocalSubjectIdentifier();
            boolean useTenantDomainInLocalSubjectIdentifier
                    = serviceProvider.getLocalAndOutBoundAuthenticationConfig()
                    .isUseTenantDomainInLocalSubjectIdentifier();
            if (useUserStoreDomainInLocalSubjectIdentifier && StringUtils.isNotEmpty(userStoreDomain)) {
                authenticatedSubjectIdentifier = IdentityUtil.addDomainToName(authenticatedSubjectIdentifier,
                        userStoreDomain);
            }
            if (useTenantDomainInLocalSubjectIdentifier && StringUtils.isNotEmpty(tenantDomain) &&
                    StringUtils.countMatches(authenticatedSubjectIdentifier,
                            UserCoreConstants.TENANT_DOMAIN_COMBINER) < 2) {
                authenticatedSubjectIdentifier = UserCoreUtil.addTenantDomainToEntry(authenticatedSubjectIdentifier,
                        tenantDomain);
            }
        } catch (IdentityApplicationManagementException | UserStoreException e) {
            throw new IdentityOAuth2Exception("Error while obtaining subject identifier for user: " + userName, e);
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception(
                    "Error while resolving tenant domain for user resident organization: " + userResidentOrg, e);
        }
        return authenticatedSubjectIdentifier;
    }

    /**
     * Get subject claim from subject identifier.
     *
     * @param subjectIdentifier Subject identifier value.
     * @param clientId          Client id of the application.
     * @param tenantDomain      Tenant domain.
     * @return Subject claim value.
     * @throws IdentityOAuth2Exception Throws if an error occurred while getting the subject claim.
     */
    public static String getSubjectClaimFromSubjectIdentifier(String subjectIdentifier, String clientId,
                                                              String tenantDomain)
            throws IdentityOAuth2Exception {

        String subjectClaimValue = subjectIdentifier;
        try {
            ServiceProvider serviceProvider = OAuth2ServiceComponentHolder.getApplicationMgtService()
                    .getServiceProviderByClientId(clientId, OAUTH2, tenantDomain);
            boolean useUserStoreDomainInLocalSubjectIdentifier
                    = serviceProvider.getLocalAndOutBoundAuthenticationConfig()
                    .isUseUserstoreDomainInLocalSubjectIdentifier();
            boolean useTenantDomainInLocalSubjectIdentifier
                    = serviceProvider.getLocalAndOutBoundAuthenticationConfig()
                    .isUseTenantDomainInLocalSubjectIdentifier();
            if (useTenantDomainInLocalSubjectIdentifier) {
                subjectClaimValue = subjectClaimValue.split(UserCoreConstants.TENANT_DOMAIN_COMBINER)[0];
            }
            if (useUserStoreDomainInLocalSubjectIdentifier) {
                subjectClaimValue = UserCoreUtil.removeDomainFromName(subjectClaimValue);
            }
        } catch (IdentityApplicationManagementException e) {
            throw new IdentityOAuth2Exception("Error while obtaining subject claim from subject value: "
                    + subjectIdentifier, e);
        }
        return subjectClaimValue;
    }

    private static String getClaimValue(String domainQualifiedUserName,
                                        org.wso2.carbon.user.api.UserStoreManager userStoreManager,
                                        String claimURI) throws IdentityOAuth2Exception {

        try {
            Map<String, String> claimValues = userStoreManager.getUserClaimValues(domainQualifiedUserName,
                    new String[]{claimURI},
                    UserCoreConstants.DEFAULT_PROFILE);
            return claimValues.get(claimURI);
        } catch (UserStoreException e) {
            throw new IdentityOAuth2Exception("Error occurred while retrieving claim: " + claimURI, e);
        }
    }

    /**
     * Get authenticated user from subject identifier.
     *
     * @param claimValue   Subject identifier value.
     * @param tenantDomain Tenant domain.
     * @param clientId     Client id of the application.
     * @return Authenticated user object.
     * @throws IdentityOAuth2Exception Throws if an error occurred while getting the authenticated user.
     */
    public static AuthenticatedUser getAuthenticatedUserFromSubjectIdentifier(String claimValue, String tenantDomain,
                                                                              String clientId)
            throws IdentityOAuth2Exception {

        try {
            ServiceProvider serviceProvider = OAuth2ServiceComponentHolder.getApplicationMgtService()
                    .getServiceProviderByClientId(clientId, OAUTH2, tenantDomain);
            String subjectClaimUri = serviceProvider.getLocalAndOutBoundAuthenticationConfig()
                    .getSubjectClaimUri();
            String subjectClaimValue = getSubjectClaimFromSubjectIdentifier(claimValue, clientId, tenantDomain);
            org.wso2.carbon.user.core.common.User user = getUserFromSubjectIdentifier(subjectClaimValue,
                    subjectClaimUri != null ? subjectClaimUri : USER_ID_CLAIM, tenantDomain);

            return getAuthenticatedUser(user.getUserID(), user.getUsername(), tenantDomain, user.getUserStoreDomain(),
                    clientId, claimValue);
        } catch (IdentityApplicationManagementException e) {
            throw new IdentityOAuth2Exception("Error occurred while retrieving application for client id: " + clientId);
        }
    }

    /**
     * Get authenticated user from subject identifier.
     *
     * @param claimValue         Subject identifier value.
     * @param tenantDomain       Tenant domain.
     * @param userAccessingOrgId Organization id of the user accessing the resource.
     * @param userResidentOrgId  Organization id of the user resident organization.
     * @param clientId           Client id of the application.
     * @return Authenticated user object.
     * @throws IdentityOAuth2Exception Throws if an error occurred while getting the authenticated user.
     */
    public static AuthenticatedUser getAuthenticatedUserFromSubjectIdentifier(String claimValue, String tenantDomain,
                                                                              String userAccessingOrgId,
                                                                              String userResidentOrgId,
                                                                              String clientId)
            throws IdentityOAuth2Exception {

        try {
            ServiceProvider serviceProvider = OAuth2ServiceComponentHolder.getApplicationMgtService()
                    .getServiceProviderByClientId(clientId, OAUTH2, tenantDomain);
            String subjectClaimUri = serviceProvider.getLocalAndOutBoundAuthenticationConfig()
                    .getSubjectClaimUri();
            String userResidentOrgTenantDomain = OAuth2ServiceComponentHolder.getInstance()
                    .getOrganizationManager().resolveTenantDomain(userResidentOrgId);
            String subjectClaimValue = getSubjectClaimFromSubjectIdentifier(claimValue, clientId,
                    tenantDomain);
            org.wso2.carbon.user.core.common.User user = getUserFromSubjectIdentifier(subjectClaimValue,
                    subjectClaimUri != null ? subjectClaimUri : USER_ID_CLAIM, userResidentOrgTenantDomain);
            return getAuthenticatedUser(user.getUserID(), user.getUsername(), tenantDomain,
                    userAccessingOrgId, userResidentOrgId, user.getUserStoreDomain(),
                    clientId, claimValue);
        } catch (IdentityApplicationManagementException e) {
            throw new IdentityOAuth2Exception("Error occurred while retrieving application for client id: " + clientId);
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception(
                    "Error while resolving tenant domain for user resident organization: " + userResidentOrgId, e);
        }
    }

    private static org.wso2.carbon.user.core.common.User getUserFromSubjectIdentifier(String claimValue,
                                                                                      String claimUri,
                                                                                      String tenantDomain)
            throws IdentityOAuth2Exception {

        try {
            org.wso2.carbon.user.api.UserStoreManager userStoreManager = OAuth2ServiceComponentHolder.getInstance()
                    .getRealmService().getTenantUserRealm(IdentityTenantUtil.getTenantId(tenantDomain))
                    .getUserStoreManager();
            List<org.wso2.carbon.user.core.common.User> userList = ((AbstractUserStoreManager) userStoreManager)
                    .getUserListWithID(claimUri, claimValue, UserCoreConstants.DEFAULT_PROFILE);
            if (userList != null && !userList.isEmpty()) {
                return userList.get(0);
            } else {
                throw new IdentityOAuth2Exception("Error occurred while retrieving claim: " + claimValue);
            }
        } catch (UserStoreException e) {
            throw new IdentityOAuth2Exception("Error occurred while retrieving claim: " + claimValue, e);
        }
    }

    /**
     * Determine whether the user represented by {@link AuthenticatedUser} object is a federated user.
     *
     * @param authenticatedUser
     * @return true if user is federated, false otherwise.
     */
    public static boolean isFederatedUser(AuthenticatedUser authenticatedUser) {

        String userStoreDomain = authenticatedUser.getUserStoreDomain();

        // We consider a user federated if the flag for federated user is set or the user store domain contain the
        // federated user store domain prefix.
        boolean isExplicitlyFederatedUser =
                StringUtils.startsWith(userStoreDomain, OAuthConstants.UserType.FEDERATED_USER_DOMAIN_PREFIX) ||
                        authenticatedUser.isFederatedUser();

        // Flag to make sure federated user is not mapped to local users.
        boolean isFederatedUserNotMappedToLocalUser =
                !OAuthServerConfiguration.getInstance().isMapFederatedUsersToLocal();

        return isExplicitlyFederatedUser && isFederatedUserNotMappedToLocalUser;
    }

    /**
     * Returns the service provider associated with the OAuth clientId.
     *
     * @param clientId     OAuth2/OIDC Client Identifier
     * @param tenantDomain
     * @return
     * @throws IdentityOAuth2Exception
     */
    public static ServiceProvider getServiceProvider(String clientId,
                                                     String tenantDomain) throws IdentityOAuth2Exception {

        ApplicationManagementService applicationMgtService = OAuth2ServiceComponentHolder.getApplicationMgtService();
        try {
            // Get the Service Provider.
            return applicationMgtService.getServiceProviderByClientId(
                    clientId, IdentityApplicationConstants.OAuth2.NAME, tenantDomain);
        } catch (IdentityApplicationManagementException e) {
            throw new IdentityOAuth2Exception("Error while obtaining the service provider for client_id: " +
                    clientId + " of tenantDomain: " + tenantDomain, e);
        }
    }

    /**
     * Returns the service provider associated with the OAuth clientId.
     *
     * @param clientId OAuth2/OIDC Client Identifier
     * @return
     * @throws IdentityOAuth2Exception
     */
    public static ServiceProvider getServiceProvider(String clientId) throws IdentityOAuth2Exception {

        ApplicationManagementService applicationMgtService = OAuth2ServiceComponentHolder.getApplicationMgtService();
        String tenantDomain = IdentityTenantUtil.getTenantDomain(IdentityTenantUtil.getLoginTenantId());
        try {
            tenantDomain = getTenantDomainOfOauthApp(clientId, tenantDomain);
            // Get the Service Provider.
            return applicationMgtService.getServiceProviderByClientId(
                    clientId, IdentityApplicationConstants.OAuth2.NAME, tenantDomain);
        } catch (IdentityApplicationManagementException e) {
            throw new IdentityOAuth2Exception("Error while obtaining the service provider for client_id: " +
                    clientId + " of tenantDomain: " + tenantDomain, e);
        } catch (InvalidOAuthClientException e) {
            throw new IdentityOAuth2ClientException("Could not find an existing app for clientId: " + clientId, e);
        }
    }

    /**
     * Returns the public certificate of the service provider associated with the OAuth consumer app as
     * an X509 @{@link Certificate} object.
     *
     * @param clientId     OAuth2/OIDC Client Identifier
     * @param tenantDomain
     * @return
     * @throws IdentityOAuth2Exception
     */
    public static Certificate getX509CertOfOAuthApp(String clientId,
                                                    String tenantDomain) throws IdentityOAuth2Exception {

        try {
            ServiceProvider serviceProvider = OAuth2Util.getServiceProvider(clientId, tenantDomain);
            // Get the certificate content.
            String certificateContent = serviceProvider.getCertificateContent();
            if (StringUtils.isNotBlank(certificateContent)) {
                // Build the Certificate object from cert content.
                return IdentityUtil.convertPEMEncodedContentToCertificate(certificateContent);
            } else {
                throw new IdentityOAuth2Exception("Public certificate not configured for Service Provider with " +
                        "client_id: " + clientId + " of tenantDomain: " + tenantDomain);
            }
        } catch (CertificateException e) {
            throw new IdentityOAuth2Exception("Error while building X509 cert of oauth app with client_id: "
                    + clientId + " of tenantDomain: " + tenantDomain, e);
        }
    }

    /**
     * Return true if the token identifier is a parsable JWT.
     *
     * @param tokenIdentifier String JWT token identifier.
     * @return true for a JWT token.
     */
    public static boolean isParsableJWT(String tokenIdentifier) {

        if (StringUtils.isBlank(tokenIdentifier)) {
            return false;
        }
        try {
            JWTParser.parse(tokenIdentifier);
            return true;
        } catch (ParseException e) {
            if (log.isDebugEnabled()) {
                log.debug("Provided token identifier is not a parsable JWT.", e);
            }
            return false;
        }
    }

    /**
     * Return true if the token identifier is JWT.
     *
     * @param tokenIdentifier String JWT token identifier.
     * @return true for a JWT token.
     */
    public static boolean isJWT(String tokenIdentifier) {
        // JWT token contains 3 base64 encoded components separated by periods.
        return StringUtils.countMatches(tokenIdentifier, DOT_SEPARATER) == 2;
    }

    /**
     * Return true if the JWT id token is encrypted.
     *
     * @param idToken String JWT ID token.
     * @return Boolean state of encryption.
     */
    public static boolean isIDTokenEncrypted(String idToken) {
        // Encrypted ID token contains 5 base64 encoded components separated by periods.
        return StringUtils.countMatches(idToken, DOT_SEPARATER) == 4;
    }

    /**
     * @deprecated We cannot determine the token issuer this way. Have a look at the
     * {@link #findAccessToken(String, boolean)} method.
     */
    @Deprecated
    public static OauthTokenIssuer getTokenIssuer(String accessToken) throws IdentityOAuth2Exception {

        OauthTokenIssuer oauthTokenIssuer = null;
        String consumerKey = null;
        if (isJWT(accessToken) || isIDTokenEncrypted(accessToken)) {
            oauthTokenIssuer = new JWTTokenIssuer();
        } else {
            try {
                consumerKey = OAuth2Util.getClientIdForAccessToken(accessToken);
                if (consumerKey != null) {
                    oauthTokenIssuer = OAuth2Util.getOAuthTokenIssuerForOAuthApp(consumerKey);
                }
            } catch (IllegalArgumentException e) {
                if (log.isDebugEnabled()) {
                    log.debug("Consumer key is not found for token identifier: " + accessToken, e);
                }
            } catch (InvalidOAuthClientException e) {
                throw new IdentityOAuth2Exception(
                        "Error while retrieving oauth issuer for the app with clientId: " + consumerKey, e);
            }
        }
        return oauthTokenIssuer;
    }

    /**
     * Publish event on token generation error.
     *
     * @param exception Exception occurred.
     * @param params    Additional parameters.
     */
    public static void triggerOnTokenExceptionListeners(Throwable exception, Map<String, Object> params) {

        try {
            OAuthEventInterceptor oAuthEventInterceptorProxy =
                    OAuthComponentServiceHolder.getInstance().getOAuthEventInterceptorProxy();

            if (oAuthEventInterceptorProxy != null) {
                try {
                    oAuthEventInterceptorProxy.onTokenIssueException(exception, params);
                } catch (IdentityOAuth2Exception e) {
                    log.error("Error while invoking OAuthEventInterceptor for onTokenIssueException", e);
                }
            }
        } catch (Throwable e) {
            // Catching a throwable as we do no need to interrupt the code flow since these are logging purposes.
            if (log.isDebugEnabled()) {
                log.debug("Error occurred while executing oAuthEventInterceptorProxy for onTokenIssueException.", e);
            }
        }
    }

    /**
     * Extract information related to the token introspection and publish the event on introspection error.
     *
     * @param
     */
    public static void triggerOnIntrospectionExceptionListeners(OAuth2TokenValidationRequestDTO introspectionRequest,
                                                                OAuth2IntrospectionResponseDTO introspectionResponse) {

        Map<String, Object> params = new HashMap<>();
        params.put("error", introspectionResponse.getError());

        try {
            OAuthEventInterceptor oAuthEventInterceptorProxy = OAuthComponentServiceHolder.getInstance()
                    .getOAuthEventInterceptorProxy();

            if (oAuthEventInterceptorProxy != null) {
                try {
                    oAuthEventInterceptorProxy.onTokenValidationException(introspectionRequest, params);
                } catch (IdentityOAuth2Exception e) {
                    log.error("Error while invoking OAuthEventInterceptor for onTokenValidationException", e);
                }
            }
        } catch (Throwable e) {
            // Catching a throwable as we do no need to interrupt the code flow since these are logging purposes.
            if (log.isDebugEnabled()) {
                log.debug("Error occurred while executing oAuthEventInterceptorProxy for onTokenValidationException.",
                        e);
            }
        }
    }

    /**
     * Get the supported oauth grant types
     *
     * @return list of grant types
     */
    public static List<String> getSupportedGrantTypes() {

        Map<String, AuthorizationGrantHandler> supportedGrantTypesMap = OAuthServerConfiguration.getInstance()
                .getSupportedGrantTypes();
        List<String> supportedGrantTypes = new ArrayList<>();
        if (supportedGrantTypesMap != null && !supportedGrantTypesMap.isEmpty()) {
            supportedGrantTypes = supportedGrantTypesMap.keySet().stream().collect(Collectors.toList());
        }
        return supportedGrantTypes;
    }

    /**
     * Get the supported client authentication methods
     *
     * @return list of client authentication methods
     */
    public static List<String> getSupportedClientAuthenticationMethods() {

        List<String> clientAuthenticationMethods = new ArrayList<>();
        clientAuthenticationMethods.add(CLIENT_SECRET_BASIC);
        clientAuthenticationMethods.add(CLIENT_SECRET_POST);

        return clientAuthenticationMethods;
    }

    /**
     * Get the supported code challenge methods.
     *
     * @return list of code challenge methods.
     */
    public static List<String> getSupportedCodeChallengeMethods() {

        List<String> codeChallengeMethods = new ArrayList<>();
        codeChallengeMethods.add(OAuthConstants.OAUTH_PKCE_S256_CHALLENGE);
        codeChallengeMethods.add(OAuthConstants.OAUTH_PKCE_PLAIN_CHALLENGE);

        return codeChallengeMethods;
    }

    /**
     * Get the supported response modes.
     *
     * @return list of response modes supported.
     */
    public static List<String> getSupportedResponseModes() {

        return OAuthServerConfiguration.getInstance().getSupportedResponseModeNames();
    }

    /**
     * Get the supported request object signing algorithms
     *
     * @return list of algorithms
     */
    public static List<String> getRequestObjectSigningAlgValuesSupported() {

        List<String> requestObjectSigningAlgValues = new ArrayList<>();
        requestObjectSigningAlgValues.add(JWSAlgorithm.RS256.getName());
        requestObjectSigningAlgValues.add(JWSAlgorithm.RS384.getName());
        requestObjectSigningAlgValues.add(JWSAlgorithm.RS512.getName());
        requestObjectSigningAlgValues.add(JWSAlgorithm.PS256.getName());
        requestObjectSigningAlgValues.add(JWSAlgorithm.NONE.getName());

        return requestObjectSigningAlgValues;
    }

    /**
     * Check whether the request object parameter is supported
     *
     * @return true if supported
     */
    public static boolean isRequestParameterSupported() {

        return Boolean.TRUE;
    }

    /**
     * Check whether the claims parameter is supported
     *
     * @return true if supported
     */
    public static boolean isClaimsParameterSupported() {

        return Boolean.TRUE;
    }

    /**
     * Returns the federated IdP resolved from the given domain.
     * For a federated user the user store domain is in the format of FEDERATED:{federated-idp-name}
     *
     * @param userStoreDomain user store domain to be resolved from
     * @return federated IdP name if user store domain is of format FEDERATED:{federated-idp-name}. Else returns null.
     */
    public static String getFederatedIdPFromDomain(String userStoreDomain) {

        if (StringUtils.startsWith(userStoreDomain, OAuthConstants.UserType.FEDERATED_USER_DOMAIN_PREFIX)) {

            String[] tokens = userStoreDomain.split(OAuthConstants.UserType.FEDERATED_USER_DOMAIN_SEPARATOR);
            if (tokens.length == 2) {
                return tokens[1];
            }
        }

        return null;
    }

    /**
     * Creates an instance on AuthenticatedUser{@link AuthenticatedUser} for the given parameters.
     * If given user store domain is of format FEDERATED:{federated-idp-name}, the authenticated user instance will
     * be flagged as a federated user.
     *
     * @param username        username of the user
     * @param userStoreDomain user store domain
     * @param tenantDomain    tenent domain
     * @return an instance of AuthenticatedUser{@link AuthenticatedUser}
     * @deprecated use {@link #createAuthenticatedUser(String, String, String, String)} instead.
     */
    @Deprecated
    public static AuthenticatedUser createAuthenticatedUser(String username, String userStoreDomain,
                                                            String tenantDomain) {

        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setUserName(username);
        authenticatedUser.setTenantDomain(tenantDomain);
        if (StringUtils.startsWith(userStoreDomain, OAuthConstants.UserType.FEDERATED_USER_DOMAIN_PREFIX) &&
                !OAuthServerConfiguration.getInstance().isMapFederatedUsersToLocal()) {
            if (log.isDebugEnabled()) {
                log.debug("Federated prefix found in domain: " + userStoreDomain + " for user: " + username
                        + " in tenant domain: " + tenantDomain + ". Flag user as a federated user.");
            }
            authenticatedUser.setFederatedUser(true);
            authenticatedUser.setFederatedIdPName(OAuth2Util.getFederatedIdPFromDomain(userStoreDomain));
        } else {
            authenticatedUser.setUserStoreDomain(userStoreDomain);
        }

        return authenticatedUser;
    }

    /**
     * Creates an instance of AuthenticatedUser{@link AuthenticatedUser} for the given parameters.
     *
     * @param authzUser       authenticated user object
     * @param userStoreDomain user store domain
     * @param tenantDomain    tenent domain
     * @param idpName         idp name
     * @return an instance of AuthenticatedUser{@link AuthenticatedUser}
     */
    public static AuthenticatedUser createAuthenticatedUser(AuthenticatedUser authzUser, String userStoreDomain,
                                                            String tenantDomain, String idpName)
            throws IdentityOAuth2Exception {

        String username = authzUser.getUserName();
        AuthenticatedUser authenticatedUser = createAuthenticatedUser(username, userStoreDomain, tenantDomain, idpName);
        if (!authenticatedUser.isFederatedUser()) {
            try {
                String userId = authzUser.getUserId();
                authenticatedUser.setUserId(userId);
            } catch (UserIdNotFoundException e) {
                throw new IdentityOAuth2Exception(
                        "User id is not available for user: " + authzUser.getLoggableMaskedUserId(), e);
            }
        }
        authenticatedUser.setSharedUser(authzUser.isSharedUser());
        if (StringUtils.isNotEmpty(authzUser.getAccessingOrganization())) {
            authenticatedUser.setAccessingOrganization(authzUser.getAccessingOrganization());
            authenticatedUser.setUserResidentOrganization(authzUser.getUserResidentOrganization());
            // Update user tenant domain.
            authenticatedUser.setTenantDomain(authzUser.getTenantDomain());
        }
        return authenticatedUser;
    }

    /**
     * Creates an instance of AuthenticatedUser{@link AuthenticatedUser} for the given parameters.
     *
     * @param username        username of the user
     * @param userStoreDomain user store domain
     * @param tenantDomain    tenent domain
     * @param idpName         idp name
     * @return an instance of AuthenticatedUser{@link AuthenticatedUser}
     */
    public static AuthenticatedUser createAuthenticatedUser(String username, String userStoreDomain, String
            tenantDomain, String idpName) {

        AuthenticatedUser authenticatedUser = new AuthenticatedUser();
        authenticatedUser.setUserName(username);
        authenticatedUser.setTenantDomain(tenantDomain);

        /* When the IDP_ID column is available it was decided to set the
         domain name for federated users to 'FEDERATED'.
         This is a system reserved word and user stores cannot be created with this name.

         For jwt bearer grant and saml bearer grant types, assertion issuing idp is set as
         the authenticated idp, but this may not always be the idp user is in;
         i.e, for an assertion issued by IS, idp name will be 'LOCAL', yet the user could have been
         authenticated with some external idp.
         Therefore, we cannot stop setting 'FEDERATED' as the user store domain for federated users.*/
        if (StringUtils.startsWith(userStoreDomain, OAuthConstants.UserType.FEDERATED_USER_DOMAIN_PREFIX) &&
                !OAuthServerConfiguration.getInstance().isMapFederatedUsersToLocal()) {
            authenticatedUser.setFederatedUser(true);
            authenticatedUser.setFederatedIdPName(idpName);

            authenticatedUser.setUserId(getUserIdOfFederatedUser(username, tenantDomain, idpName));
            if (log.isDebugEnabled()) {
                log.debug("Federated prefix found in domain: " + userStoreDomain + " for user: " + username +
                        " in tenant domain: " + tenantDomain + ". Flag user as a federated user. " +
                        authenticatedUser.getFederatedIdPName() + " is set as the authenticated idp.");
            }
        } else {
            authenticatedUser.setUserStoreDomain(userStoreDomain);
            authenticatedUser.setFederatedIdPName(idpName);
        }

        return authenticatedUser;
    }

    /**
     * Creates an instance of AuthenticatedUser{@link AuthenticatedUser} for the given parameters.
     *
     * @param username              Username of the user.
     * @param userStoreDomain       User store domain.
     * @param tenantDomain          Tenant domain.
     * @param idpName               Idp name.
     * @param accessingOrganization The organization where the user is authorized to access.
     * @param appTenantID           The tenant ID of the application where user get authenticated.
     * @return An instance of AuthenticatedUser{@link AuthenticatedUser}
     */
    public static AuthenticatedUser createAuthenticatedUser(String username, String userStoreDomain, String
            tenantDomain, String idpName, String accessingOrganization, int appTenantID)
            throws IdentityOAuth2Exception {

        AuthenticatedUser authenticatedUser = createAuthenticatedUser(username, userStoreDomain, tenantDomain, idpName);
        // For organization bound access tokens, the authenticated user should be populated considering below factors.
        if (!OAuthConstants.AuthorizedOrganization.NONE.equals(accessingOrganization)) {
            addOrganizationUserDetails(authenticatedUser, accessingOrganization, tenantDomain,
                    IdentityTenantUtil.getTenantDomain(appTenantID), authenticatedUser.isFederatedUser());
        }
        return authenticatedUser;
    }

    /**
     * Creates an instance of AuthenticatedUser{@link AuthenticatedUser} for the given parameters.
     *
     * @param username              Username of the user.
     * @param userStoreDomain       User store domain.
     * @param tenantDomain          Tenant domain.
     * @param idpName               Idp name.
     * @param accessingOrganization The organization where the user is authorized to access.
     * @param appTenantID           The tenant ID of the application where user get authenticated.
     * @param isSharedUser          Whether the user is a shared user.
     * @return An instance of AuthenticatedUser{@link AuthenticatedUser}
     * @throws IdentityOAuth2Exception If an error occurred while creating the authenticated user.
     */
    public static AuthenticatedUser createAuthenticatedUser(String username, String userStoreDomain, String
            tenantDomain, String idpName, String accessingOrganization, int appTenantID, boolean isSharedUser)
            throws IdentityOAuth2Exception {

        AuthenticatedUser authenticatedUser = createAuthenticatedUser(username, userStoreDomain, tenantDomain, idpName);
        authenticatedUser.setSharedUser(isSharedUser);
        // For organization bound access tokens, the authenticated user should be populated considering below factors.
        if (!OAuthConstants.AuthorizedOrganization.NONE.equals(accessingOrganization)) {
            addOrganizationUserDetails(authenticatedUser, accessingOrganization, tenantDomain,
                    IdentityTenantUtil.getTenantDomain(appTenantID), authenticatedUser.isFederatedUser());
        }
        return authenticatedUser;
    }

    /**
     * Creates an instance of AuthenticatedUser{@link AuthenticatedUser} for the given parameters.
     *
     * @param username              Username of the user.
     * @param userStoreDomain       User store domain.
     * @param tenantDomain          Tenant domain.
     * @param idpName               Idp name.
     * @param accessingOrganization The organization where the user is authorized to access.
     * @param appTenantDomain       The tenant domain of the application where user get authenticated.
     * @return An instance of AuthenticatedUser{@link AuthenticatedUser}
     */
    public static AuthenticatedUser createAuthenticatedUser(String username, String userStoreDomain, String
            tenantDomain, String idpName, String accessingOrganization, String appTenantDomain)
            throws IdentityOAuth2Exception {

        AuthenticatedUser authenticatedUser = createAuthenticatedUser(username, userStoreDomain, tenantDomain, idpName);
        // For organization bound access tokens, the authenticated user should be populated considering below factors.
        if (!OAuthConstants.AuthorizedOrganization.NONE.equals(accessingOrganization)) {
            addOrganizationUserDetails(authenticatedUser, accessingOrganization, tenantDomain, appTenantDomain,
                    authenticatedUser.isFederatedUser());
        }
        return authenticatedUser;
    }

    /**
     * Get the user if of the federated user from the user session store.
     *
     * @param username     Username.
     * @param tenantDomain Tenant domain.
     * @param idpName      IDP name.
     * @return User id associated with the given federated user.
     */
    private static String getUserIdOfFederatedUser(String username, String tenantDomain, String idpName) {

        String userId = null;
        int tenantId = IdentityTenantUtil.getTenantId(tenantDomain);
        try {
            int idpId = UserSessionStore.getInstance().getIdPId(idpName, tenantId);
            userId = UserSessionStore.getInstance().getFederatedUserId(username, tenantId, idpId);
        } catch (UserSessionException e) {
            // In here we better not log the user id.
            log.error("Error occurred while resolving the user id from the username for the federated user", e);
        }
        return userId;
    }

    public static String getIdTokenIssuer(String tenantDomain) throws IdentityOAuth2Exception {

        return getIdTokenIssuer(tenantDomain, false);
    }

    public static String getIdTokenIssuer(String tenantDomain, boolean isMtlsRequest) throws IdentityOAuth2Exception {

        String fapi2IdTokenIssuer = FapiUtil.getFapi2IdTokenIssuer(tenantDomain, null);
        if (StringUtils.isNotBlank(fapi2IdTokenIssuer)) {
            return fapi2IdTokenIssuer;
        }

        /*
        If the useEntityIDAsIssuerEnabled config is enabled, then the issuer will be the resident IdP entity id.
        Regardless of the request type (mtls or non-mtls), if the resident IdP entity id is available,
        it will be used as the issuer.
         */
        if (OAuthServerConfiguration.getInstance().getIsUseEntityIDAsIssuerEnabled()) {

            String residentIdp =  getResidentIdpEntityId(tenantDomain);
            if (StringUtils.isNotBlank(residentIdp)) {
                return residentIdp;
            }
        }

        if (IdentityTenantUtil.shouldUseTenantQualifiedURLs() && StringUtils.isEmpty(PrivilegedCarbonContext.
                getThreadLocalCarbonContext().getApplicationResidentOrganizationId())) {
            try {
                if (isMtlsRequest) {
                    return OAuthURL.getOAuth2MTLSTokenEPUrl();
                }

                return ServiceURLBuilder.create()
                        .addPath(OAUTH2_TOKEN_EP_URL)
                        .build()
                        .getAbsolutePublicURL();

            } catch (URLBuilderException e) {
                String errorMsg = String.format("Error while building the absolute url of the context: '%s',  for the" +
                        " tenant domain: '%s'", OAUTH2_TOKEN_EP_URL, tenantDomain);
                throw new IdentityOAuth2Exception(errorMsg, e);
            }
        } else {
            return getIssuerLocation(tenantDomain);
        }
    }

    public static String getIdTokenIssuer(String tenantDomain, String clientId, boolean isMtlsRequest)
            throws IdentityOAuth2Exception {

        String fapi2IdTokenIssuer = FapiUtil.getFapi2IdTokenIssuer(tenantDomain, clientId);
        if (StringUtils.isNotBlank(fapi2IdTokenIssuer)) {
            return fapi2IdTokenIssuer;
        }

        /*
        If the useEntityIDAsIssuerEnabled config is enabled, then the issuer will be the resident IdP entity id.
        Regardless of the request type (mtls or non-mtls), if the resident IdP entity id is available,
        it will be used as the issuer. When resident idp is used as the issuer, application level config to select
        issuer to be root or sub-org will not be applied as well.
         */
        if (OAuthServerConfiguration.getInstance().getIsUseEntityIDAsIssuerEnabled()) {

            String residentIdp =  getResidentIdpEntityId(tenantDomain);
            if (StringUtils.isNotBlank(residentIdp)) {
                return residentIdp;
            }
        }

        String accessingOrgId = PrivilegedCarbonContext.getThreadLocalCarbonContext()
                .getApplicationResidentOrganizationId();
        /*
         If accessingOrgId is not empty, then the request may come for an application which is
         registered directly in the organization of the accessingOrgId. spTenantDomain is used
         to get the idTokenIssuer for the token. In this scenario, the tenant domain that needs to be
         used as the issuer should be extracted from the application OIDC configurations. If that
         is not available then the root organization's issuer will be selected as the issuer.
        */
        if (StringUtils.isNotEmpty(accessingOrgId)) {
            try {
                OAuthAppDO oAuthAppDO = OAuth2Util.getAppInformationFromOrgHierarchy(clientId, accessingOrgId);
                String issuerOrg = oAuthAppDO.getIssuerOrg();
                if (StringUtils.isNotEmpty(issuerOrg)) {
                    String issuerTenantDomain = OAuth2ServiceComponentHolder.getInstance().getOrganizationManager().
                            resolveTenantDomain(issuerOrg);
                    return OAuth2OIDCConfigOrgUsageScopeUtils.getIssuerLocation(issuerTenantDomain);
                } else {
                    tenantDomain = PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain();
                }
            } catch (OrganizationManagementException | OAuth2OIDCConfigOrgUsageScopeMgtServerException |
                     InvalidOAuthClientException e) {
                throw new IdentityOAuth2Exception("Error occurred while retrieving issuer for clientId: " +
                        clientId, e);
            }
        }
        if (IdentityTenantUtil.shouldUseTenantQualifiedURLs() && StringUtils.isBlank(accessingOrgId)) {
            try {
                return isMtlsRequest ? OAuthURL.getOAuth2MTLSTokenEPUrl() :
                        ServiceURLBuilder.create().addPath(OAUTH2_TOKEN_EP_URL).setSkipDomainBranding(
                                OAuth2Constants.PORTAL_APP_IDS.contains(clientId)).build().getAbsolutePublicURL();
            } catch (URLBuilderException e) {
                String errorMsg = String.format("Error while building the absolute url of the context: '%s',  for the" +
                        " tenant domain: '%s'", OAUTH2_TOKEN_EP_URL, tenantDomain);
                throw new IdentityOAuth2Exception(errorMsg, e);
            }
        } else {
            return getIssuerLocation(tenantDomain);
        }
    }

    /**
     * Used to get the issuer url for a given tenant.
     *
     * @param tenantDomain Tenant domain.
     * @return Token issuer url.
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception.
     */
    public static String getIssuerLocation(String tenantDomain) throws IdentityOAuth2Exception {

        /*
         * IMPORTANT:
         * This method should only honor the given tenant.
         * Do not add any auto tenant resolving logic.
         */
        if (IdentityTenantUtil.isTenantQualifiedUrlsEnabled() || isBuildIssuerWithHostname()) {
            try {
                startTenantFlow(tenantDomain);
                return ServiceURLBuilder.create().addPath(OAUTH2_TOKEN_EP_URL).build().getAbsolutePublicURL();
            } catch (URLBuilderException e) {
                String errorMsg = String.format("Error while building the absolute url of the context: '%s',  for the" +
                        " tenant domain: '%s'", OAUTH2_TOKEN_EP_URL, tenantDomain);
                throw new IdentityOAuth2Exception(errorMsg, e);
            } finally {
                endTenantFlow();
            }
        } else {
            return getResidentIdpEntityId(tenantDomain);
        }
    }

    /**
     * Retrieve entity id of the resident identity provider.
     *
     * @param tenantDomain tenant domain.
     * @return idp entity id.
     * @throws IdentityOAuth2Exception when failed to retrieve the idp entity id.
     */
    public static String getResidentIdpEntityId(String tenantDomain) throws IdentityOAuth2Exception {

        IdentityProvider identityProvider = getResidentIdp(tenantDomain);
        FederatedAuthenticatorConfig[] fedAuthnConfigs = identityProvider.getFederatedAuthenticatorConfigs();
        // Get OIDC authenticator
        FederatedAuthenticatorConfig oidcAuthenticatorConfig =
                IdentityApplicationManagementUtil.getFederatedAuthenticator(fedAuthnConfigs,
                        IdentityApplicationConstants.Authenticator.OIDC.NAME);
        return IdentityApplicationManagementUtil.getProperty(oidcAuthenticatorConfig.getProperties(),
                IDP_ENTITY_ID).getValue();
    }

    /**
     * If enabled, hostname will be used to build the issuer of the ID token instead of entity id of the resident IDP.
     *
     * @return true if hostname is to be used to build the issuer of the ID token.
     */
    private static boolean isBuildIssuerWithHostname() {

        String buildIssuerWithHostname = IdentityUtil.getProperty(OAUTH_BUILD_ISSUER_WITH_HOSTNAME);
        return Boolean.parseBoolean(buildIssuerWithHostname);
    }

    private static IdentityProvider getResidentIdp(String tenantDomain) throws IdentityOAuth2Exception {

        try {
            return IdentityProviderManager.getInstance().getResidentIdP(tenantDomain);
        } catch (IdentityProviderManagementException e) {
            String errorMsg =
                    String.format("Error while getting Resident Identity Provider of '%s' tenant.", tenantDomain);
            throw new IdentityOAuth2Exception(errorMsg, e);
        }
    }

    /**
     * Used to build an OAuth revocation request DTO.
     *
     * @param oAuthClientAuthnContext OAuth client authentication context.
     * @param accessToken             Access token to be revoked.
     * @return Returns a OAuth revocation request DTO.
     */
    public static OAuthRevocationRequestDTO buildOAuthRevocationRequest(OAuthClientAuthnContext oAuthClientAuthnContext,
                                                                        String accessToken) {

        OAuthRevocationRequestDTO revocationRequestDTO = new OAuthRevocationRequestDTO();

        revocationRequestDTO.setToken(accessToken);
        revocationRequestDTO.setOauthClientAuthnContext(oAuthClientAuthnContext);
        revocationRequestDTO.setConsumerKey(oAuthClientAuthnContext.getClientId());

        return revocationRequestDTO;
    }

    /**
     * Find access tokenDO from token identifier by chaining through all available token issuers.
     *
     * @param tokenIdentifier access token data object from the validation request.
     * @return AccessTokenDO
     * @throws IdentityOAuth2Exception
     */
    public static AccessTokenDO findAccessToken(String tokenIdentifier, boolean includeExpired)
            throws IdentityOAuth2Exception {

        AccessTokenDO accessTokenDO;

        // Get a copy of the list of token issuers .
        Map<String, OauthTokenIssuer> allOAuthTokenIssuerMap = new HashMap<>(
                OAuthServerConfiguration.getInstance().getOauthTokenIssuerMap());

        // Differentiate default token issuers and other issuers for better performance.
        Map<String, OauthTokenIssuer> defaultOAuthTokenIssuerMap = new HashMap<>();
        extractDefaultOauthTokenIssuers(allOAuthTokenIssuerMap, defaultOAuthTokenIssuerMap);

        // First try default token issuers.
        accessTokenDO = getAccessTokenDOFromMatchingTokenIssuer(tokenIdentifier, defaultOAuthTokenIssuerMap,
                includeExpired);
        if (accessTokenDO != null) {
            return accessTokenDO;
        }

        // Loop through other issuer and try to get the hash.
        accessTokenDO = getAccessTokenDOFromMatchingTokenIssuer(tokenIdentifier, allOAuthTokenIssuerMap,
                includeExpired);

        // If the lookup is only for tokens in 'ACTIVE' state, APIs calling this method expect an
        // IllegalArgumentException with this message to be thrown to identify inactive/invalid tokens.
        if (accessTokenDO == null && !includeExpired) {
            throw new IllegalArgumentException(ACTIVE_ACCESS_TOKEN_NOT_FOUND_ERROR_MESSAGE);
        }
        return accessTokenDO;
    }

    /**
     * Loop through provided token issuer list and tries to get the access token DO.
     *
     * @param tokenIdentifier Provided token identifier.
     * @param tokenIssuerMap  List of token issuers.
     * @return Obtained matching access token DO if possible.
     * @throws IdentityOAuth2Exception
     */
    private static AccessTokenDO getAccessTokenDOFromMatchingTokenIssuer(String tokenIdentifier,
                                                                         Map<String, OauthTokenIssuer> tokenIssuerMap,
                                                                         boolean includeExpired)
            throws IdentityOAuth2Exception {

        AccessTokenDO accessTokenDO;
        if (tokenIssuerMap != null) {
            for (Map.Entry<String, OauthTokenIssuer> oauthTokenIssuerEntry : tokenIssuerMap.entrySet()) {
                try {
                    OauthTokenIssuer oauthTokenIssuer = oauthTokenIssuerEntry.getValue();
                    String tokenAlias = oauthTokenIssuer.getAccessTokenHash(tokenIdentifier);
                    if (oauthTokenIssuer.usePersistedAccessTokenAlias()) {
                        accessTokenDO = OAuth2Util.getAccessTokenDOFromTokenIdentifier(tokenAlias, includeExpired);
                    } else {
                        accessTokenDO = OAuth2Util.getAccessTokenDOFromTokenIdentifier(tokenIdentifier, includeExpired);
                    }
                    if (accessTokenDO != null) {
                        return accessTokenDO;
                    }
                } catch (OAuthSystemException e) {
                    if (log.isDebugEnabled()) {
                        if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                            log.debug("Token issuer: " + oauthTokenIssuerEntry.getKey() + " was tried and" +
                                    " failed to parse the received token: " + tokenIdentifier);
                        } else {
                            log.debug("Token issuer: " + oauthTokenIssuerEntry.getKey() + " was tried and" +
                                    " failed to parse the received token.");
                        }
                    }
                } catch (IllegalArgumentException e) {
                    if (log.isDebugEnabled()) {
                        if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                            log.debug("Token issuer: " + oauthTokenIssuerEntry.getKey() + " was tried and"
                                    + " failed to get the token from database: " + tokenIdentifier);
                        } else {
                            log.debug("Token issuer: " + oauthTokenIssuerEntry.getKey() + " was tried and"
                                    + " failed  to get the token from database.");
                        }
                    }
                }
            }
        }
        return null;
    }

    /**
     * Differentiate default token issuers from all available token issuers map.
     *
     * @param allOAuthTokenIssuerMap     Map of all available token issuers.
     * @param defaultOAuthTokenIssuerMap default token issuers
     */
    private static void extractDefaultOauthTokenIssuers(Map<String, OauthTokenIssuer> allOAuthTokenIssuerMap,
                                                        Map<String, OauthTokenIssuer> defaultOAuthTokenIssuerMap) {

        // TODO: 4/9/19 Implement logic to read default issuer from config.
        // TODO: 4/9/19 add sorting mechanism to use JWT issuer first.
        defaultOAuthTokenIssuerMap.put(OAuthServerConfiguration.JWT_TOKEN_TYPE,
                allOAuthTokenIssuerMap.get(OAuthServerConfiguration.JWT_TOKEN_TYPE));
        allOAuthTokenIssuerMap.remove(OAuthServerConfiguration.JWT_TOKEN_TYPE);

        defaultOAuthTokenIssuerMap.put(OAuthServerConfiguration.DEFAULT_TOKEN_TYPE,
                allOAuthTokenIssuerMap.get(OAuthServerConfiguration.DEFAULT_TOKEN_TYPE));
        allOAuthTokenIssuerMap.remove(OAuthServerConfiguration.DEFAULT_TOKEN_TYPE);
    }

    /**
     * Return access token identifier from OAuth2TokenValidationResponseDTO. This method validated the token against
     * the cache and the DB.
     *
     * @param tokenResponse OAuth2TokenValidationResponseDTO object.
     * @return extracted access token identifier.
     * @throws UserInfoEndpointException
     */
    public static String getAccessTokenIdentifier(OAuth2TokenValidationResponseDTO tokenResponse)
            throws UserInfoEndpointException {

        if (tokenResponse.getAuthorizationContextToken().getTokenString() != null) {
            AccessTokenDO accessTokenDO;
            try {
                accessTokenDO = OAuth2ServiceComponentHolder.getInstance().getTokenProvider()
                        .getVerifiedAccessToken(tokenResponse.getAuthorizationContextToken().getTokenString(), false);
            } catch (IdentityOAuth2Exception e) {
                throw new UserInfoEndpointException("Error occurred while obtaining access token.", e);
            }

            if (accessTokenDO != null) {
                return accessTokenDO.getAccessToken();
            }
        }
        return null;
    }

    /**
     * Retrieves and verifies an access token data object based on the provided
     * OAuth2TokenValidationResponseDTO, excluding expired tokens from verification.
     *
     * @param tokenResponse The OAuth2TokenValidationResponseDTO containing token information.
     * @return An Optional containing the AccessTokenDO if the token is valid (ACTIVE), or an empty Optional if the
     * token is not found in ACTIVE state.
     * @throws UserInfoEndpointException If an error occurs while obtaining the access token.
     */
    public static Optional<AccessTokenDO> getAccessTokenDO(OAuth2TokenValidationResponseDTO tokenResponse)
            throws UserInfoEndpointException {

        return getAccessTokenDO(tokenResponse, true);
    }

    /**
     * Retrieves and verifies an access token data object based on the provided
     * OAuth2TokenValidationResponseDTO, excluding expired tokens from verification.
     *
     * @param tokenResponse The OAuth2TokenValidationResponseDTO containing token information.
     * @param checkIndirectRevocation   A boolean flag indicating whether to check for indirect revocation.
     * @return An Optional containing the AccessTokenDO if the token is valid (ACTIVE), or an empty Optional if the
     * token is not found in ACTIVE state.
     * @throws UserInfoEndpointException If an error occurs while obtaining the access token.
     */
    public static Optional<AccessTokenDO> getAccessTokenDO(OAuth2TokenValidationResponseDTO tokenResponse,
                                                           boolean checkIndirectRevocation)
            throws UserInfoEndpointException {

        if (tokenResponse.getAuthorizationContextToken() != null &&
                tokenResponse.getAuthorizationContextToken().getAccessTokenDO() != null) {
            return Optional.ofNullable(tokenResponse.getAuthorizationContextToken().getAccessTokenDO());
        }

        if (tokenResponse.getAuthorizationContextToken() != null &&
                tokenResponse.getAuthorizationContextToken().getTokenString() != null) {
            try {
                AccessTokenDO accessTokenDO = OAuth2ServiceComponentHolder.getInstance().getTokenProvider()
                        .getVerifiedAccessToken(tokenResponse.getAuthorizationContextToken().getTokenString(),
                                false, checkIndirectRevocation);
                return Optional.ofNullable(accessTokenDO);
            } catch (IdentityOAuth2Exception e) {
                throw new UserInfoEndpointException("Error occurred while obtaining access token.", e);
            }
        } else {
            return Optional.empty();
        }
    }

    /**
     * There are cases where we store an 'alias' of the token returned to the client as the token inside IS.
     * For example, in the case of JWT access tokens we store the 'jti' claim in the database instead of the
     * actual JWT. Therefore we need to cache an AccessTokenDO with the stored token identifier.
     *
     * @param newTokenBean token DO to be added to the cache.
     */
    public static void addTokenDOtoCache(AccessTokenDO newTokenBean) throws IdentityOAuth2Exception {

        OauthTokenIssuer tokenIssuer = null;
        try {
            tokenIssuer = OAuth2Util.getOAuthTokenIssuerForOAuthApp(newTokenBean.getConsumerKey());
            String tokenAlias = tokenIssuer.getAccessTokenHash(newTokenBean.getAccessToken());
            OAuthCacheKey accessTokenCacheKey = new OAuthCacheKey(tokenAlias);
            AccessTokenDO tokenDO = AccessTokenDO.clone(newTokenBean);
            tokenDO.setAccessToken(tokenAlias);
            OAuthCache.getInstance().addToCache(accessTokenCacheKey, tokenDO);
            if (log.isDebugEnabled()) {
                if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                    log.debug("Access token DO was added to OAuthCache with cache key: "
                            + accessTokenCacheKey.getCacheKeyString());
                } else {
                    log.debug("Access token DO was added to OAuthCache");
                }
            }
        } catch (OAuthSystemException e) {
            if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                throw new IdentityOAuth2Exception("Error while getting the token alias from token issuer: " +
                        tokenIssuer.toString() + " for the token: " + newTokenBean.getAccessToken(), e);
            } else {
                throw new IdentityOAuth2Exception("Error while getting the token alias from token issuer: " +
                        tokenIssuer.toString(), e);
            }
        } catch (InvalidOAuthClientException e) {
            if (IdentityUtil.isTokenLoggable(IdentityConstants.IdentityTokens.ACCESS_TOKEN)) {
                throw new IdentityOAuth2Exception("Error while getting the token issuer for the token: " +
                        newTokenBean.getAccessToken(), e);
            } else {
                throw new IdentityOAuth2Exception("Error while getting the token issuer", e);
            }
        }
    }

    /**
     * Used to get the authenticated IDP name from a user.
     *
     * @param user Authenticated User.
     * @return Returns the authenticated IDP name.
     */
    public static String getAuthenticatedIDP(AuthenticatedUser user) {

        String authenticatedIDP;

        if (!OAuthServerConfiguration.getInstance().isMapFederatedUsersToLocal() && user.isFederatedUser()) {
            authenticatedIDP = user.getFederatedIdPName();
            if (log.isDebugEnabled()) {
                log.debug("User is federated and not mapped to local users. " +
                        "Authenticated IDP is set to:" + authenticatedIDP + " for user:"
                        + user.getLoggableUserId());
            }
        } else {
            authenticatedIDP = FrameworkConstants.LOCAL_IDP_NAME;
            if (log.isDebugEnabled()) {
                log.debug("IDP_ID column is available. Authenticated IDP is set to:" + authenticatedIDP +
                        " for user:" + user.getLoggableUserId());
            }
        }


        return authenticatedIDP;
    }

    /**
     * Returns the tenant ID to be used for the IDP column when persisting or querying tokens/codes.
     * For LOCAL IDP, the app tenant ID is used. For federated IDPs, the tenant ID is derived from the
     * authenticated user's tenant domain (which reflects the IDP's own tenant).
     *
     * @param authenticatedIDP the IDP name
     * @param appTenantId      the tenant ID of the application
     * @param user             the authenticated user
     * @return the tenant ID to be stored in the IDP tenant ID column
     * @throws IdentityOAuth2Exception if the tenant ID cannot be resolved.
     */
    public static int getIdpTenantId(String authenticatedIDP, int appTenantId, AuthenticatedUser user)
            throws IdentityOAuth2Exception {

        if (FrameworkConstants.LOCAL_IDP_NAME.equals(authenticatedIDP)) {
            // App tenant ID is used to preserve the existing behaviour for legacy SaaS applications.
            return appTenantId;
        }
        // For federated IDPs, the tenant ID is derived from the authenticated user's tenant domain.
        return getTenantId(user.getTenantDomain());
    }

    /**
     * Used to get the user store domain name from a user.
     *
     * @param user Authenticated User.
     * @return Returns the sanitized user store domain.
     */
    public static String getUserStoreDomain(AuthenticatedUser user) {

        String userDomain;
        if (!OAuthServerConfiguration.getInstance().isMapFederatedUsersToLocal() && user.isFederatedUser()) {
            if (log.isDebugEnabled()) {
                log.debug(" User is federated and not mapped to local users.");
            }
            userDomain = FrameworkConstants.FEDERATED_IDP_NAME;
        } else {
            userDomain = user.getUserStoreDomain();
            if (log.isDebugEnabled()) {
                log.debug("IDP_ID column is available. User is not federated or mapped to local users.");
            }
        }
        String sanitizedUserDomain = OAuth2Util.getSanitizedUserStoreDomain(userDomain);
        if (log.isDebugEnabled()) {
            log.debug("User domain is set to:" + sanitizedUserDomain + " for user:" + user.getLoggableUserId());
        }

        return sanitizedUserDomain;
    }

    /**
     * Check if the IDP_ID column is available in the relevant tables.
     *
     * @return True if IDP_ID column is available in all the relevant table.
     * @deprecated deprecated since IDP_ID column is available in all the relevant tables from WSO2 IS 7.0.0 onwards.
     */
    @Deprecated
    public static boolean checkIDPIdColumnAvailable() {

        log.debug("checkIDPIdColumnAvailable method is deprecated and always returns true.");
        return true;
    }

    public static boolean isAccessTokenExtendedTableExist() {

        return IdentityDatabaseUtil.isTableExists(OAuthConstants.ACCESS_TOKEN_STORE_ATTRIBUTES_TABLE);
    }

    /**
     * Check whether the CONSENTED_TOKEN column is available in IDN_OAUTH2_ACCESS_TOKEN table.
     *
     * @return True if the column is available.
     */
    public static boolean checkConsentedTokenColumnAvailable() {

        return FrameworkUtils.isTableColumnExists("IDN_OAUTH2_ACCESS_TOKEN", "CONSENTED_TOKEN");
    }

    /**
     * This can be used to load the oauth scope permissions bindings in oauth-scope-bindings.xml file.
     */
    public static void initiateOAuthScopePermissionsBindings(int tenantId) {

        if (Oauth2ScopeUtils.isSystemLevelInternalSystemScopeManagementEnabled()) {
            if (log.isDebugEnabled()) {
                log.debug("OAuth internal scopes permission binding initialization is skipped as the scopes " +
                        "are managed globally.");
            }
            return;
        }
        try {
            //Check login scope is available. If exists, assumes all scopes are loaded using the file.
            if (!hasScopesAlreadyAdded(tenantId)) {
                List<Scope> scopes = OAuth2ServiceComponentHolder.getInstance().getOauthScopeBinding();
                for (Scope scope : scopes) {
                    OAuthTokenPersistenceFactory.getInstance().getOAuthScopeDAO().addScope(scope, tenantId);
                }
                if (log.isDebugEnabled()) {
                    log.debug("OAuth scopes are loaded for the tenant : " + tenantId);
                }
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("OAuth scopes are already loaded");
                }
            }
        } catch (IdentityOAuth2ScopeException e) {
            log.error("Error while registering OAuth scopes with permissions bindings", e);
        }
    }

    private static boolean hasScopesAlreadyAdded(int tenantId) throws IdentityOAuth2ScopeServerException {

        Scope loginScope = OAuthTokenPersistenceFactory.getInstance().getOAuthScopeDAO().getScopeByName(
                INTERNAL_LOGIN_SCOPE, tenantId);
        if (loginScope == null) {
            return false;
        } else {
            List<ScopeBinding> scopeBindings = loginScope.getScopeBindings();
            for (ScopeBinding scopeBinding : scopeBindings) {
                if (PERMISSIONS_BINDING_TYPE.equalsIgnoreCase(scopeBinding.getBindingType())) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Check whether required token binding available in the request.
     *
     * @param tokenBinding token binding.
     * @param request      http request.
     * @return true if binding is valid.
     */
    public static boolean isValidTokenBinding(TokenBinding tokenBinding, HttpServletRequest request) {

        if (request == null || tokenBinding == null || StringUtils.isBlank(tokenBinding.getBindingReference())
                || StringUtils.isBlank(tokenBinding.getBindingType())) {
            return true;
        }

        /* The request token binding type can't be validated, as it is an auto generated UUID to issue unique JWT tokens
            by avoiding revocation of already issued JWT tokens. */
        if (OAuthConstants.REQUEST_BINDING_TYPE.equals(tokenBinding.getBindingType())) {
            return true;
        }

        Optional<TokenBinder> tokenBinderOptional = OAuth2ServiceComponentHolder.getInstance()
                .getTokenBinder(tokenBinding.getBindingType());
        if (!tokenBinderOptional.isPresent()) {
            log.warn("Token binder with type: " + tokenBinding.getBindingType() + " is not available.");
            return false;
        }

        return tokenBinderOptional.get().isValidTokenBinding(request, tokenBinding);
    }

    /**
     * Get public certificate from JWKS when kid and JWKS Uri is given.
     *
     * @param jwksUri - JWKS Uri
     * @return - X509Certificate
     * @throws IdentityOAuth2Exception - IdentityOAuth2Exception
     * @deprecated replaced with {@link #getEncryptionJWKFromJWKS(String, JWEAlgorithm)}
     */
    @Deprecated
    private static X509Certificate getPublicCertFromJWKS(String jwksUri) throws IdentityOAuth2Exception {
        if (log.isDebugEnabled()) {
            log.debug(String.format("Attempting to retrieve public certificate from the Jwks uri: %s.", jwksUri));
        }
        try {
            JWKSet publicKeys = JWKSet.load(new URL(jwksUri));
            JWK jwk = null;
            X509Certificate certificate;
            //Get the first signing JWK from the list
            List<JWK> jwkList = publicKeys.getKeys();

            for (JWK currentJwk : jwkList) {
                if (KeyUse.SIGNATURE == currentJwk.getKeyUse()) {
                    jwk = currentJwk;
                    break;
                }
            }

            if (jwk != null) {
                certificate = jwk.getParsedX509CertChain().get(0);
                if (log.isDebugEnabled()) {
                    log.debug(String.format("Retrieved the public signing certificate successfully from the " +
                            "jwks uri: %s", jwksUri));
                }
                return certificate;
            } else {
                throw new IdentityOAuth2Exception(String.format("Failed to retrieve public certificate from " +
                        "jwks uri: %s", jwksUri));
            }
        } catch (ParseException | IOException e) {
            throw new IdentityOAuth2Exception(String.format("Failed to retrieve public certificate from " +
                    "jwks uri: %s", jwksUri), e);
        }
    }

    /**
     * Get Jwks uri of SP when clientId and spTenantDomain is provided.
     *
     * @param clientId       - ClientId
     * @param spTenantDomain - Tenant domain
     * @return Jwks Url
     * @throws IdentityOAuth2Exception
     */
    public static String getSPJwksUrl(String clientId, String spTenantDomain) throws IdentityOAuth2Exception {

        ServiceProvider serviceProvider = OAuth2Util.getServiceProvider(clientId, spTenantDomain);
        String jwksUri = serviceProvider.getJwksUri();
        if (StringUtils.isNotBlank(jwksUri)) {
            if (log.isDebugEnabled()) {
                log.debug(String.format("Retrieved jwks uri: %s for the service provider associated with client_id: %s",
                        jwksUri, clientId));
            }
        }
        return jwksUri;
    }

    /**
     * Method to extract the SHA-256 JWK thumbprint from certificates.
     *
     * @param certificate x509 certificate
     * @return String thumbprint
     * @throws IdentityOAuth2Exception When failed to extract thumbprint
     */
    public static String getJwkThumbPrint(Certificate certificate) throws IdentityOAuth2Exception {

        if (log.isDebugEnabled()) {
            log.debug(String.format("Calculating SHA-256 JWK thumb-print for certificate: %s", certificate.toString()));
        }
        try {
            CertificateFactory cf = CertificateFactory.getInstance(Constants.X509);
            ByteArrayInputStream bais = new ByteArrayInputStream(certificate.getEncoded());
            X509Certificate x509 = (X509Certificate) cf.generateCertificate(bais);
            Base64URL jwkThumbprint;
            // check config to maintain backward compatibility with SHA-1 thumbprint
            if (Boolean.parseBoolean(IdentityUtil.getProperty(
                    IdentityConstants.OAuth.ENABLE_SHA256_JWK_THUMBPRINT))) {
                jwkThumbprint = RSAKey.parse(x509).computeThumbprint(Constants.SHA256);
            } else {
                jwkThumbprint = RSAKey.parse(x509).computeThumbprint(Constants.SHA1);
            }

            String thumbprintString = jwkThumbprint.toString();
            if (log.isDebugEnabled()) {
                log.debug(String.format("Calculated SHA-1 JWK thumbprint %s from the certificate",
                        thumbprintString));
            }
            return thumbprintString;
        } catch (CertificateException | JOSEException e) {
            throw new IdentityOAuth2Exception("Error occurred while generating SHA-1 JWK thumbprint", e);
        }
    }

    /**
     * Validates whether the tenant domain set in context matches with the app's tenant domain in tenant qualified
     * URL mode.
     *
     * @param tenantDomainOfApp Tenant domain of the app.
     * @throws InvalidOAuthClientException
     */
    public static void validateRequestTenantDomain(String tenantDomainOfApp) throws InvalidOAuthClientException {

        if (IdentityTenantUtil.isTenantQualifiedUrlsEnabled()) {

            String tenantDomainFromContext = getTenantDomain();
            String accessingOrgId = PrivilegedCarbonContext.getThreadLocalCarbonContext().
                    getAccessingOrganizationId();
            if (StringUtils.isNotBlank(accessingOrgId)) {
                try {
                    tenantDomainFromContext = OAuthComponentServiceHolder.getInstance().getOrganizationManager()
                            .resolveTenantDomain(accessingOrgId);
                } catch (OrganizationManagementException e) {
                    throw new InvalidOAuthClientException("Error while resolving tenant domain from organization id: "
                            + accessingOrgId, e);
                }
            }
            if (!StringUtils.equals(tenantDomainFromContext, tenantDomainOfApp)) {
                // This means the tenant domain sent in the request and app's tenant domain do not match.
                if (log.isDebugEnabled()) {
                    log.debug("A valid client with the given client_id cannot be found in " +
                            "tenantDomain: " + tenantDomainFromContext);
                }
                throw new InvalidOAuthClientException("no.valid.client.in.tenant");
            }
        }
    }

    /**
     * Validate the request tenant domain with application tenant domain.
     *
     * @param tenantDomainOfApp Tenant domain of the app.
     * @param clientId          Client Id.
     * @throws InvalidOAuthClientException If a valid client with the given client_id cannot be found in the tenant.
     * @throws IdentityOAuth2Exception   If an error occurs while validating the request tenant domain.
     */
    public static void validateRequestTenantDomain(String tenantDomainOfApp, String clientId)
            throws InvalidOAuthClientException, IdentityOAuth2Exception {

        if (IdentityTenantUtil.isTenantQualifiedUrlsEnabled()) {

            String tenantDomainFromContext = getTenantDomain();
            String accessingOrgId = PrivilegedCarbonContext.getThreadLocalCarbonContext().
                    getApplicationResidentOrganizationId();
            if (StringUtils.isNotBlank(accessingOrgId)) {
                ServiceProvider serviceProvider = OAuth2Util.getServiceProvider(clientId, tenantDomainOfApp);
                try {
                    String accessingOrgTenantDomain = OAuthComponentServiceHolder.getInstance().getOrganizationManager()
                            .resolveTenantDomain(accessingOrgId);
                    if (StringUtils.equals(tenantDomainOfApp, accessingOrgTenantDomain)) {
                        return;
                    }
                    if (serviceProvider.isEnhancedOrganizationAuthenticationEnabled()) {
                        OrganizationDiscoveryInput orgDiscoveryInput = new OrganizationDiscoveryInput.Builder()
                                .orgId(accessingOrgId)
                                .build();
                        OrganizationDiscoveryResult organizationDiscoveryResult = OAuth2ServiceComponentHolder
                                .getInstance().getOrganizationDiscoveryHandler()
                                .discoverOrganization(orgDiscoveryInput, serviceProvider.getApplicationResourceId(),
                                        tenantDomainOfApp);
                        if (organizationDiscoveryResult.isSuccessful()) {
                            return;
                        }
                    }
                } catch (FrameworkException e) {
                    throw new IdentityOAuth2Exception("Error while discovering organization for id: "
                            + accessingOrgId, e);
                } catch (OrganizationManagementException e) {
                    throw new IdentityOAuth2Exception("Error while resolving tenant domain from organization id: "
                            + accessingOrgId, e);
                }
                throw new InvalidOAuthClientException("no.valid.client.in.tenant");
            }
            if (!StringUtils.equals(tenantDomainFromContext, tenantDomainOfApp)) {
                // This means the tenant domain sent in the request and app's tenant domain do not match.
                if (log.isDebugEnabled()) {
                    log.debug("A valid client with the given client_id cannot be found in " +
                            "tenantDomain: " + tenantDomainFromContext);
                }
                throw new InvalidOAuthClientException("no.valid.client.in.tenant");
            }
        }
    }

    /**
     * Validates whether the tenant domain set in context matches with the app's tenant domain in tenant qualified
     * URL mode.
     *
     * @param tenantDomainOfApp Tenant domain of the app.
     * @param tokenReqDTO       Access token request DTO object that contains request parameters.
     * @throws InvalidOAuthClientException
     */
    public static void validateRequestTenantDomain(String tenantDomainOfApp, OAuth2AccessTokenReqDTO tokenReqDTO)
            throws InvalidOAuthClientException {

        if (IdentityTenantUtil.isTenantQualifiedUrlsEnabled()) {

            Optional<String> contextTenantDomainFromTokenReqDTO = getContextTenantDomainFromTokenReqDTO(tokenReqDTO);
            String tenantDomainFromContext;
            if (contextTenantDomainFromTokenReqDTO.isPresent()) {
                tenantDomainFromContext = contextTenantDomainFromTokenReqDTO.get();
                if (StringUtils.isBlank(tenantDomainFromContext)) {
                    tenantDomainFromContext = IdentityTenantUtil.resolveTenantDomain();
                }

                if (!StringUtils.equals(tenantDomainFromContext, tenantDomainOfApp)) {
                    // This means the tenant domain sent in the request and app's tenant domain do not match.
                    throw new InvalidOAuthClientException("A valid client with the given client_id cannot be found in "
                            + "tenantDomain: " + tenantDomainFromContext);
                }
            } else {
                validateRequestTenantDomain(tenantDomainOfApp);
            }
        }
    }

    /**
     * Validates whether the tenant domain set in context matches with the app's tenant domain in tenant qualified
     * URL mode and in org aware paths.
     *
     * @param tenantDomainOfApp Tenant domain of the app.
     * @param tokenReqDTO       Access token request DTO object that contains request parameters.
     * @throws InvalidOAuthClientException If a valid client with the given client_id cannot be found in the tenant.
     * @throws IdentityOAuth2Exception   If an error occurs while validating the request tenant domain.
     */
    public static void validateRequestTenantDomainWithOrgHierarchy(String tenantDomainOfApp,
                                                                   OAuth2AccessTokenReqDTO tokenReqDTO)
            throws InvalidOAuthClientException, IdentityOAuth2Exception {

        if (IdentityTenantUtil.isTenantQualifiedUrlsEnabled()) {

            Optional<String> contextTenantDomainFromTokenReqDTO = getContextTenantDomainFromTokenReqDTO(tokenReqDTO);
            String tenantDomainFromContext;
            if (contextTenantDomainFromTokenReqDTO.isPresent()) {
                tenantDomainFromContext = contextTenantDomainFromTokenReqDTO.get();
                if (StringUtils.isBlank(tenantDomainFromContext)) {
                    tenantDomainFromContext = IdentityTenantUtil.resolveTenantDomain();
                }

                if (!StringUtils.equals(tenantDomainFromContext, tenantDomainOfApp)) {
                    // This means the tenant domain sent in the request and app's tenant domain do not match.
                    throw new InvalidOAuthClientException("A valid client with the given client_id cannot be found in "
                            + "tenantDomain: " + tenantDomainFromContext);
                }
            } else {
                validateRequestTenantDomain(tenantDomainOfApp, tokenReqDTO.getClientId());
            }
        }
    }

    private static Optional<String> getContextTenantDomainFromTokenReqDTO(OAuth2AccessTokenReqDTO tokenReqDTO) {

        if (tokenReqDTO == null || tokenReqDTO.getParameters() == null) {
            return Optional.empty();
        }

        String tenantDomainFromContext =
                tokenReqDTO.getParameters().get(OAuthConstants.TENANT_DOMAIN_FROM_CONTEXT);
        if (StringUtils.isNotBlank(tenantDomainFromContext)) {
            return Optional.of(tenantDomainFromContext);
        }
        return Optional.empty();
    }

    private static void startTenantFlow(String tenantDomain) {

        PrivilegedCarbonContext.startTenantFlow();
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain(tenantDomain);
        PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantId(IdentityTenantUtil.getTenantId(tenantDomain));
    }

    private static void endTenantFlow() {

        PrivilegedCarbonContext.endTenantFlow();
    }

    /**
     * Determines if the scope is specified in the allowed scopes list.
     *
     * @param allowedScopesList Allowed scopes list
     * @param scope             The scope key to check.
     * @return - 'true' if the scope is allowed. 'false' if not.
     */
    public static boolean isAllowedScope(List<String> allowedScopesList, String scope) {

        for (String scopeTobeSkipped : allowedScopesList) {
            if (scope.matches(scopeTobeSkipped)) {
                if (log.isDebugEnabled()) {
                    log.debug(scope + " is found in the allowed list of scopes.");
                }
                return true;
            }
        }
        return false;
    }

    /**
     * Util method to get Identity Provider by name and tenant domain.
     *
     * @param identityProviderName Identity provider
     * @param tenantDomain         Tenant domain
     * @return Identity Provider
     * @throws IdentityOAuth2Exception If were unable to get Identity provider.
     */
    public static IdentityProvider getIdentityProvider(String identityProviderName, String tenantDomain)
            throws IdentityOAuth2Exception {

        try {
            if (OAuth2ServiceComponentHolder.getInstance().getIdpManager() != null) {
                return OAuth2ServiceComponentHolder.getInstance().getIdpManager().getIdPByName(identityProviderName,
                        tenantDomain, false, SharedIdPResolveType.FULL_RESOLVED);
            } else {
                String errorMsg = String.format("Unable to retrieve Idp manager. Error while " +
                        "getting '%s' Identity  Provider of '%s' tenant.", identityProviderName, tenantDomain);
                throw new IdentityOAuth2Exception(errorMsg);
            }
        } catch (IdentityProviderManagementException e) {
            String errorMsg =
                    String.format("Error while getting '%s' Identity Provider of '%s' tenant.", identityProviderName,
                            tenantDomain);
            throw new IdentityOAuth2Exception(errorMsg, e);
        }
    }

    /**
     * Get Internal/everyone role for corresponding user using realm configuration.
     *
     * @param user Authenticated user
     * @return Internal/everyone role
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception
     */
    public static String getInternalEveryoneRole(AuthenticatedUser user) throws IdentityOAuth2Exception {

        try {
            RealmConfiguration realmConfiguration;
            RealmService realmService = OAuthComponentServiceHolder.getInstance().getRealmService();
            int tenantId = getTenantId(user.getTenantDomain());
            if (realmService != null && tenantId != org.wso2.carbon.base.MultitenantConstants.INVALID_TENANT_ID) {
                UserStoreManager userStoreManager;
                userStoreManager = (UserStoreManager) realmService.getTenantUserRealm(tenantId).getUserStoreManager();
                if (userStoreManager != null) {
                    realmConfiguration = userStoreManager.getRealmConfiguration();
                    return realmConfiguration.getEveryOneRoleName();
                }
            }
            return null;
        } catch (UserStoreException e) {
            String errorMsg =
                    "Error while getting Realm configuration of tenant " + user.getTenantDomain();
            throw new IdentityOAuth2Exception(errorMsg, e);
        }
    }

    /**
     * Get a filtered set of scopes after dropping unregistered scopes.
     *
     * @param requestedScopesArr Array of requested scopes.
     * @param tenantDomain       Tenant domain.
     * @return Filtered set of scopes after dropping unregistered scopes.
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception
     */
    public static String[] dropUnregisteredScopes(String[] requestedScopesArr, String tenantDomain)
            throws IdentityOAuth2Exception {

        if (ArrayUtils.isEmpty(requestedScopesArr)) {
            if (log.isDebugEnabled()) {
                log.debug("Scope string is empty. No scopes to check for unregistered scopes.");
            }
            return requestedScopesArr;
        }
        try {
            int tenantId = IdentityTenantUtil.getTenantId(tenantDomain);
            String requestedScopes = StringUtils.join(requestedScopesArr, " ");
            boolean shouldIncludeOIDCScopes = !shouldDropUnrequestedOIDCScopes();
            Set<Scope> registeredScopeSet = OAuthTokenPersistenceFactory.getInstance().getOAuthScopeDAO()
                    .getRequestedScopesOnly(tenantId, shouldIncludeOIDCScopes, requestedScopes);
            List<String> filteredScopes = new ArrayList<>();
            registeredScopeSet.forEach(scope -> filteredScopes.add(scope.getName()));

            if (log.isDebugEnabled()) {
                log.debug(String.format("Dropping unregistered scopes. Requested scopes: %s | Filtered result: %s",
                        requestedScopes,
                        StringUtils.join(filteredScopes, " ")));
            }
            return filteredScopes.toArray(new String[0]);
        } catch (IdentityOAuth2ScopeServerException e) {
            throw new IdentityOAuth2Exception("Error occurred while retrieving registered scopes.", e);
        }
    }

    public static String resolveUsernameFromUserId(String tenantDomain, String userId) throws UserStoreException {

        RealmService realmService = OAuthComponentServiceHolder.getInstance().getRealmService();

        int tenantId = realmService.getTenantManager().getTenantId(tenantDomain);

        AbstractUserStoreManager userStoreManager
                = (AbstractUserStoreManager) realmService.getTenantUserRealm(tenantId).getUserStoreManager();
        return userStoreManager.getUserNameFromUserID(userId);
    }

    /**
     * Check whether the given agent exists.
     *
     * @param tenantDomain Tenant domain the agent belongs to.
     * @param agentId      Agent's id.
     * @return {@code true} if the given agent id exists in the user store, {@code false} otherwise.
     * @throws UserStoreException If a failure occurs while accessing the user store.
     */
    public static boolean isExistingAgent(String tenantDomain, String agentId) throws UserStoreException {

        String domainQualifiedUsername = resolveUsernameFromUserId(tenantDomain, agentId);
        return StringUtils.isNotBlank(domainQualifiedUsername);
    }

    /**
     * Check whether the agent is in a usable state.
     *
     * @param tenantDomain Tenant domain the agent belongs to.
     * @param agentId      Agent's id.
     * @return {@code true} if the agent exists and is active, {@code false} otherwise.
     * @throws UserStoreException If a failure occurs while accessing the user store.
     */
    public static boolean isAgentEnabled(String tenantDomain, String agentId) throws UserStoreException {

        RealmService realmService = OAuthComponentServiceHolder.getInstance().getRealmService();
        int tenantId = realmService.getTenantManager().getTenantId(tenantDomain);
        AbstractUserStoreManager userStoreManager
                = (AbstractUserStoreManager) realmService.getTenantUserRealm(tenantId).getUserStoreManager();

        String accountLocked = userStoreManager.getUserClaimValueWithID(agentId,
                OAuth2Constants.ACCOUNT_LOCKED_CLAIM_URI, null);
        return !Boolean.parseBoolean(accountLocked);
    }

    /**
     * Resolve the display name of an agent from its agent id.
     *
     * @param tenantDomain Tenant domain the agent belongs to.
     * @param agentId      Agent's id.
     * @return The agent's display name, or {@code null} if it cannot be resolved.
     * @throws UserStoreException If a failure occurs while accessing the user store.
     */
    public static String resolveAgentName(String tenantDomain, String agentId) throws UserStoreException {

        RealmService realmService = OAuthComponentServiceHolder.getInstance().getRealmService();
        int tenantId = realmService.getTenantManager().getTenantId(tenantDomain);

        AbstractUserStoreManager userStoreManager
                = (AbstractUserStoreManager) realmService.getTenantUserRealm(tenantId).getUserStoreManager();
        return userStoreManager.getUserClaimValueWithID(agentId, OAuth2Constants.AGENT_NAME_CLAIM_URI, null);
    }

    /**
     * Check whether the tenant's agents are managed in an external system.
     *
     * @param tenantDomain Tenant domain.
     * @return {@code true} if the tenant's agents are externally managed, {@code false} otherwise (default).
     * @throws AgentConfigMgtException If a failure occurs while resolving the tenant agent configuration.
     */
    public static boolean isAgentExternallyManaged(String tenantDomain) throws AgentConfigMgtException {

        return OAuth2ServiceComponentHolder.getInstance().getAgentConfigMgtService().getAgentConfig(tenantDomain)
                .isAgentsExternallyManaged();
    }

    /**
     * Resolve tenant domain from the httpServlet request.
     *
     * @param request HttpServlet Request.
     * @return Tenant Domain.
     */
    public static String resolveTenantDomain(HttpServletRequest request) {

        if (!IdentityTenantUtil.isTenantedSessionsEnabled()) {
            return MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;
        }
        return IdentityTenantUtil.resolveTenantDomain();
    }

    /**
     * Get user role list from federated user attributes.
     *
     * @param userAttributes User attribute.
     * @return User role-list.
     */
    public static List<String> getRolesFromFederatedUserAttributes(Map<ClaimMapping, String> userAttributes) {

        Optional<ClaimMapping> roleClaimMapping = Optional.ofNullable(userAttributes).get().entrySet().stream()
                .map(entry -> entry.getKey())
                .filter(claim -> StringUtils.equals(OIDC_ROLE_CLAIM_URI, claim.getRemoteClaim().getClaimUri()))
                .findFirst();

        if (roleClaimMapping.isPresent()) {
            return Arrays.asList(userAttributes.get(roleClaimMapping.get())
                    .split(Pattern.quote(FrameworkUtils.getMultiAttributeSeparator())));
        }

        return Collections.emptyList();
    }

    /**
     * Check federated role based authorization enabled or not.
     *
     * @param requestMsgCtx Token request message context.
     * @return Role based authz flow enabled or not.
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception.
     */
    public static boolean isFederatedRoleBasedAuthzEnabled(OAuthTokenReqMessageContext requestMsgCtx)
            throws IdentityOAuth2Exception {

        String clientId = requestMsgCtx.getOauth2AccessTokenReqDTO().getClientId();
        return isFederatedRoleBasedAuthzEnabled(clientId);
    }

    /**
     * Check federated role based authorization enabled or not.
     *
     * @param oauthAuthzMsgCtx OAuth authorization request message context.
     * @return Role based authz flow enabled or not.
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception.
     */
    public static boolean isFederatedRoleBasedAuthzEnabled(OAuthAuthzReqMessageContext oauthAuthzMsgCtx)
            throws IdentityOAuth2Exception {

        String clientId = oauthAuthzMsgCtx.getAuthorizationReqDTO().getConsumerKey();
        return isFederatedRoleBasedAuthzEnabled(clientId);
    }

    /**
     * Check federated role based authorization enabled or not.
     *
     * @param clientId Application's client ID.
     * @return Role based authz flow enabled or not.
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception.
     */
    public static boolean isFederatedRoleBasedAuthzEnabled(String clientId) throws IdentityOAuth2Exception {

        List<String> federatedRoleBasedAuthzApps = IdentityUtil.getPropertyAsList(FIDP_ROLE_BASED_AUTHZ_APP_CONFIG);
        boolean isFederatedRoleBasedAuthzEnabled = false;
        if (!federatedRoleBasedAuthzApps.isEmpty()) {
            OAuthAppDO app;
            String accessingOrgId = PrivilegedCarbonContext.getThreadLocalCarbonContext().getAccessingOrganizationId();
            try {
                if (StringUtils.isNotEmpty(accessingOrgId)) {
                    app = getAppInformationFromOrgHierarchy(clientId, accessingOrgId);
                } else {
                    app = getAppInformationByClientId(clientId);
                }
            } catch (InvalidOAuthClientException e) {
                if (log.isDebugEnabled()) {
                    log.debug("Error while retrieving the Application Information for client id: "
                            + clientId, e);
                }
                throw new IdentityOAuth2Exception(e.getMessage(), e);
            }
            String appTenantDomain = getTenantDomainOfOauthApp(app);
            if (StringUtils.equals(MultitenantConstants.SUPER_TENANT_DOMAIN_NAME, appTenantDomain)
                    && federatedRoleBasedAuthzApps.contains(app.getApplicationName())) {
                isFederatedRoleBasedAuthzEnabled = true;
            }
        }
        return isFederatedRoleBasedAuthzEnabled;
    }

    /**
     * Get allowed grant type list for renewing token without revoking existing token.
     *
     * @return Allowed grant type list.
     */
    public static ArrayList<String> getJWTRenewWithoutRevokeAllowedGrantTypes() {

        ArrayList<String> allowedGrantTypes;
        Object value = IdentityConfigParser.getInstance().getConfiguration()
                .get(RENEW_TOKEN_WITHOUT_REVOKING_EXISTING_ALLOWED_GRANT_TYPES_CONFIG);
        if (value == null) {
            allowedGrantTypes = new ArrayList<>(Arrays.asList(OAuthConstants.GrantTypes.CLIENT_CREDENTIALS));
        } else if (value instanceof ArrayList) {
            allowedGrantTypes = (ArrayList) value;
        } else {
            allowedGrantTypes = new ArrayList<>(Collections.singletonList((String) value));
        }
        if (log.isDebugEnabled()) {
            log.debug("Allowed grant types for renewing token without revoking existing token: " + allowedGrantTypes);
        }

        return allowedGrantTypes;
    }

    /**
     * Get the external consent page url configured for the tenant domain.
     *
     * @param tenantDomain Tenant Domain.
     * @return External consent page url.
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception.
     */
    public static String resolveExternalConsentPageUrl(String tenantDomain) throws IdentityOAuth2Exception {

        String externalConsentPageUrl = "";
        try {
            externalConsentPageUrl = OAuth2ServiceComponentHolder.getConsentServerConfigsManagementService()
                    .getExternalConsentPageUrl(tenantDomain);

        } catch (ConsentServerConfigsMgtException e) {
            throw new IdentityOAuth2Exception("Error while retrieving external consent page url from the " +
                    "configuration store for tenant domain : " + tenantDomain, e);
        }

        return externalConsentPageUrl;
    }

    /**
     * Check whether the external consent page is enforced at the organization level.
     * When enforced, the external consent page is used regardless of the application-level configuration.
     *
     * @param tenantDomain Tenant domain.
     * @return True if the external consent page is enforced at the organization level.
     */
    public static boolean isExternalConsentPageEnforced(String tenantDomain) {

        try {
            ConsentServerConfigsManagementService consentServerConfigsManagementService =
                    OAuth2ServiceComponentHolder.getConsentServerConfigsManagementService();
            if (consentServerConfigsManagementService == null) {
                if (log.isDebugEnabled()) {
                    log.debug("ConsentServerConfigsManagementService is not available. " +
                            "Skipping org-level external consent page enforcement check for tenant domain: " +
                            tenantDomain);
                }
                return false;
            }
            return consentServerConfigsManagementService.isExternalConsentPageEnforced(tenantDomain);
        } catch (ConsentServerConfigsMgtException e) {
            if (log.isDebugEnabled()) {
                log.debug("Error while checking external consent page enforcement for tenant domain: " +
                        tenantDomain, e);
            }
            return false;
        }
    }

    /**
     * Check whether FAPI 2.0 is enabled in the organization.
     *
     * @param tenantDomain The tenant domain of the organization.
     * @return Whether FAPI 2.0 is enabled for the given tenant.
     */
    public static boolean isFapi2Enabled(String tenantDomain) {

        FapiConfigMgtService fapiConfigMgtService =
                OAuth2ServiceComponentHolder.getInstance().getFapiConfigMgtService();
        if (fapiConfigMgtService == null) {
            if (log.isDebugEnabled()) {
                log.debug("FapiConfigMgtService is not available. Treating FAPI 2.0 as disabled for tenant: "
                        + tenantDomain);
            }
            return false;
        }
        try {
            FapiConfig fapiConfig = fapiConfigMgtService.getFapiConfig(tenantDomain);
            return fapiConfig.isEnabled() && CollectionUtils.isNotEmpty(fapiConfig.getSupportedProfiles())
                    && fapiConfig.getSupportedProfiles().contains(FapiProfileEnum.FAPI2_SECURITY);
        } catch (FapiConfigMgtException e) {
            if (log.isDebugEnabled()) {
                log.debug("Error retrieving FAPI configuration for tenant: " + tenantDomain
                        + ". Treating FAPI 2.0 as disabled.", e);
            }
            return false;
        }
    }

    /**
     * Check whether the application should be FAPI conformant.
     *
     * @param clientId Client ID of the application.
     * @return Whether the application should be FAPI conformant.
     * @throws IdentityOAuth2Exception InvalidOAuthClientException
     * @deprecated Use {@link org.wso2.carbon.identity.oauth2.fapi.utils.FapiUtil#isFapiConformantApp(String)} instead.
     */
    @Deprecated(forRemoval = true)
    public static boolean isFapiConformantApp(String clientId)
            throws IdentityOAuth2Exception, InvalidOAuthClientException {

        return FapiUtil.isFapiConformantApp(clientId);
    }

    /**
     * Check whether basic authorization header exists in a request.
     *
     * @param request Http servlet request.
     * @return True if basic authorization header exists.
     */
    public static boolean isBasicAuthorizationHeaderExists(HttpServletRequest request) {

        String authorizationHeader = request.getHeader(HTTPConstants.HEADER_AUTHORIZATION);
        if (StringUtils.isEmpty(authorizationHeader)) {
            authorizationHeader = request.getHeader(HTTPConstants.HEADER_AUTHORIZATION.toLowerCase());
        }
        /*
            authorizationHeader should be case-insensitive according to the
            "The 'Basic' HTTP Authentication Scheme" spec (https://tools.ietf.org/html/rfc7617#page-3),
            "Note that both scheme and parameter names are matched case-insensitively."
         */
        return StringUtils.isNotEmpty(authorizationHeader)
                && authorizationHeader.toUpperCase().startsWith(BASIC_AUTHORIZATION_PREFIX.toUpperCase());
    }

    /**
     * Get the oauth credentials from the oauth header.
     *
     * @param request Http servlet request.
     * @return An array of string credentials.
     * @throws OAuthClientAuthnException If an error occurs.
     */
    public static String[] extractCredentialsFromAuthzHeader(HttpServletRequest request)
            throws OAuthClientAuthnException {

        if (!isBasicAuthorizationHeaderExists(request)) {
            String errMsg = "Basic authorization header is not available in the request.";
            throw new OAuthClientAuthnException(errMsg, OAuth2ErrorCodes.INVALID_REQUEST);
        }

        String authorizationHeader = request.getHeader(HTTPConstants.HEADER_AUTHORIZATION);
        if (StringUtils.isEmpty(authorizationHeader)) {
            authorizationHeader = request.getHeader(HTTPConstants.HEADER_AUTHORIZATION.toLowerCase());
        }

        return OAuthUtils.decodeClientAuthenticationHeader(authorizationHeader);
    }


    /**
     * Get the bearer token from the oauth header.
     *
     * @param request Http servlet request.
     * @return Bearer token.
     * @throws OAuthClientAuthnException If an error occurs.
     */
    public static String extractBearerTokenFromAuthzHeader(HttpServletRequest request)
            throws OAuthClientAuthnException {

        String authorizationHeader = request.getHeader(HTTPConstants.HEADER_AUTHORIZATION);
        if (StringUtils.isEmpty(authorizationHeader)) {
            authorizationHeader = request.getHeader(HTTPConstants.HEADER_AUTHORIZATION.toLowerCase());
        }

        if (StringUtils.isNotEmpty(authorizationHeader) &&
                authorizationHeader.toLowerCase().startsWith(BEARER_AUTHORIZATION_PREFIX.toLowerCase())) {
            return OAuthUtils.getAuthHeaderField(authorizationHeader);
        } else {
            String errMsg = "Bearer authorization header is not available in the request.";
            throw new OAuthClientAuthnException(errMsg, OAuth2ErrorCodes.INVALID_REQUEST);
        }
    }

    /**
     * Retrieve the list of client authentication methods supported by the server.
     *
     * @return Client authentication methods supported by the server.
     */
    public static String[] getSupportedClientAuthMethods() {

        HashSet<ClientAuthenticationMethodModel> clientAuthenticators = OAuth2Util.getSupportedAuthenticationMethods();
        HashSet<String> supportedClientAuthMethods = new HashSet<>();
        for (ClientAuthenticationMethodModel authMethod : clientAuthenticators) {
            supportedClientAuthMethods.add(authMethod.getName());
        }
        return supportedClientAuthMethods.toArray(new String[0]);
    }

    /**
     * Retrieve the list of client authentication methods supported by the server with the authenticator display name.
     *
     * @return Client authentication methods supported by the server.
     */
    public static HashSet<ClientAuthenticationMethodModel> getSupportedAuthenticationMethods() {

        List<OAuthClientAuthenticator> clientAuthenticators = OAuth2ServiceComponentHolder.getAuthenticationHandlers();
        HashSet<ClientAuthenticationMethodModel> supportedClientAuthMethods = new HashSet<>();
        for (OAuthClientAuthenticator clientAuthenticator : clientAuthenticators) {
            List<ClientAuthenticationMethodModel> supportedAuthMethods = clientAuthenticator
                    .getSupportedClientAuthenticationMethods();
            if (!supportedAuthMethods.isEmpty()) {
                supportedClientAuthMethods.addAll(supportedAuthMethods);
            }
        }
        return supportedClientAuthMethods;
    }

    /**
     * Check if impersonated refresh token is enabled.
     *
     * @return True if impersonated refresh token is enabled.
     */
    public static boolean isImpersonatedRefreshTokenEnabled() {

        if (IdentityUtil.getProperty(OAuth2Constants.IMPERSONATED_REFRESH_TOKEN_ENABLE) != null) {
            return Boolean.parseBoolean(IdentityUtil.getProperty(OAuth2Constants.IMPERSONATED_REFRESH_TOKEN_ENABLE));
        }
        if (log.isDebugEnabled()) {
            log.debug("Impersonated refresh token configuration not found, " +
                    "using default: " + OAuth2Constants.DEFAULT_IMPERSONATED_REFRESH_TOKEN_ENABLED);
        }
        return OAuth2Constants.DEFAULT_IMPERSONATED_REFRESH_TOKEN_ENABLED;
    }

    /**
     * Check if token persistence is enabled.
     *
     * @return True if token persistence is enabled.
     */
    public static boolean isTokenPersistenceEnabled() {

        if (IdentityUtil.getProperty(OAuth2Constants.OAUTH_TOKEN_PERSISTENCE_ENABLE) != null) {
            return Boolean.parseBoolean(IdentityUtil.getProperty(OAuth2Constants.OAUTH_TOKEN_PERSISTENCE_ENABLE));
        }
        return OAuth2Constants.DEFAULT_PERSIST_ENABLED;
    }

    /**
     * Resolves the grant type from the response type for implicit and hybrid flows.
     *
     * @param responseType Response type Eg: token, id_token
     * @return Grant type
     */
    public static String getGrantType(String responseType) {

        String grantType;
        if (StringUtils.contains(responseType, OAuthConstants.GrantTypes.TOKEN)) {
            // This sets the grant type for implicit when response_type contains 'token' or 'id_token'.
            grantType = OAuthConstants.GrantTypes.IMPLICIT;
        } else {
            grantType = responseType;
        }
        return grantType;
    }

    /**
     * Retrieve the list of token binding types supported by the server.
     *
     * @return Token binding types supported by the server.
     */
    public static List<String> getSupportedTokenBindingTypes() {

        List<TokenBindingMetaDataDTO> supportedTokenBindings = OAuthComponentServiceHolder.getInstance()
                .getTokenBindingMetaDataDTOs();
        List<String> supportedBindingTypes = new ArrayList<>();
        for (TokenBindingMetaDataDTO tokenBindingMetaDataDTO : supportedTokenBindings) {
            supportedBindingTypes.add(tokenBindingMetaDataDTO.getTokenBindingType());
        }
        return supportedBindingTypes;
    }

    /**
     * Utility method to check if server compatible with client ID tenant unification.
     * With the client ID tenant unification, the OAuth client ID will be unique only for the tenant. This
     * requires enabling both the tenant qualified URLs and tenanted sessions. If any of these configs are disabled,
     * the IDN_OAUTH_CONSUMER_APPS table need to have a unique key constraint for the consumer_key column.
     *
     * @return true if compliant.
     */
    public static boolean isCompliantWithClientIDTenantUnification() throws IdentityOAuth2Exception {

        boolean isClientIdUnique = new OAuthAppDAO().isClientIDUniqueConstraintExistsInConsumerAppsTable();

        if (isClientIdUnique) {
            return true;
        } else {
            return IdentityTenantUtil.isTenantQualifiedUrlsEnabled() && IdentityTenantUtil.isTenantedSessionsEnabled();
        }
    }

    /**
     * Check if oauth code persistence is enabled.
     *
     * @return True if oauth code persistence is enabled.
     */
    public static boolean isAuthCodePersistenceEnabled() {

        if (IdentityUtil.getProperty(OAuth2Constants.OAUTH_CODE_PERSISTENCE_ENABLE) != null) {
            return Boolean.parseBoolean(IdentityUtil.getProperty(OAuth2Constants.OAUTH_CODE_PERSISTENCE_ENABLE));
        }
        return OAuth2Constants.DEFAULT_PERSIST_ENABLED;
    }

    /**
     * Check if revoke token headers is enabled.
     *
     * @return True if oauth code persistence is enabled.
     */
    public static boolean isRevokeTokenHeadersEnabled() {

        if (IdentityUtil.getProperty(OAuth2Constants.OAUTH_ENABLE_REVOKE_TOKEN_HEADERS) != null) {
            return Boolean.parseBoolean(IdentityUtil.getProperty(OAuth2Constants.OAUTH_ENABLE_REVOKE_TOKEN_HEADERS));
        }
        return true;
    }

    /**
     * Check whether the request is an API based authentication request.
     *
     * @param request HttpServletRequest
     * @return True if the request is an API based authentication request.
     */
    public static boolean isApiBasedAuthenticationFlow(HttpServletRequest request) {

        return StringUtils.equals(OAuthConstants.ResponseModes.DIRECT,
                request.getParameter(OAuthConstants.OAuth20Params.RESPONSE_MODE));
    }

    /**
     * Check whether the invoked grant supports API based authentication.
     *
     * @param request HttpServletRequest
     * @return True if the grant supports API based authentication.
     */
    public static boolean isApiBasedAuthSupportedGrant(HttpServletRequest request) {

        return StringUtils.equals(OAuthConstants.CODE,
                request.getParameter(OAuthConstants.OAuth20Params.RESPONSE_TYPE)) ||
                StringUtils.equals(RESPONSE_TYPE_DEVICE,
                        request.getParameter(OAuthConstants.OAuth20Params.RESPONSE_TYPE));
    }

    /**
     * Resolve Console application callback url for a specific tenant based on the callback url configured in toml.
     *
     * @param tenantDomain Tenant domain.
     * @return Console callback url.
     */
    public static String getConsoleCallbackFromServerConfig(String tenantDomain) {

        String callbackUrl = IdentityUtil.getProperty(OAuth2Constants.CONSOLE_CALLBACK_URL_FROM_SERVER_CONFIGS);
        if (StringUtils.isNotBlank(callbackUrl)) {
            // If callback is a regex pattern, return it as it is.
            if (callbackUrl.startsWith(OAuthConstants.CALLBACK_URL_REGEXP_PREFIX)) {
                return callbackUrl;
            }

            if (MultitenantConstants.SUPER_TENANT_DOMAIN_NAME.equals(tenantDomain)) {
                callbackUrl = "regexp=(" + callbackUrl.replace(OAuth2Constants.TENANT_DOMAIN_PLACEHOLDER, tenantDomain)
                        + "|" + callbackUrl.replace("/t/" + OAuth2Constants.TENANT_DOMAIN_PLACEHOLDER, "") + ")";
            } else {
                callbackUrl = callbackUrl.replace(OAuth2Constants.TENANT_DOMAIN_PLACEHOLDER, tenantDomain);
            }
            return callbackUrl;
        }
        return null;
    }

    /**
     * Resolve MyAccount application callback url for a specific tenant based on the callback url configured in toml.
     *
     * @param tenantDomain Tenant domain.
     * @return MyAccount callback url.
     */
    public static String getMyAccountCallbackFromServerConfig(String tenantDomain) {

        String callbackUrl = IdentityUtil.getProperty(OAuth2Constants.MY_ACCOUNT_CALLBACK_URL_FROM_SERVER_CONFIGS);
        if (StringUtils.isNotBlank(callbackUrl)) {
            // If callback is a regex pattern, return it as it is.
            if (callbackUrl.startsWith(OAuthConstants.CALLBACK_URL_REGEXP_PREFIX)) {
                return callbackUrl;
            }

            if (MultitenantConstants.SUPER_TENANT_DOMAIN_NAME.equals(tenantDomain)) {
                callbackUrl = "regexp=(" + callbackUrl.replace(OAuth2Constants.TENANT_DOMAIN_PLACEHOLDER, tenantDomain)
                        + "|" + callbackUrl.replace("/t/" + OAuth2Constants.TENANT_DOMAIN_PLACEHOLDER, "") + ")";
            } else {
                callbackUrl = callbackUrl.replace(OAuth2Constants.TENANT_DOMAIN_PLACEHOLDER, tenantDomain);
            }
            return callbackUrl;
        }
        return null;
    }

    /**
     * Find the tenant domain of the user identity is managed.
     *
     * @param authenticatedUser authenticated user.
     * @return The tenant domain.
     * @throws IdentityOAuth2Exception
     */
    public static String getUserResidentTenantDomain(AuthenticatedUser authenticatedUser)
            throws IdentityOAuth2Exception {

        if (StringUtils.isEmpty(authenticatedUser.getUserResidentOrganization())) {
            if (log.isDebugEnabled()) {
                log.debug("User resident organization is empty for user: "
                        + authenticatedUser.toFullQualifiedUsername() + ". Therefore user resident organization " +
                        "is set to : " + authenticatedUser.getTenantDomain());
            }
            return authenticatedUser.getTenantDomain();
        }

        try {
            return OAuth2ServiceComponentHolder.getInstance().getOrganizationManager()
                    .resolveTenantDomain(authenticatedUser.getUserResidentOrganization());
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception("Error occurred while resolving tenant domain of organization ID: " +
                    authenticatedUser.getUserResidentOrganization(), e);
        }
    }

    /**
     * Check whether the request URL is a mtls endpoint.
     *
     * @param requestUrl Request URL.
     * @return True if the request URL is a mtls endpoint.
     */
    public static boolean isMtlsRequest(String requestUrl) {

        return requestUrl.contains(IdentityUtil.getProperty(OAuthConstants.MTLS_HOSTNAME));
    }

    private static String resolveOrganizationId(String tenantDomain) throws IdentityOAuth2Exception {

        try {
            return OAuth2ServiceComponentHolder.getInstance().getOrganizationManager()
                    .resolveOrganizationId(tenantDomain);
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception("Error occurred while resolving organization ID for the tenant domain: " +
                    tenantDomain, e);
        }
    }

    private static void addOrganizationUserDetails(AuthenticatedUser authenticatedUser, String accessingOrganization,
                                                   String tenantDomain, String appTenantDomain,
                                                   boolean isOrgSSOFederation)
            throws IdentityOAuth2Exception {

        authenticatedUser.setAccessingOrganization(accessingOrganization);
        String userResidentOrg = resolveOrganizationId(tenantDomain);
        authenticatedUser.setUserResidentOrganization(userResidentOrg);
        if  (isOrgSSOFederation && !authenticatedUser.isSharedUser()) {
            /* Set authorized user tenant domain to the tenant domain of the application.
             * For shared users, tenant domain of the user resident organization is already set.
             */
            authenticatedUser.setTenantDomain(appTenantDomain);
        }
    }

    public static boolean isPairwiseSubEnabledForAccessTokens() {

        return Boolean.parseBoolean(IdentityUtil.getProperty(ENABLE_PPID_FOR_ACCESS_TOKENS));
    }

    /**
     * Compare the app version with allowed minimum app version.
     *
     * @param appVersion App version.
     * @return True if the app version is greater than or equal to the allowed minimum app version.
     */
    public static boolean isAppVersionAllowed(String appVersion, String allowedAppVersion) {

        String[] appVersionDigits = appVersion.substring(1).split("\\.");
        String[] allowedVersionDigits = allowedAppVersion.substring(1).split("\\.");

        for (int i = 0; i < appVersionDigits.length; i++) {
            if (appVersionDigits[i].equals(allowedVersionDigits[i])) {
                continue;
            } else {
                return Integer.parseInt(appVersionDigits[i]) >= Integer.parseInt(allowedVersionDigits[i]);
            }
        }
        return true;
    }

    private static String getTenantDomain() throws InvalidOAuthClientException {

        String tenantDomain = IdentityTenantUtil.resolveTenantDomain();
        String applicationResidentOrgId = PrivilegedCarbonContext.getThreadLocalCarbonContext()
                .getApplicationResidentOrganizationId();
        if (StringUtils.isNotEmpty(applicationResidentOrgId)) {
            try {
                tenantDomain = OAuthComponentServiceHolder.getInstance().getOrganizationManager()
                        .resolveTenantDomain(applicationResidentOrgId);
            } catch (OrganizationManagementException e) {
                throw new InvalidOAuthClientException("Error while resolving tenant domain from the organization " +
                        "id: ", e);
            }
        }
        return tenantDomain;
    }

    /**
     * Resolve the tenant domain from the application resident organization id which will be set when the resource
     * is accessing from the tenanted endpoint.
     *
     * @return Application resident tenant domain.
     * @throws IdentityOAuth2Exception When an error occurred while resolving the tenant domain.
     */
    public static String getAppResidentTenantDomain() throws IdentityOAuth2Exception {

        String appResidentTenantDomain = null;
        String appResidentOrgId = PrivilegedCarbonContext.getThreadLocalCarbonContext().
                getApplicationResidentOrganizationId();
        if (StringUtils.isNotEmpty(appResidentOrgId)) {
            try {
                appResidentTenantDomain = OAuth2ServiceComponentHolder.getInstance().getOrganizationManager().
                        resolveTenantDomain(appResidentOrgId);
            } catch (OrganizationManagementException e) {
                throw new IdentityOAuth2Exception("Error occurred while resolving the tenant domain for the " +
                        "organization id.", e);
            }
        }
        return appResidentTenantDomain;
    }

    /**
     * Get the X509 certificate of the Identity Provider.
     * Use {@link #resolveSignerCertificate(IdentityProvider, String)} instead and provide the tenant domain explicitly.
     *
     * @param identityProvider Identity Provider.
     * @return X509Certificate.
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception.
     */
    @Deprecated
    public static X509Certificate resolverSignerCertificate(IdentityProvider identityProvider)
            throws IdentityOAuth2Exception {

        String tenantDomain = PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain();
        return resolveSignerCertificate(identityProvider, tenantDomain);
    }

    /**
     * Retrieves the X509 certificate of the Identity Provider for signature verification.
     *
     * <p>If the identity provider is a resident IDP, the certificate is retrieved from the tenant's
     * keystore. For federated IDPs, the certificate is decoded from the IDP configuration.
     *
     * @param identityProvider Identity Provider.
     * @param tenantDomain     Tenant domain of the IdP to get the certificate.
     * @return X509Certificate.
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception.
     */
    public static X509Certificate resolveSignerCertificate(IdentityProvider identityProvider, String tenantDomain)
            throws IdentityOAuth2Exception {

        if (log.isDebugEnabled()) {
            log.debug("Resolving signer certificate for Identity Provider: " +
                    identityProvider.getIdentityProviderName() + " in tenant domain: " + tenantDomain);
        }

        if (StringUtils.isEmpty(tenantDomain)) {
            tenantDomain = MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;
        }

        X509Certificate x509Certificate;
        try {
            if (StringUtils.equals(IdentityApplicationConstants.RESIDENT_IDP_RESERVED_NAME,
                    identityProvider.getIdentityProviderName())) {
                x509Certificate = (X509Certificate) OAuth2Util.getCertificate(tenantDomain);
            } else {
                x509Certificate =
                        (X509Certificate) IdentityApplicationManagementUtil.decodeCertificate(
                                identityProvider.getCertificate());
            }
        } catch (CertificateException e) {
            throw new IdentityOAuth2ServerException(
                    "Error occurred while decoding public certificate of Identity Provider " +
                            identityProvider.getIdentityProviderName() + " for tenant domain " + tenantDomain, e);
        }
        return x509Certificate;
    }

    /**
     * Get Identity Provider with JWT issuer.
     *
     * @param jwtIssuer    JWT issuer.
     * @param tenantDomain Tenant domain.
     * @return Identity Provider.
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception.
     */
    public static IdentityProvider getIdentityProviderWithJWTIssuer(String jwtIssuer, String tenantDomain)
            throws IdentityOAuth2Exception {

        return getIDP(jwtIssuer, tenantDomain);
    }

    /**
     * Get Identity Provider with JWT issuer.
     *
     * @param jwtIssuer    JWT issuer.
     * @param tenantDomain Tenant domain.
     * @return Identity Provider.
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception.
     */
    private static IdentityProvider getIDP(String jwtIssuer, String tenantDomain) throws IdentityOAuth2Exception {

        IdentityProvider identityProvider = null;
        try {
            identityProvider =
                    IdentityProviderManager.getInstance()
                            .getIdPByMetadataProperty(IdentityApplicationConstants.IDP_ISSUER_NAME, jwtIssuer,
                                    tenantDomain, true);
            if (identityProvider == null) {
                if (log.isDebugEnabled()) {
                    log.debug("IDP not found when retrieving for IDP using property: " +
                            IdentityApplicationConstants.IDP_ISSUER_NAME + " with value: " + jwtIssuer +
                            ". Attempting to retrieve IDP using IDP Name as issuer.");
                }
                identityProvider = IdentityProviderManager.getInstance().getIdPByName(jwtIssuer, tenantDomain, true,
                        SharedIdPResolveType.FULL_RESOLVED);
            }
            if (identityProvider == null || DEFAULT_IDP_NAME.equals(identityProvider.getIdentityProviderName())) {
                identityProvider = getResidentIDPForIssuer(tenantDomain, jwtIssuer);
            }
        } catch (IdentityProviderManagementException e) {
            throw new IdentityOAuth2Exception("Error while getting the Federated Identity Provider", e);
        }
        if (identityProvider == null) {
            throw new IdentityOAuth2Exception("No Registered IDP found for the JWT with issuer name: " + jwtIssuer);
        }
        if (!identityProvider.isEnable()) {
            throw new IdentityOAuth2Exception("No active IDP found for the JWT with issuer name: " + jwtIssuer);
        }
        return identityProvider;
    }

    /**
     * Check whether the given JWT issuer is an issuer of the resident IdP of the tenant. When FAPI 2.0 is enabled for
     * the tenant, the issuer differs from the resident IdP entity ID. Both are accepted, so that JWTs issued before
     * FAPI 2.0 was enabled for the tenant are still accepted. The FAPI 2.0 base URL issuer is accepted too, as the
     * issuer is the resident IdP entity ID when the IS 7.1 FAPI version configuration is set.
     *
     * @param jwtIssuer           Issuer of the JWT.
     * @param residentIdpEntityId Entity ID of the resident IdP.
     * @param tenantDomain        Tenant domain.
     * @return Whether the JWT issuer is an issuer of the resident IdP.
     * @throws IdentityOAuth2Exception If an error occurs while building the issuer.
     */
    public static boolean isResidentIdpIssuer(String jwtIssuer, String residentIdpEntityId, String tenantDomain)
            throws IdentityOAuth2Exception {

        if (StringUtils.equals(jwtIssuer, residentIdpEntityId)) {
            return true;
        }
        if (!isFapi2Enabled(tenantDomain)) {
            return false;
        }
        return StringUtils.equals(jwtIssuer, getIdTokenIssuer(tenantDomain))
                || StringUtils.equals(jwtIssuer, buildBaseIssuerUrl(tenantDomain));
    }

    /**
     * Get the resident Identity Provider for the given JWT issuer.
     *
     * @param tenantDomain Tenant domain.
     * @param jwtIssuer    JWT issuer.
     * @return Resident Identity Provider if exists, else null.
     * @throws IdentityOAuth2Exception IdentityOAuth2Exception.
     */
    private static IdentityProvider getResidentIDPForIssuer(String tenantDomain, String jwtIssuer)
            throws IdentityOAuth2Exception {

        String issuer = StringUtils.EMPTY;
        IdentityProvider residentIdentityProvider;
        try {
            residentIdentityProvider = IdentityProviderManager.getInstance().getResidentIdP(tenantDomain);
        } catch (IdentityProviderManagementException e) {
            throw new IdentityOAuth2Exception("Error while getting the resident Identity Provider", e);
        }
        FederatedAuthenticatorConfig[] fedAuthnConfigs = residentIdentityProvider.getFederatedAuthenticatorConfigs();
        FederatedAuthenticatorConfig oauthAuthenticatorConfig =
                IdentityApplicationManagementUtil.getFederatedAuthenticator(fedAuthnConfigs,
                        IdentityApplicationConstants.Authenticator.OIDC.NAME);
        if (oauthAuthenticatorConfig != null) {
            issuer = IdentityApplicationManagementUtil.getProperty(oauthAuthenticatorConfig.getProperties(),
                    OIDC_IDP_ENTITY_ID).getValue();
        }
        return isResidentIdpIssuer(jwtIssuer, issuer, tenantDomain) ? residentIdentityProvider : null;
    }

    public static boolean isExistingUser(String userName, String tenantDomain) throws UserStoreException {

        RealmService realmService = OAuthComponentServiceHolder.getInstance().getRealmService();
        int tenantId = realmService.getTenantManager().getTenantId(tenantDomain);
        AbstractUserStoreManager userStoreManager = (AbstractUserStoreManager)
                realmService.getTenantUserRealm(tenantId).getUserStoreManager();
        return userStoreManager.isExistingUser(MultitenantUtils.getTenantAwareUsername(userName));
    }

    /**
     * Get token binding value from the request headers.
     *
     * @param oAuth2AccessTokenReqDTO OAuth2AccessTokenReqDTO
     * @param cookieName              Cookie name
     * @return Token binding value
     */
    public static Optional<String> getTokenBindingValue(OAuth2AccessTokenReqDTO oAuth2AccessTokenReqDTO,
                                                        String cookieName) {

        HttpRequestHeader[] httpRequestHeaders = oAuth2AccessTokenReqDTO.getHttpRequestHeaders();
        if (ArrayUtils.isEmpty(httpRequestHeaders)) {
            return Optional.empty();
        }

        for (HttpRequestHeader httpRequestHeader : httpRequestHeaders) {
            if (HttpHeaders.COOKIE.equalsIgnoreCase(httpRequestHeader.getName())) {
                if (ArrayUtils.isEmpty(httpRequestHeader.getValue())) {
                    return Optional.empty();
                }

                String[] cookies = httpRequestHeader.getValue()[0].split(";");
                String cookiePrefix = cookieName + "=";
                for (String cookie : cookies) {
                    if (StringUtils.isNotBlank(cookie) && cookie.trim().startsWith(cookiePrefix) &&
                            !HttpCookie.parse(cookie).isEmpty()) {
                        String cookieValue = HttpCookie.parse(cookie).get(0).getValue();
                        if (StringUtils.isNotBlank(cookieValue)) {
                            if (COMMONAUTH_COOKIE.equals(cookieName)) {
                                // For sso-session binding, token binding value will be the session context id.
                                return Optional.of(DigestUtils.sha256Hex(cookieValue));
                            } else {
                                return Optional.of(cookieValue);
                            }
                        }
                    }
                }
            }
        }
        return Optional.empty();
    }

    /**
     * Check whether the legacy session bound token behaviour is enabled.
     * Default behaviour is disabled.
     *
     * @return true if enabled, false otherwise.
     */
    public static boolean isLegacySessionBoundTokenBehaviourEnabled() {

        return Boolean.parseBoolean(IdentityUtil.getProperty(ENABLE_LEGACY_SESSION_BOUND_TOKEN_BEHAVIOUR));
    }

    /**
     * Check whether session bound tokens are allowed after session expiry.
     * Default behaviour is disabled.
     *
     * @return true if enabled, false otherwise.
     */
    public static boolean isSessionBoundTokensAllowedAfterSessionExpiry() {

        // This setting is only applicable if legacy session bound token behaviour is enabled.
        return isLegacySessionBoundTokenBehaviourEnabled() &&
                Boolean.parseBoolean(IdentityUtil.getProperty(ALLOW_SESSION_BOUND_TOKENS_AFTER_IDLE_SESSION_EXPIRY));
    }

    /**
     * Get the configuration for allowing users to hexify the x5t parameter in JWT token.
     *
     * @return True, if it is required to hexify the x5t parameter.
     */
    public static boolean isJWTX5tHexifyingRequired() {

        return Boolean.parseBoolean(IdentityUtil.getProperty(JWT_X5T_HEXIFY_REQUIRED));
    }

    /**  
     * Check whether the x5t#s256 (certificate SHA-256 thumbprint) should be included in JWT headers.  
     *  
     * @return True if x5t#s256 should be included, false otherwise.  
     */ 
    public static boolean isX5tS256Enabled() {

        // Default behaviour is x5t#s256 is enabled.
        if (IdentityUtil.getProperty(JWT_X5T_S256_ENABLED) == null) {
            return true;
        }
        return Boolean.parseBoolean(IdentityUtil.getProperty(JWT_X5T_S256_ENABLED));
    }

    /**  
     * Check whether the x5t (certificate SHA-1 thumbprint) should be included in JWT headers.    
     *  
     * @return True if x5t should be included, false otherwise.  
     */ 
    public static boolean isX5tEnabled() {

        return Boolean.parseBoolean(IdentityUtil.getProperty(JWT_X5T_ENABLED));
    }

    /**
     * Return the login tenant domain by evaluating the privileged carbon context.
     *
     * @return login tenant domain.
     * @throws IdentityOAuth2Exception if an error occurs when resolving tenant domain.
     */
    public static String getLoginTenant() throws IdentityOAuth2Exception {

        String tenantDomain = PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain();
        String applicationResidentOrgId = PrivilegedCarbonContext.getThreadLocalCarbonContext()
                .getApplicationResidentOrganizationId();
        if (StringUtils.isNotEmpty(applicationResidentOrgId)) {
            try {
                tenantDomain = FrameworkUtils.resolveTenantDomainFromOrganizationId(applicationResidentOrgId);
            } catch (FrameworkException e) {
                throw new IdentityOAuth2Exception("Error while resolving tenant domain from the organization " +
                        "id: " + applicationResidentOrgId, e);
            }
        }
        return tenantDomain;
    }

    /**
     * Check whether the OAuth application is a fragment app.
     * Fragment app is an instance of a parent application in a sub-organization.
     * Fragment app acts as a federated IdP for the parent org to authenticate sub-org users into shared applications.
     *
     * @param clientId     OAuth client ID
     * @param tenantDomain Tenant domain of the OAuth application
     * @return true if the OAuth application is a fragment app
     */
    public static boolean isFragmentApp(String clientId, String tenantDomain)
            throws IdentityOAuth2Exception {

        if (StringUtils.isBlank(clientId) || StringUtils.isBlank(tenantDomain)) {
            throw new IdentityOAuth2Exception("Client ID or Tenant Domain is blank while checking whether the " +
                    "application is a fragment app.");
        }

        ServiceProviderProperty[] serviceProviderProperties;
        try {
             serviceProviderProperties =
                    OAuthAppDO.getOrgApplication(clientId, tenantDomain).getSpProperties();
        } catch (IdentityApplicationManagementException e) {
            throw new IdentityOAuth2Exception("Error while checking whether the application is a fragment app. " +
                    "Client ID: " + clientId + ", Tenant Domain: " + tenantDomain, e);
        }
        if (serviceProviderProperties == null) {
            return false;
        }

        return Arrays.stream(serviceProviderProperties).
                anyMatch(property -> IS_FRAGMENT_APP.equals(property.getName()) &&
                        Boolean.parseBoolean(property.getValue()));
    }

    /**
     * Checks if JWT scope should be represented as an array in JWT access tokens.
     * Configuration priority:
     * 1. Application-level configuration (highest priority)
     * 2. Tenant-level configuration from resident IDP OIDC properties
     * 3. Default value (false) - maintains RFC 9068 compliance with space-delimited string
     *
     * @param oAuthAppDO   OAuth application data object.
     * @param tenantDomain Tenant domain to retrieve the tenant-level configuration from.
     * @return true if JWT scope should be an array, false for space-delimited string.
     */
    public static boolean isJwtScopeAsArrayEnabled(OAuthAppDO oAuthAppDO, String tenantDomain) {

        // 1. App-Level Check (Highest Priority).
        if (oAuthAppDO != null && oAuthAppDO.isJwtScopeAsArrayEnabled() != null) {
            return oAuthAppDO.isJwtScopeAsArrayEnabled();
        }

        // 2. Tenant-Level Check.
        return getTenantLevelJwtScopeAsArrayConfig(tenantDomain);
    }

    /**
     * Retrieves JWT scope as array configuration from resident Identity Provider OIDC configuration.
     * If no configuration is found, the default value is false.
     *
     * @param tenantDomain Tenant domain to retrieve the resident IDP configuration from.
     * @return true if JWT scope as array is enabled in resident IDP configuration, false otherwise.
     */
    private static boolean getTenantLevelJwtScopeAsArrayConfig(String tenantDomain) {
    
        try {

            IdentityProvider residentIdp = IdentityProviderManager.getInstance().getResidentIdP(tenantDomain);
            
            if (residentIdp == null) {
                return false;
            }

            FederatedAuthenticatorConfig oidcFederatedAuthConfig =
                    IdentityApplicationManagementUtil.getFederatedAuthenticator(
                            residentIdp.getFederatedAuthenticatorConfigs(),
                            IdentityApplicationConstants.Authenticator.OIDC.NAME);

            if (oidcFederatedAuthConfig == null) {
                return false;
            }

            Property enableJwtScopeAsArrayProperty = IdentityApplicationManagementUtil.getProperty(
                    oidcFederatedAuthConfig.getProperties(),
                    OAuthConstants.OIDCConfigProperties.ENABLE_JWT_SCOPE_AS_ARRAY);

            if (enableJwtScopeAsArrayProperty != null &&
                    StringUtils.isNotBlank(enableJwtScopeAsArrayProperty.getValue())) {
                log.debug("Using tenant level config for JWT scope as array: " + 
                        enableJwtScopeAsArrayProperty.getValue());
                return Boolean.parseBoolean(enableJwtScopeAsArrayProperty.getValue());
            }

        } catch (IdentityProviderManagementException e) {
            log.warn("Error while retrieving tenant-level JWT scope as array configuration.", e);
        }
        
        return false;
    }

    /**
     * Check if access token persistence is enabled.
     *
     * @return True if access token persistence is enabled.
     */
    public static boolean isAccessTokenPersistenceEnabled() {

        return OAuthServerConfiguration.getInstance().isAccessTokenPersistenceEnabled();
    }

    /**
     * Check if revoked access token list is enabled.
     *
     * @return True if revoked access token list is enabled.
     */
    public static boolean isKeepRevokedAccessTokenEnabled() {

        return OAuthServerConfiguration.getInstance().isKeepRevokedTokenEnabled();
    }

    /**
     * Check if refresh token persistence is enabled.
     *
     * @return True if access token persistence is enabled.
     */
    public static boolean isRefreshTokenPersistenceEnabled() {

        return OAuthServerConfiguration.getInstance().isRefreshTokenPersistenceEnabled();
    }

    /**
     * Extracts the user identifier (username) from the token request parameters.
     *
     * @param tokenReq OAuth2AccessTokenReqDTO containing the token request parameters.
     * @return The user identifier if present, otherwise null.
     */
    public static String getUserIdentifierFromRequest(OAuth2AccessTokenReqDTO tokenReq) {

        if (tokenReq == null || tokenReq.getRequestParameters() == null
                || tokenReq.getRequestParameters().length == 0) {
            return null;
        }
        return Arrays.stream(tokenReq.getRequestParameters())
                .filter(parameter -> "username".equals(parameter.getKey()))
                .map(parameter -> parameter.getValue()[0])
                .findFirst()
                .orElse(null);
    }

    /**
     * Retrieve the tenant domain based on the application's configured issuer organization. If the application does
     * not have an issuer organization configured, it will fall back to the root tenant domain. The issuer
     * organization configuration is only allowed in sub organization OAuth2 applications.
     *
     * @param clientID Client ID of the OAuth application.
     * @param accessingOrgId Accessing organization ID of the OAuth application.
     * @return Tenant domain based on the application's configured issuer organization.
     * @throws IdentityOAuth2Exception When an error occurred while retrieving the tenant domain.
     */
    public static String getTenantDomainByApplicationTokenIssuer(String clientID, String accessingOrgId)
            throws IdentityOAuth2Exception {

        String tenantDomain;
        try {
            OAuthAppDO oAuthAppDO = OAuth2Util.getAppInformationFromOrgHierarchy(clientID, accessingOrgId);
            String issuerOrg = oAuthAppDO.getIssuerOrg();
            if (StringUtils.isNotEmpty(issuerOrg)) {
                tenantDomain = OAuth2ServiceComponentHolder.getInstance().getOrganizationManager().
                        resolveTenantDomain(issuerOrg);
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("Application issuer configuration is null or empty. Falling back to root " +
                            "tenant domain token");
                }
                tenantDomain = PrivilegedCarbonContext.getThreadLocalCarbonContext().getTenantDomain();
            }
        } catch (OrganizationManagementException | InvalidOAuthClientException e) {
            throw new IdentityOAuth2Exception("Error occurred while getting the tenant domain for client id: "
                    + clientID, e);
        }
        return tenantDomain;
    }

    /**
     * Check if the token type is non-persistent token type.
     *
     * @param consumerKey Consumer key of the application.
     * @return True if the token type is non-persistent token type, false otherwise.
     */
    public static boolean isNonPersistentTokenEnabled(String consumerKey) {

        try {
            // Skip App DO call if token persistence is enabled (no need to check further)
            if (isAccessTokenPersistenceEnabled() || StringUtils.isBlank(consumerKey)) {
                return false;
            }

            OAuthAppDO appDO = getAppInformationByClientId(consumerKey);
            return StringUtils.equals(appDO.getTokenType(), JWT);

        } catch (IdentityException e) {
            log.error("Error while retrieving the application information for the consumer key: " + consumerKey, e);
            return false;
        }
    }

    /**
     * Get token provider.
     *
     * @return TokenProvider
     */
    public static TokenProvider getTokenProvider() {

        return OAuth2ServiceComponentHolder.getInstance().getTokenProvider();
    }

    /**
     * Check whether the OAuth application is a fragment app.
     * Fragment app is an instance of a parent application in a sub-organization.
     * Fragment app acts as a federated IdP for the parent org to authenticate sub-org users into shared applications.
     *
     * @param serviceProviderProperties Service provider properties of the OAuth application.
     * @return true if the OAuth application is a fragment app
     */
    public static boolean isFragmentApp(ServiceProviderProperty[] serviceProviderProperties) {

        if (serviceProviderProperties == null) {
            return false;
        }

        return Arrays.stream(serviceProviderProperties).
                anyMatch(property -> IS_FRAGMENT_APP.equals(property.getName()) &&
                        Boolean.parseBoolean(property.getValue()));
    }

    /**
     * Check whether unrequested OIDC scopes from the application should be dropped in the token response.
     *
     * @return true if unrequested OIDC scopes should be dropped, false otherwise.
     */
    public static boolean shouldDropUnrequestedOIDCScopes() {

        String property = IdentityUtil.getProperty(DROP_UNREQUESTED_OIDC_SCOPES);
        if (StringUtils.isBlank(property)) {
            return true;
        }
        return Boolean.parseBoolean(property);
    }

    /**
     * Check whether the client id and client secret received in the HTTP Basic authorization header should be
     * URL decoded (application/x-www-form-urlencoded) after Base64 decoding, as described in RFC 6749 section 2.3.1.
     *
     * @return true if the client credentials should be URL decoded, false otherwise.
     */
    public static boolean isURLDecodeBasicAuthClientCredentialsEnabled() {

        return Boolean.parseBoolean(IdentityUtil.getProperty(URL_DECODE_BASIC_AUTH_CLIENT_CREDENTIALS));
    }

    /**
     * Splits the Base64 decoded value of an HTTP Basic authorization header into the client id and the client
     * secret. Only the first colon separates the two values (RFC 7617 section 2). If
     * {@link #isURLDecodeBasicAuthClientCredentialsEnabled()} is true, both values are URL decoded
     * (application/x-www-form-urlencoded) after the split, as described in RFC 6749 section 2.3.1, so an encoded
     * colon in the secret is not treated as the separator.
     *
     * @param userNamePassword Base64 decoded value of the authorization header, in the form client_id:client_secret.
     * @return An array with the client id as the first element and the client secret as the second element, or
     * null if the value has no colon or the client secret is empty.
     * @throws OAuthClientAuthnException If URL decoding is enabled and a value is not a valid URL encoded string.
     */
    public static String[] parseBasicAuthClientCredentials(String userNamePassword) throws OAuthClientAuthnException {

        String[] credentials = userNamePassword.split(BASIC_AUTH_CREDENTIAL_SEPARATOR, 2);
        if (credentials.length != 2 || StringUtils.isEmpty(credentials[1])) {
            return null;
        }
        if (!isURLDecodeBasicAuthClientCredentialsEnabled()) {
            return credentials;
        }
        try {
            return new String[]{URLDecoder.decode(credentials[0], StandardCharsets.UTF_8.name()),
                    URLDecoder.decode(credentials[1], StandardCharsets.UTF_8.name())};
        } catch (IllegalArgumentException | UnsupportedEncodingException e) {
            // The exception message contains part of the credential, so it is not added to the error message.
            throw new OAuthClientAuthnException("Error decoding authorization header. Client credentials are " +
                    "not properly URL encoded.", OAuth2ErrorCodes.INVALID_CLIENT);
        }
    }

    /**
     * Specially handle group claim values.
     *
     * @param authenticatedUser Authenticated User.
     * @param mappedAttrs Mapped claim attributes.
     */
    public static void handleGroupClaim(AuthenticatedUser authenticatedUser, Map<String, Object> mappedAttrs) {

        if (!IdentityUtil.isGroupsVsRolesSeparationImprovementsEnabled() ||
                !Boolean.parseBoolean(IdentityUtil.getProperty(ADD_USER_STORE_DOMAIN_TO_GROUPS_CLAIM))) {
            return;
        }

        if (!mappedAttrs.containsKey(GROUPS) || authenticatedUser == null) {
            return;
        }

        String userStoreDomain = authenticatedUser.getUserStoreDomain();
        if (resolvePrimaryUserStoreDomainName().equals(userStoreDomain)) {
            return;
        }
        String domainPrefix = userStoreDomain + "/";
        String[] groups = mappedAttrs.get(GROUPS).toString()
                .split(Pattern.quote(FrameworkUtils.getMultiAttributeSeparator()));

        List<String> groupList = Arrays.stream(groups)
                .map(String::trim)
                .map(group -> {
                    if (group.isEmpty()) {
                        return group;
                    }
                    // If the group already starts with the domain prefix (case-insensitive), keep it as-is.
                    if (group.length() >= domainPrefix.length()
                            && group.regionMatches(true, 0, domainPrefix, 0, domainPrefix.length())) {
                        return group;
                    }
                    // Otherwise prepend the domain prefix.
                    return domainPrefix + group;
                })
                .collect(Collectors.toList());
        mappedAttrs.put(GROUPS, String.join(FrameworkUtils.getMultiAttributeSeparator(), groupList));
    }

    /**
     * Resolves and returns the primary user store domain name.
     *
     * @return The primary user store domain name in uppercase, or the default primary domain name
     *         if no domain is configured.
     */
    public static String resolvePrimaryUserStoreDomainName() {

        RealmConfiguration realmConfiguration = OAuthComponentServiceHolder.getInstance().getRealmService()
                .getBootstrapRealmConfiguration();
        if (realmConfiguration.getUserStoreProperty(UserCoreConstants.RealmConfig.PROPERTY_DOMAIN_NAME) != null) {
            return realmConfiguration.getUserStoreProperty(
                    UserCoreConstants.RealmConfig.PROPERTY_DOMAIN_NAME).toUpperCase();
        }
        return UserCoreConstants.PRIMARY_DEFAULT_DOMAIN_NAME;
    }

    /**
     * Retrieve the tenant ID based on client ID and request path.
     *
     * @param clientId Client ID of the OAuth application.
     * @return Tenant ID based on client ID and request path.
     * @throws IdentityOAuth2Exception If an error occurs while retrieving the tenant ID.
     * @throws InvalidOAuthClientException If the client ID is invalid or the app information cannot be retrieved.
     */
    public static int getAppTenantId(String clientId) throws IdentityOAuth2Exception, InvalidOAuthClientException {

        int appTenantId = IdentityTenantUtil.getLoginTenantId();
        String accessingOrgId = PrivilegedCarbonContext.getThreadLocalCarbonContext()
                .getApplicationResidentOrganizationId();
        /*
         If accessingOrgId is not empty, it means request is coming with a tenant qualified org access path.
         We need to resolve the tenant of the client application.
        */
        if (StringUtils.isNotEmpty(accessingOrgId)) {
            OAuthAppDO appDO = OAuth2Util.getAppInformationFromOrgHierarchy(clientId, accessingOrgId);
            String tenantDomain = OAuth2Util.getTenantDomainOfOauthApp(appDO);
            appTenantId = OAuth2Util.getTenantId(tenantDomain);
        }
        return appTenantId;
    }

    /**
     * Resolve the tenant domain from the organization id.
     *
     * @param organizationId Organization ID.
     * @return Tenant domain.
     * @throws IdentityOAuth2Exception When an error occurred while resolving the tenant domain.
     */
    public static String getTenantDomainByOrgId(String organizationId) throws IdentityOAuth2Exception {

        try {
            return OAuth2ServiceComponentHolder.getInstance().getOrganizationManager()
                    .resolveTenantDomain(organizationId);
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception("Error occurred while resolving tenant domain for the " +
                    "organization id: " + organizationId, e);
        }
    }
}
