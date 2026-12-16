/*
 * Copyright (c) 2017-2026, WSO2 Inc. (http://www.wso2.org) All Rights Reserved.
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

package org.wso2.carbon.identity.oauth2.validators;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.identity.application.common.model.IdentityProvider;
import org.wso2.carbon.identity.central.log.mgt.utils.LogConstants;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.oauth.common.OAuthConstants;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2ClientException;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.util.JWTUtils;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.identity.oauth2.util.TokenMgtUtil;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementException;
import org.wso2.carbon.identity.organization.management.service.util.OrganizationManagementUtil;
import org.wso2.carbon.utils.DiagnosticLog;

import java.security.cert.X509Certificate;
import java.text.ParseException;
import java.util.Optional;

/**
 * JWT Access token validator
 */
public class OAuth2JWTTokenValidator extends DefaultOAuth2TokenValidator {

    private static final Log log = LogFactory.getLog(OAuth2JWTTokenValidator.class);
    private static final String TRUE = "true";

    @Override
    public boolean validateAccessToken(OAuth2TokenValidationMessageContext validationReqDTO)
            throws IdentityOAuth2Exception {

        if (!JWTUtils.isJWT(validationReqDTO.getRequestDTO().getAccessToken().getIdentifier())) {
            return false;
        }
        if (TokenMgtUtil.isNonPersistenceRefreshToken(validationReqDTO.getRequestDTO()
                .getAccessToken().getIdentifier())) {
            return false;
        }

        DiagnosticLog.DiagnosticLogBuilder diagnosticLogBuilder = null;
        if (LoggerUtils.isDiagnosticLogsEnabled()) {
            diagnosticLogBuilder = new DiagnosticLog.DiagnosticLogBuilder(
                    OAuthConstants.LogConstants.OAUTH_INBOUND_SERVICE,
                    OAuthConstants.LogConstants.ActionIDs.VALIDATE_JWT_ACCESS_TOKEN)
                    .logDetailLevel(DiagnosticLog.LogDetailLevel.APPLICATION)
                    .resultStatus(DiagnosticLog.ResultStatus.FAILED);
        }
        try {
            SignedJWT signedJWT;
            Optional<JWTClaimsSet> claimsSet;
            try {
                signedJWT = getSignedJWT(validationReqDTO);
                claimsSet = JWTUtils.getJWTClaimSet(signedJWT);
            } catch (ParseException e) {
                throw handleUnparsableToken(diagnosticLogBuilder, e);
            } catch (IdentityOAuth2Exception e) {
                if (e.getCause() instanceof ParseException) {
                    throw handleUnparsableToken(diagnosticLogBuilder, e.getCause());
                }
                throw e;
            }
            if (!claimsSet.isPresent()) {
                // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                if (diagnosticLogBuilder != null) {
                    diagnosticLogBuilder.resultMessage("Claim values are empty in the provided token.");
                    LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                }
                throw new IdentityOAuth2Exception("Claim values are empty in the given Token.");
            }
            if (!JWTUtils.validateRequiredFields(claimsSet.get())) {
                if (LoggerUtils.isDiagnosticLogsEnabled()) {
                    LoggerUtils.triggerDiagnosticLogEvent(new DiagnosticLog.DiagnosticLogBuilder(
                            OAuthConstants.LogConstants.OAUTH_INBOUND_SERVICE,
                            OAuthConstants.LogConstants.ActionIDs.VALIDATE_JWT_ACCESS_TOKEN)
                            .resultMessage("Mandatory fields (iss, sub, exp, jtl, aud) are empty in the provided "
                                    + "token.")
                            .logDetailLevel(DiagnosticLog.LogDetailLevel.APPLICATION)
                            .resultStatus(DiagnosticLog.ResultStatus.FAILED));
                }
                return false;
            }

            // Derive signing tenant domain for identity provider
            AccessTokenDO accessTokenDO = (AccessTokenDO) validationReqDTO.getProperty(OAuthConstants.ACCESS_TOKEN_DO);
            String tenantDomain = JWTUtils.getSigningTenantDomain(claimsSet.get(), accessTokenDO);
            if (log.isDebugEnabled()) {
                log.debug("Resolved tenant domain: " + tenantDomain + " to validate the JWT access token.");
            }

            IdentityProvider identityProvider = JWTUtils.getResidentIDPForIssuer(claimsSet.get(), tenantDomain);

            if (!validateSignature(signedJWT, identityProvider, tenantDomain)) {
                // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                if (diagnosticLogBuilder != null) {
                    diagnosticLogBuilder.resultMessage("Signature validation failed.");
                    LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                }
                return false;
            }
            if (!JWTUtils.checkExpirationTime(claimsSet.get().getExpirationTime())) {
                // diagnosticLogBuilder will be null if diagnostic logs are disabled.
                if (diagnosticLogBuilder != null) {
                    diagnosticLogBuilder.resultMessage("Token is expired.");
                    LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
                }
                return false;
            }
            JWTUtils.checkNotBeforeTime(claimsSet.get().getNotBeforeTime());
            setJWTMessageContext(validationReqDTO, claimsSet.get());
        } catch (JOSEException | ParseException e) {
            // diagnosticLogBuilder will be null if diagnostic logs are disabled.
            if (diagnosticLogBuilder != null) {
                diagnosticLogBuilder.inputParam(LogConstants.InputKeys.ERROR_MESSAGE, e.getMessage())
                        .resultMessage("System error occurred.");
                LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
            }
            throw new IdentityOAuth2Exception("Error while validating Token.", e);
        } catch (OrganizationManagementException e) {
            // diagnosticLogBuilder will be null if diagnostic logs are disabled.
            if (diagnosticLogBuilder != null) {
                diagnosticLogBuilder.inputParam(LogConstants.InputKeys.ERROR_MESSAGE, e.getMessage())
                        .resultMessage("Error while retrieving the organization hierarchy.");
                LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
            }
            throw new IdentityOAuth2Exception("Error while retrieving the organization hierarchy.", e);
        }
        if (LoggerUtils.isDiagnosticLogsEnabled()) {
            LoggerUtils.triggerDiagnosticLogEvent(new DiagnosticLog.DiagnosticLogBuilder(
                    OAuthConstants.LogConstants.OAUTH_INBOUND_SERVICE,
                    OAuthConstants.LogConstants.ActionIDs.VALIDATE_JWT_ACCESS_TOKEN)
                    .resultMessage("Token validation is successful.")
                    .logDetailLevel(DiagnosticLog.LogDetailLevel.APPLICATION)
                    .resultStatus(DiagnosticLog.ResultStatus.SUCCESS));
        }
        return true;
    }

    @Override
    public String getTokenType() {

        return "JWT";
    }

    /**
     * The default implementation resolves one certificate to Identity Provider and ignores the JWT header.
     * Override this method, to resolve and enforce the certificate in any other way
     * such as x5t attribute of the header.
     *
     * @param header The JWT header. Some x attributes may provide certificate information.
     * @param idp    The identity provider, if you need it.
     * @return the resolved X509 Certificate, to be used to validate the JWT signature.
     * @throws IdentityOAuth2Exception something goes wrong.
     */
    protected X509Certificate resolveSignerCertificate(JWSHeader header,
                                                       IdentityProvider idp) throws IdentityOAuth2Exception {
        return JWTUtils.resolveSignerCertificate(idp);
    }

    /**
     * Parse JWT.
     *
     * @param validationReqDTO Token Validation Request
     * @return SignedJWT
     * @throws ParseException if an error occurs while parsing
     */
    private SignedJWT getSignedJWT(OAuth2TokenValidationMessageContext validationReqDTO) throws ParseException {

        return JWTUtils.parseJWT(validationReqDTO.getRequestDTO().getAccessToken().getIdentifier());
    }

    /**
     * Build the exception for a token whose header or claims cannot be parsed. Such a token is malformed by the
     * client, so it is reported as a client error and the token is treated as inactive.
     *
     * @param diagnosticLogBuilder Diagnostic log builder, null if diagnostic logs are disabled.
     * @param cause                The parse failure.
     * @return IdentityOAuth2ClientException to be thrown by the caller.
     */
    private IdentityOAuth2ClientException handleUnparsableToken(DiagnosticLog.DiagnosticLogBuilder diagnosticLogBuilder,
                                                                Throwable cause) {

        if (log.isDebugEnabled()) {
            log.debug("Unable to parse the provided JWT token: " + cause.getMessage());
        }
        // diagnosticLogBuilder will be null if diagnostic logs are disabled.
        if (diagnosticLogBuilder != null) {
            diagnosticLogBuilder.inputParam(LogConstants.InputKeys.ERROR_MESSAGE, cause.getMessage())
                    .resultMessage("Unable to parse the provided token.");
            LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
        }
        return new IdentityOAuth2ClientException("Unable to parse the provided JWT token.", cause);
    }

    /**
     * Validate JWT signature.
     *
     * @param signedJWT Signed JWT
     * @param idp       Identity Provider
     * @param tenantDomain Tenant domain that needs to be considered to resolve the certificate
     * @return if signature is valid or not
     * @throws IdentityOAuth2Exception If an error occurs while validating
     * @throws ParseException          If  an error occurs while retrieving claim set
     * @throws JOSEException           If an error occurs while verifying signature
     */
    private boolean validateSignature(SignedJWT signedJWT, IdentityProvider idp, String tenantDomain)
            throws IdentityOAuth2Exception, ParseException, JOSEException {

        X509Certificate x509Certificate;
        JWSHeader header = signedJWT.getHeader();
        IdentityUtil.validateJWTDepth(signedJWT.serialize());
        JWTClaimsSet jwtClaimsSet = signedJWT.getJWTClaimsSet();
        // Get certificate from tenant if available in claims.
        Optional<X509Certificate> certificate = JWTUtils.getCertificateFromClaims(jwtClaimsSet);
        X509Certificate kidCertificate = null;
        if (OAuth2Util.isResolveSigningKeyByKIDEnabled()) {
            // Verify with the key entry of the signing tenant's keystore matching the 'kid', so that tokens signed
            // with a previous key stay valid after a key rotation. Fall back to the default resolution otherwise.
            kidCertificate = (X509Certificate) OAuth2Util.resolveSigningCertificateByKID(header, tenantDomain, null);
        }
        if (kidCertificate != null) {
            x509Certificate = kidCertificate;
        } else if (certificate.isPresent()) {
            x509Certificate = certificate.get();
        } else {
            try {
                if (OrganizationManagementUtil.isOrganization(tenantDomain)) {
                    x509Certificate = resolveSignerCertificateByTenant(idp, tenantDomain);
                } else {
                    x509Certificate = resolveSignerCertificate(header, idp);
                }
            } catch (OrganizationManagementException e) {
                throw new IdentityOAuth2Exception("Unable to check whether the tenant is an organization. " +
                        e.getMessage(), e);
            }
        }
        if (x509Certificate == null) {
            throw new IdentityOAuth2Exception("Unable to locate certificate for Identity Provider: "
                    + idp.getDisplayName());
        }
        String algorithm = JWTUtils.verifyAlgorithm(signedJWT);
        return JWTUtils.verifySignature(signedJWT, x509Certificate, algorithm);
    }

    private void setJWTMessageContext(OAuth2TokenValidationMessageContext validationReqDTO, JWTClaimsSet claimsSet) {

        validationReqDTO.addProperty(OAuth2Util.JWT_ACCESS_TOKEN, TRUE);
        validationReqDTO.addProperty(OAuth2Util.SUB, claimsSet.getSubject());
        validationReqDTO.addProperty(OAuth2Util.ISS, claimsSet.getIssuer());
        validationReqDTO.addProperty(OAuth2Util.AUD, String.join(",", claimsSet.getAudience()));
        validationReqDTO.addProperty(OAuth2Util.JTI, claimsSet.getJWTID());
    }

    /**
     * Resolves the signer certificate for the Identity Provider using the specified tenant domain.
     *
     * @param idp The Identity Provider
     * @param tenantDomain The tenant domain to use for certificate resolution
     * @return The X509 certificate for signature verification
     * @throws IdentityOAuth2Exception if unable to resolve the certificate
     */
    private X509Certificate resolveSignerCertificateByTenant(IdentityProvider idp, String tenantDomain)
            throws IdentityOAuth2Exception {

        return OAuth2Util.resolveSignerCertificate(idp, tenantDomain);
    }
}
