/*
 * Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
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

import org.powermock.api.mockito.PowerMockito;
import org.powermock.core.classloader.annotations.PowerMockIgnore;
import org.powermock.core.classloader.annotations.PrepareForTest;
import org.powermock.modules.testng.PowerMockTestCase;
import org.testng.IObjectFactory;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.ObjectFactory;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.oauth.common.OAuth2ErrorCodes;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.tokenprocessor.RefreshTokenGrantProcessor;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenReqDTO;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenRespDTO;
import org.wso2.carbon.identity.oauth2.internal.OAuth2ServiceComponentHolder;
import org.wso2.carbon.identity.oauth2.model.AccessTokenDO;
import org.wso2.carbon.identity.oauth2.model.RefreshTokenValidationDataDO;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.sql.Timestamp;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertSame;
import static org.testng.Assert.assertTrue;

/**
 * Tests that concurrent refresh grant requests with the same refresh token are serialized in
 * {@link RefreshGrantHandler#issue(OAuthTokenReqMessageContext)}.
 */
@PrepareForTest({RefreshGrantHandler.class, OAuthServerConfiguration.class, OAuth2Util.class, IdentityUtil.class})
@PowerMockIgnore({"javax.xml.*", "org.w3c.*", "org.xml.*", "javax.management.*"})
public class RefreshGrantHandlerConcurrencyTest extends PowerMockTestCase {

    private static final String CLIENT_ID = "test-client-id";

    private RefreshTokenGrantProcessor mockProcessor;
    private RefreshTokenGrantProcessor originalProcessor;
    private RefreshGrantHandler handler;
    private OAuthTokenReqMessageContext tokReqMsgCtx;
    private RefreshTokenValidationDataDO validationBean;
    private AccessTokenDO accessTokenBean;
    private OAuth2AccessTokenRespDTO successResponse;

    @ObjectFactory
    public IObjectFactory getObjectFactory() {

        return new org.powermock.modules.testng.PowerMockObjectFactory();
    }

    @BeforeMethod
    public void setUp() throws Exception {

        PowerMockito.mockStatic(OAuthServerConfiguration.class);
        when(OAuthServerConfiguration.getInstance()).thenReturn(mock(OAuthServerConfiguration.class));
        PowerMockito.mockStatic(IdentityUtil.class);
        PowerMockito.mockStatic(OAuth2Util.class);
        when(OAuth2Util.getTimeToExpire(anyLong(), anyLong())).thenReturn(3600000L);

        mockProcessor = mock(RefreshTokenGrantProcessor.class);
        originalProcessor = OAuth2ServiceComponentHolder.getInstance().getRefreshTokenGrantProcessor();
        OAuth2ServiceComponentHolder.getInstance().setRefreshTokenGrantProcessor(mockProcessor);

        OAuth2AccessTokenReqDTO tokenReq = new OAuth2AccessTokenReqDTO();
        tokenReq.setClientId(CLIENT_ID);
        tokenReq.setGrantType("refresh_token");
        tokReqMsgCtx = new OAuthTokenReqMessageContext(tokenReq);
        AuthenticatedUser user = new AuthenticatedUser();
        user.setUserName("testUser");
        tokReqMsgCtx.setAuthorizedUser(user);

        validationBean = new RefreshTokenValidationDataDO();
        validationBean.setTokenId("old-token-id");
        validationBean.setIssuedTime(new Timestamp(System.currentTimeMillis()));
        validationBean.setValidityPeriodInMillis(86400000L);
        tokReqMsgCtx.addProperty(RefreshGrantHandler.PREV_ACCESS_TOKEN, validationBean);

        accessTokenBean = new AccessTokenDO();
        accessTokenBean.setTokenId("new-token-id");
        accessTokenBean.setIssuedTime(new Timestamp(System.currentTimeMillis()));
        when(mockProcessor.createAccessTokenBean(any(), any(), any(), anyString())).thenReturn(accessTokenBean);

        successResponse = new OAuth2AccessTokenRespDTO();
        handler = PowerMockito.spy(new RefreshGrantHandler());
        PowerMockito.doNothing().when(handler, "setTokenData", any(), any(), any(), any(), any());
        PowerMockito.doNothing().when(handler, "persistNewToken", any(), any(), any());
        PowerMockito.doNothing().when(handler, "setTokenDataToMessageContext", any(), any());
        PowerMockito.doReturn(successResponse).when(handler, "buildTokenResponse", any(), any());
    }

    @AfterMethod
    public void tearDown() {

        OAuth2ServiceComponentHolder.getInstance().setRefreshTokenGrantProcessor(originalProcessor);
    }

    @Test
    public void testRequestRejectedWhenRefreshTokenIsLocked() throws Exception {

        when(mockProcessor.lockRefreshToken(any(), any(), any())).thenReturn(false);

        OAuth2AccessTokenRespDTO response = handler.issue(tokReqMsgCtx);

        assertTrue(response.isError());
        assertEquals(response.getErrorCode(), OAuth2ErrorCodes.INVALID_GRANT);
        assertEquals(response.getErrorMsg(), "The refresh token is being used by another request.");
        PowerMockito.verifyPrivate(handler, never()).invoke("setTokenData", any(), any(), any(), any(), any());
        PowerMockito.verifyPrivate(handler, never()).invoke("persistNewToken", any(), any(), any());
        verify(mockProcessor, never()).unlockRefreshToken(any(), any(), any());
        verify(mockProcessor, never()).addUserAttributesToCache(any(), any());
    }

    @Test
    public void testLockKeptWhenNewTokenPersisted() throws Exception {

        when(mockProcessor.lockRefreshToken(any(), any(), any())).thenReturn(true);

        OAuth2AccessTokenRespDTO response = handler.issue(tokReqMsgCtx);

        assertSame(response, successResponse);
        verify(mockProcessor).lockRefreshToken(tokReqMsgCtx, validationBean, null);
        PowerMockito.verifyPrivate(handler).invoke("persistNewToken", any(), any(), any());
        verify(mockProcessor, never()).unlockRefreshToken(any(), any(), any());
        verify(mockProcessor).addUserAttributesToCache(accessTokenBean, tokReqMsgCtx);
    }

    @Test
    public void testLockReleasedWhenPersistingNewTokenFails() throws Exception {

        when(mockProcessor.lockRefreshToken(any(), any(), any())).thenReturn(true);
        PowerMockito.doThrow(new IdentityOAuth2Exception("persist failed"))
                .when(handler, "persistNewToken", any(), any(), any());

        try {
            handler.issue(tokReqMsgCtx);
            throw new AssertionError("Expected IdentityOAuth2Exception was not thrown.");
        } catch (IdentityOAuth2Exception e) {
            assertEquals(e.getMessage(), "persist failed");
        }
        verify(mockProcessor).unlockRefreshToken(tokReqMsgCtx, validationBean, null);
        verify(mockProcessor, never()).addUserAttributesToCache(any(), any());
    }

    @Test
    public void testLockReleasedWhenBuildingTokenFails() throws Exception {

        when(mockProcessor.lockRefreshToken(any(), any(), any())).thenReturn(true);
        PowerMockito.doThrow(new RuntimeException("token build failed"))
                .when(handler, "setTokenData", any(), any(), any(), any(), any());

        try {
            handler.issue(tokReqMsgCtx);
            throw new AssertionError("Expected RuntimeException was not thrown.");
        } catch (RuntimeException e) {
            assertEquals(e.getMessage(), "token build failed");
        }
        verify(mockProcessor).unlockRefreshToken(tokReqMsgCtx, validationBean, null);
        PowerMockito.verifyPrivate(handler, never()).invoke("persistNewToken", any(), any(), any());
    }

    @Test
    public void testRequestRejectedWhenPreviousAccessTokenIsNotActive() throws Exception {

        when(mockProcessor.createAccessTokenBean(any(), any(), any(), anyString()))
                .thenThrow(new IllegalArgumentException(OAuth2Util.ACCESS_TOKEN_IS_NOT_ACTIVE_ERROR_MESSAGE));

        OAuth2AccessTokenRespDTO response = handler.issue(tokReqMsgCtx);

        assertTrue(response.isError());
        assertEquals(response.getErrorCode(), OAuth2ErrorCodes.INVALID_GRANT);
        assertEquals(response.getErrorMsg(), "Refresh token is not active.");
        verify(mockProcessor, never()).lockRefreshToken(any(), any(), any());
    }

    @Test(expectedExceptions = IllegalArgumentException.class)
    public void testOtherIllegalArgumentExceptionsNotMapped() throws Exception {

        when(mockProcessor.createAccessTokenBean(any(), any(), any(), anyString()))
                .thenThrow(new IllegalArgumentException("Some other error"));

        handler.issue(tokReqMsgCtx);
    }

    @Test
    public void testExpiredRefreshTokenRejectedBeforeLocking() throws Exception {

        when(OAuth2Util.getTimeToExpire(anyLong(), anyLong())).thenReturn(0L);

        OAuth2AccessTokenRespDTO response = handler.issue(tokReqMsgCtx);

        assertTrue(response.isError());
        assertEquals(response.getErrorMsg(), "Refresh token is expired.");
        verify(mockProcessor, never()).lockRefreshToken(any(), any(), any());
    }
}
