/*
 * Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.oauth2.util;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.identity.compatibility.settings.core.exception.CompatibilitySettingException;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySetting;
import org.wso2.carbon.identity.compatibility.settings.core.model.CompatibilitySettingGroup;
import org.wso2.carbon.identity.compatibility.settings.core.service.CompatibilitySettingsService;
import org.wso2.carbon.identity.oauth.internal.OAuthComponentServiceHolder;

/**
 * Utility for reading boolean compatibility settings of an organization.
 */
public class CompatibilitySettingUtil {

    private static final Log LOG = LogFactory.getLog(CompatibilitySettingUtil.class);

    private CompatibilitySettingUtil() {

    }

    /**
     * Check whether a boolean compatibility setting is enabled for a tenant. The setting is treated as disabled when
     * the compatibility settings service is unavailable or the setting can't be evaluated.
     *
     * @param tenantDomain Tenant domain to evaluate the setting for.
     * @param settingGroup Compatibility setting group.
     * @param setting      Compatibility setting in the group.
     * @return true if the setting evaluates to true for the tenant.
     */
    public static boolean isEnabled(String tenantDomain, String settingGroup, String setting) {

        CompatibilitySettingsService settingsService =
                OAuthComponentServiceHolder.getInstance().getCompatibilitySettingsService();
        if (settingsService == null) {
            return false;
        }
        try {
            CompatibilitySetting compatibilitySetting =
                    settingsService.getCompatibilitySettingsByGroupAndSetting(tenantDomain, settingGroup, setting);
            if (compatibilitySetting == null) {
                return false;
            }
            CompatibilitySettingGroup group = compatibilitySetting.getCompatibilitySetting(settingGroup);
            return group != null && Boolean.parseBoolean(group.getSettingValue(setting));
        } catch (CompatibilitySettingException e) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Error while evaluating the compatibility setting: " + settingGroup + "." + setting +
                        " for tenant: " + tenantDomain + ". Treating it as disabled.", e);
            }
            return false;
        }
    }
}
