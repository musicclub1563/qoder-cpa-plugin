package main

import (
	"net/url"
	"strings"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qoder"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

type pluginSettingsData struct {
	LoginBaseURL    string `yaml:"login_base_url"`
	AutoCheckin     *bool  `yaml:"auto_checkin"`
	CheckinTime     string `yaml:"checkin_time"`
	CheckinEnabled  *bool  `yaml:"checkin_enabled"`
	CNModelPrefix   *bool  `yaml:"cn_model_prefix"`
	IntlModelPrefix *bool  `yaml:"intl_model_prefix"`
}

func (s pluginSettingsData) isZero() bool {
	return s.LoginBaseURL == "" && s.AutoCheckin == nil && s.CheckinTime == "" && s.CheckinEnabled == nil &&
		s.CNModelPrefix == nil && s.IntlModelPrefix == nil
}

func defaultPluginSettings() pluginSettingsData {
	enabled := true
	auto := true
	cnPrefix := true
	intlPrefix := true
	return pluginSettingsData{
		LoginBaseURL:    "",
		AutoCheckin:     &auto,
		CheckinTime:     "09:00",
		CheckinEnabled:  &enabled,
		CNModelPrefix:   &cnPrefix,
		IntlModelPrefix: &intlPrefix,
	}
}

func (s pluginSettingsData) normalized() pluginSettingsData {
	defaults := defaultPluginSettings()
	if s.AutoCheckin == nil {
		s.AutoCheckin = defaults.AutoCheckin
	}
	if s.CheckinEnabled == nil {
		s.CheckinEnabled = defaults.CheckinEnabled
	}
	if s.CNModelPrefix == nil {
		s.CNModelPrefix = defaults.CNModelPrefix
	}
	if s.IntlModelPrefix == nil {
		s.IntlModelPrefix = defaults.IntlModelPrefix
	}
	if _, ok := normalizeCheckinTime(s.CheckinTime); !ok {
		s.CheckinTime = defaults.CheckinTime
	}
	s.LoginBaseURL, _ = normalizeLoginBaseURL(s.LoginBaseURL)
	return s
}

func (s pluginSettingsData) autoCheckinEnabled() bool {
	if s.CheckinEnabled != nil && !*s.CheckinEnabled {
		return false
	}
	if s.AutoCheckin != nil {
		return *s.AutoCheckin
	}
	return true
}

func (s pluginSettingsData) cnModelPrefixEnabled() bool {
	return s.CNModelPrefix == nil || *s.CNModelPrefix
}

func (s pluginSettingsData) intlModelPrefixEnabled() bool {
	return s.IntlModelPrefix == nil || *s.IntlModelPrefix
}

// prefixEnabledForRegion reports whether models of the region are exposed with
// their region prefix (qoder/ for CN, qoder-ai/ for international).
func (s pluginSettingsData) prefixEnabledForRegion(region string) bool {
	if strings.EqualFold(strings.TrimSpace(region), "global") {
		return s.intlModelPrefixEnabled()
	}
	return s.cnModelPrefixEnabled()
}

// normalizeLoginBaseURL reduces a configured sign-in base to scheme and host.
func normalizeLoginBaseURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", true
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.HasSuffix(raw, "#") {
		return "", false
	}
	return u.Scheme + "://" + u.Host, true
}

// normalizeCheckinTime validates "HH:MM" 24-hour local time.
func normalizeCheckinTime(raw string) (string, bool) {
	v := strings.TrimSpace(raw)
	if len(v) != 5 || v[2] != ':' {
		return "", false
	}
	hour := int(v[0]-'0')*10 + int(v[1]-'0')
	minute := int(v[3]-'0')*10 + int(v[4]-'0')
	if v[0] < '0' || v[0] > '9' || v[1] < '0' || v[1] > '9' || v[3] < '0' || v[3] > '9' || v[4] < '0' || v[4] > '9' {
		return "", false
	}
	if hour < 0 || hour > 23 || minute < 0 || minute > 59 {
		return "", false
	}
	return v, true
}

func mergePluginSettings(base, update pluginSettingsData) pluginSettingsData {
	if update.LoginBaseURL != "" {
		base.LoginBaseURL = update.LoginBaseURL
	}
	if update.AutoCheckin != nil {
		base.AutoCheckin = update.AutoCheckin
	}
	if update.CheckinEnabled != nil {
		base.CheckinEnabled = update.CheckinEnabled
	}
	if update.CheckinTime != "" {
		base.CheckinTime = update.CheckinTime
	}
	if update.CNModelPrefix != nil {
		base.CNModelPrefix = update.CNModelPrefix
	}
	if update.IntlModelPrefix != nil {
		base.IntlModelPrefix = update.IntlModelPrefix
	}
	return base
}

func pluginConfigFields() []pluginapi.ConfigField {
	return []pluginapi.ConfigField{
		{Name: "login_base_url", Type: pluginapi.ConfigFieldTypeString, Description: "Scheme and host the sign-in link starts with, for clients that open it outside this CPA Management Center. Default: empty (relative link)."},
		{Name: "auto_checkin", Type: pluginapi.ConfigFieldTypeBoolean, Description: "Run the daily Qoder check-in automatically for every credential. Default: true."},
		{Name: "checkin_time", Type: pluginapi.ConfigFieldTypeString, Description: "Local time (HH:MM) of the daily automatic check-in. Default: 09:00."},
		{Name: "cn_model_prefix", Type: pluginapi.ConfigFieldTypeBoolean, Description: "Prefix domestic Qoder model IDs with qoder/. Default: true."},
		{Name: "intl_model_prefix", Type: pluginapi.ConfigFieldTypeBoolean, Description: "Prefix international Qoder model IDs with qoder-ai/. Default: true."},
	}
}

func settingsAutoCheckin() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return pluginSettings.autoCheckinEnabled()
}

func settingsCheckinTime() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return pluginSettings.CheckinTime
}

func currentSettings() pluginSettingsData {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return pluginSettings
}

func modelPrefixForRegion(region string) string {
	settings := currentSettings()
	region = qoder.NormalizeRegion(region)
	if region == "global" {
		if settings.intlModelPrefixEnabled() {
			return "qoder-ai/"
		}
		return ""
	}
	if settings.cnModelPrefixEnabled() {
		return "qoder/"
	}
	return ""
}

func currentLoginBaseURL() string {
	base, _ := loginBaseURL.Load().(string)
	return base
}
