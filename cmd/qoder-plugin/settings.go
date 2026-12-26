package main

import (
	"net/url"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

type pluginSettingsData struct {
	LoginBaseURL   string `yaml:"login_base_url"`
	AutoCheckin    *bool  `yaml:"auto_checkin"`
	CheckinTime    string `yaml:"checkin_time"`
	CheckinEnabled *bool  `yaml:"checkin_enabled"`
}

func (s pluginSettingsData) isZero() bool {
	return s.LoginBaseURL == "" && s.AutoCheckin == nil && s.CheckinTime == "" && s.CheckinEnabled == nil
}

func defaultPluginSettings() pluginSettingsData {
	enabled := true
	auto := true
	return pluginSettingsData{
		LoginBaseURL:   "",
		AutoCheckin:    &auto,
		CheckinTime:    "09:00",
		CheckinEnabled: &enabled,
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
	return base
}

func pluginConfigFields() []pluginapi.ConfigField {
	return []pluginapi.ConfigField{
		{Name: "login_base_url", Type: pluginapi.ConfigFieldTypeString, Description: "Scheme and host the sign-in link starts with, for clients that open it outside this CPA Management Center. Default: empty (relative link)."},
		{Name: "auto_checkin", Type: pluginapi.ConfigFieldTypeBoolean, Description: "Run the daily Qoder check-in automatically for every credential. Default: true."},
		{Name: "checkin_time", Type: pluginapi.ConfigFieldTypeString, Description: "Local time (HH:MM) of the daily automatic check-in. Default: 09:00."},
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

func currentLoginBaseURL() string {
	base, _ := loginBaseURL.Load().(string)
	return base
}
