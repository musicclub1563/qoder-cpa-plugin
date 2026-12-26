package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qoder"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

type rawEnvelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *envelopeError  `json:"error"`
}

func parseEnvelope(t *testing.T, raw []byte) rawEnvelope {
	t.Helper()
	var env rawEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("invalid envelope: %v (%s)", err, raw)
	}
	return env
}

func decodeResult[T any](t *testing.T, raw []byte) T {
	t.Helper()
	env := parseEnvelope(t, raw)
	if !env.OK {
		t.Fatalf("envelope not ok: %+v", env.Error)
	}
	var out T
	if err := json.Unmarshal(env.Result, &out); err != nil {
		t.Fatalf("decode result: %v (%s)", err, env.Result)
	}
	return out
}

func decodeManagementBody[T any](t *testing.T, raw []byte) T {
	t.Helper()
	resp := decodeResult[pluginapi.ManagementResponse](t, raw)
	var out T
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatalf("decode management body: %v (%s)", err, resp.Body)
	}
	return out
}

func resetPluginState(t *testing.T) {
	t.Helper()
	settingsMu.Lock()
	pluginSettings = defaultPluginSettings()
	settingsMu.Unlock()
	loginBaseURL.Store("")
	hostAuthDir.Store("")
	hostProxyURL.Store("")
	loginFlowsMu.Lock()
	loginFlows = map[string]*loginFlow{}
	loginFlowsMu.Unlock()
	stopScheduler()
	t.Setenv("QODER_SIGNATURE_SECRET", "")
}

func fakeHost(t *testing.T, handler func(method string, request []byte) ([]byte, error)) {
	t.Helper()
	old := hostCallFunc
	hostCallFunc = handler
	t.Cleanup(func() { hostCallFunc = old })
}

func hostOK(t *testing.T, result any) []byte {
	t.Helper()
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	env, err := json.Marshal(map[string]any{"ok": true, "result": json.RawMessage(raw)})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestPluginRegistrationAndRoutes(t *testing.T) {
	resetPluginState(t)
	raw, err := handleMethod(pluginabi.MethodPluginRegister, []byte(`{"config_yaml":"debug: false\n"}`))
	if err != nil {
		t.Fatal(err)
	}
	reg := decodeResult[registration](t, raw)
	if reg.SchemaVersion != pluginabi.SchemaVersion {
		t.Fatalf("schema version = %d", reg.SchemaVersion)
	}
	if reg.Metadata.Name != pluginDisplayName || reg.Metadata.Logo == "" || !strings.HasPrefix(reg.Metadata.Logo, "data:image/png;base64,") {
		t.Fatalf("metadata wrong: %+v", reg.Metadata)
	}
	caps := reg.Capabilities
	if !caps.ModelProvider || !caps.AuthProvider || !caps.Executor || !caps.ManagementAPI || !caps.QuotaProvider {
		t.Fatalf("capabilities missing: %+v", caps)
	}
	if len(caps.ExecutorInputFormats) != 1 || caps.ExecutorInputFormats[0] != "openai" {
		t.Fatalf("input formats = %v", caps.ExecutorInputFormats)
	}
	if len(caps.ExecutorOutputFormats) != 1 || caps.ExecutorOutputFormats[0] != "openai" {
		t.Fatalf("output formats = %v", caps.ExecutorOutputFormats)
	}
	mgmt := decodeResult[managementRegistrationResponse](t, mustHandle(t, pluginabi.MethodManagementRegister, nil))
	var paths []string
	for _, route := range mgmt.Routes {
		paths = append(paths, route.Method+" "+route.Path)
	}
	joined := strings.Join(paths, ",")
	for _, want := range []string{"GET " + statusRoute, "POST " + connectRoute, "GET " + panelViewRoute, "POST " + panelCheckinRoute} {
		if !strings.Contains(joined, want) {
			t.Fatalf("management route %q missing: %s", want, joined)
		}
	}
	var resources []string
	for _, res := range mgmt.Resources {
		resources = append(resources, res.Path+"="+res.Menu)
	}
	resJoined := strings.Join(resources, ",")
	if !strings.Contains(resJoined, usageResourcePath+"=Qoder 控制面板") || !strings.Contains(resJoined, loginResourcePath+"=") {
		t.Fatalf("resource routes wrong: %s", resJoined)
	}
	if _, err := handleMethod(pluginabi.MethodAuthIdentifier, nil); err != nil {
		t.Fatal(err)
	}
	ident := decodeResult[authIdentifierResponse](t, mustHandle(t, pluginabi.MethodAuthIdentifier, nil))
	if ident.Identifier != "qoder" {
		t.Fatalf("identifier = %q", ident.Identifier)
	}
	if len(ident.Identifiers) != 2 || ident.Identifiers[0] != "qoder" || ident.Identifiers[1] != "qoder-ai" {
		t.Fatalf("identifiers = %v", ident.Identifiers)
	}
	if len(ident.CredentialProviders) != 1 || ident.CredentialProviders[0] != "qoder" {
		t.Fatalf("credential_providers = %v", ident.CredentialProviders)
	}
	if len(ident.Entries) != 2 || ident.Entries[0].Identifier != "qoder" || ident.Entries[0].Name != "Qoder国内" ||
		ident.Entries[1].Identifier != "qoder-ai" || ident.Entries[1].Name != "Qoder国际" {
		t.Fatalf("entries = %+v", ident.Entries)
	}
	execIdent := decodeResult[identifierResponse](t, mustHandle(t, pluginabi.MethodExecutorIdentifier, nil))
	if execIdent.Identifier != "qoder" {
		t.Fatalf("executor identifier = %q", execIdent.Identifier)
	}
	quotaIdent := decodeResult[identifierResponse](t, mustHandle(t, methodQuotaIdentifier, nil))
	if quotaIdent.Identifier != "qoder" {
		t.Fatalf("quota identifier = %q", quotaIdent.Identifier)
	}
}

func mustHandle(t *testing.T, method string, body []byte) []byte {
	t.Helper()
	raw, err := handleMethod(method, body)
	if err != nil {
		t.Fatalf("handleMethod(%s): %v", method, err)
	}
	return raw
}

func TestConfigureSettings(t *testing.T) {
	resetPluginState(t)
	defer resetPluginState(t)
	cfg := "plugins:\n  configs:\n    cpa-qoder:\n      auto_checkin: false\n      checkin_time: \"07:30\"\n      cn_model_prefix: false\n      login_base_url: \"http://127.0.0.1:8317/\"\n"
	payload, _ := json.Marshal(lifecycleRequest{ConfigYAML: []byte(cfg)})
	_ = mustHandle(t, pluginabi.MethodPluginReconfigure, payload)
	settingsMu.RLock()
	settings := pluginSettings
	settingsMu.RUnlock()
	if settings.autoCheckinEnabled() {
		t.Fatal("auto_checkin false not applied")
	}
	if settings.cnModelPrefixEnabled() {
		t.Fatal("cn_model_prefix false not applied")
	}
	if !settings.intlModelPrefixEnabled() {
		t.Fatal("intl_model_prefix should default to true")
	}
	if settings.CheckinTime != "07:30" {
		t.Fatalf("checkin_time = %q", settings.CheckinTime)
	}
	if currentLoginBaseURL() != "http://127.0.0.1:8317" {
		t.Fatalf("login_base_url = %q", currentLoginBaseURL())
	}
	bad := "plugins:\n  configs:\n    cpa-qoder:\n      checkin_time: \"99:99\"\n      login_base_url: \"ftp://example.com/path\"\n"
	payload, _ = json.Marshal(lifecycleRequest{ConfigYAML: []byte(bad)})
	_ = mustHandle(t, pluginabi.MethodPluginReconfigure, payload)
	settingsMu.RLock()
	settings = pluginSettings
	settingsMu.RUnlock()
	if settings.CheckinTime != "09:00" {
		t.Fatalf("invalid checkin_time not reset: %q", settings.CheckinTime)
	}
	if settings.LoginBaseURL != "" {
		t.Fatalf("invalid login_base_url accepted: %q", settings.LoginBaseURL)
	}
	for _, tc := range []struct {
		raw  string
		ok   bool
		want string
	}{
		{" 08:05 ", true, "08:05"},
		{"23:59", true, "23:59"},
		{"24:00", false, ""},
		{"9:00", false, ""},
		{"ab:cd", false, ""},
	} {
		got, ok := normalizeCheckinTime(tc.raw)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Fatalf("normalizeCheckinTime(%q) = %q,%v", tc.raw, got, ok)
		}
	}
}

func TestParseAuthPATAndUnknownProvider(t *testing.T) {
	resetPluginState(t)
	credJSON := `{"type":"qoder","auth_method":"pat","region":"cn","uid":"u-100","nickname":"Neo","plan":"Free","pat":"pat-1234567890abcdef","priority":3,"note":"主号"}`
	req, _ := json.Marshal(pluginapi.AuthParseRequest{Provider: "qoder", FileName: "qoder-pat-u-100.json", RawJSON: []byte(credJSON)})
	resp := decodeResult[pluginapi.AuthParseResponse](t, mustHandle(t, pluginabi.MethodAuthParse, req))
	if !resp.Handled {
		t.Fatal("Qoder credential not handled")
	}
	auth := resp.Auth
	if auth.Provider != "qoder" || auth.FileName != "qoder-pat-u-100.json" || auth.ID != auth.FileName {
		t.Fatalf("auth identity wrong: %+v", auth)
	}
	if auth.Label != "Neo" {
		t.Fatalf("label = %q", auth.Label)
	}
	if auth.Metadata["auth_method"] != "pat" || auth.Metadata["region"] != "cn" || auth.Metadata["auth_kind"] != "oauth" {
		t.Fatalf("metadata wrong: %+v", auth.Metadata)
	}
	if auth.Attributes["auth_kind"] != "oauth" || auth.Attributes["auth_method"] != "pat" {
		t.Fatalf("attributes wrong: %+v", auth.Attributes)
	}
	cred, err := decodeCredential(auth.StorageJSON)
	if err != nil {
		t.Fatalf("stored credential not decodable: %v", err)
	}
	if cred.PAT != "pat-1234567890abcdef" || cred.UID != "u-100" || cred.Nickname != "Neo" || cred.Priority != 3 || cred.Note != "主号" {
		t.Fatalf("stored credential fields lost: %+v", cred)
	}

	// Other provider label must not be consumed.
	reqOther, _ := json.Marshal(pluginapi.AuthParseRequest{Provider: "kiro", FileName: "kiro.json", RawJSON: []byte(credJSON)})
	other := decodeResult[pluginapi.AuthParseResponse](t, mustHandle(t, pluginabi.MethodAuthParse, reqOther))
	if other.Handled {
		t.Fatal("foreign provider handled")
	}
	// Qoder file name with empty provider still handled.
	reqByName, _ := json.Marshal(pluginapi.AuthParseRequest{Provider: "", FileName: "qoder-pat-x.json", RawJSON: []byte(credJSON)})
	byName := decodeResult[pluginapi.AuthParseResponse](t, mustHandle(t, pluginabi.MethodAuthParse, reqByName))
	if !byName.Handled {
		t.Fatal("qoder file by name not handled")
	}
	// Unrelated JSON with empty provider not handled.
	reqUnrelated, _ := json.Marshal(pluginapi.AuthParseRequest{Provider: "", FileName: "cred.json", RawJSON: []byte(`{"type":"other","token":"x"}`)})
	unrelated := decodeResult[pluginapi.AuthParseResponse](t, mustHandle(t, pluginabi.MethodAuthParse, reqUnrelated))
	if unrelated.Handled {
		t.Fatal("unrelated file handled")
	}
	badReq := pluginapi.AuthParseRequest{Provider: "qoder", FileName: "qoder-bad.json", RawJSON: []byte(`{"type":"qoder"}`)}
	if _, err := handleMethod(pluginabi.MethodAuthParse, mustJSON(t, badReq)); err == nil {
		t.Fatal("invalid qoder credential accepted")
	}
}

func TestAuthDataRoundTripKeepsCatalogAndHostFields(t *testing.T) {
	resetPluginState(t)
	cred := &qoder.Credential{
		Type: "qoder", AuthMethod: "oauth", Region: "global", UID: "u-2", Nickname: "Mika", Email: "mika@example.com",
		AccessToken: "access", RefreshToken: "refresh", ExpiresAt: "2030-01-02T03:04:05Z",
		ModelCatalog: qoder.EncodeCatalog([]qoder.ModelEntry{{Key: "auto", Name: "Auto", Credits: "1x"}}),
		Extra:        map[string]json.RawMessage{"host_extra": json.RawMessage(`"keep"`)},
		HostMetadata: map[string]any{"priority": float64(5), "host_extra": "keep"},
	}
	if err := qoder.NormalizeCredential(cred); err != nil {
		t.Fatal(err)
	}
	data := authData(cred, "")
	if data.FileName == "" || !strings.HasPrefix(data.FileName, "qoder-oauth-") {
		t.Fatalf("file name = %q", data.FileName)
	}
	if _, exists := data.Metadata[modelCatalogKey]; exists {
		t.Fatal("model catalog leaked into metadata")
	}
	if data.Metadata["refresh_interval_seconds"] == nil {
		t.Fatal("oauth refresh interval missing")
	}
	if data.NextRefreshAfter.IsZero() {
		t.Fatal("oauth NextRefreshAfter missing")
	}
	stored, err := decodeCredential(data.StorageJSON)
	if err != nil {
		t.Fatalf("storage roundtrip failed: %v", err)
	}
	if stored.AccessToken != "access" || stored.RefreshToken != "refresh" || stored.UID != "u-2" || stored.Email != "mika@example.com" {
		t.Fatalf("storage lost fields: %+v", stored)
	}
	if len(qoder.ParseCatalog(stored.ModelCatalog)) != 1 {
		t.Fatalf("catalog lost in storage: %s", stored.ModelCatalog)
	}
	var storageMap map[string]any
	if err := json.Unmarshal(data.StorageJSON, &storageMap); err != nil {
		t.Fatal(err)
	}
	if storageMap["host_extra"] != "keep" || storageMap["type"] != "qoder" || storageMap["auth_kind"] != "oauth" {
		t.Fatalf("host fields not preserved: %v", storageMap)
	}
	// Path echo on host updates.
	attrs := map[string]string{"path": "C:/auth/qoder-oauth-mika.json", "source": "C:/auth/qoder-oauth-mika.json"}
	updated := authDataForHostUpdate(cred, attrs, "old-id")
	if updated.FileName != "qoder-oauth-mika.json" || updated.Attributes["path"] != "C:/auth/qoder-oauth-mika.json" || updated.Attributes["source_backend"] != "file" {
		t.Fatalf("host update auth wrong: %+v", updated.Attributes)
	}
}

func TestCredentialDecodeCamelCaseFallbacks(t *testing.T) {
	raw := `{"type":"qoder","authMethod":"oauth","realm":"intl","userId":"u-7","accessToken":"acc","refreshToken":"ref","expiresAt":"2030-01-01T00:00:00Z","qoder_model_catalog":[{"key":"auto","name":"Auto","credits":"1x"}]}`
	cred, err := decodeCredential([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if cred.AuthMethod != "oauth" || cred.Region != "global" || cred.UID != "u-7" || cred.AccessToken != "acc" || cred.RefreshToken != "ref" {
		t.Fatalf("fallback decode wrong: %+v", cred)
	}
	if len(qoder.ParseCatalog(cred.ModelCatalog)) != 1 {
		t.Fatalf("catalog not decoded: %s", cred.ModelCatalog)
	}
	if _, err := decodeCredential([]byte("not json")); err == nil {
		t.Fatal("invalid credential accepted")
	}
	if _, err := decodeCredential([]byte(`{"type":"qoder","auth_method":"pat"}`)); err == nil {
		t.Fatal("credential without PAT accepted")
	}
}

func TestLoginStartAndConnectValidation(t *testing.T) {
	resetPluginState(t)
	defer resetPluginState(t)
	loginBaseURL.Store("http://127.0.0.1:8317")
	resp := decodeResult[pluginapi.AuthLoginStartResponse](t, mustHandle(t, pluginabi.MethodAuthLoginStart, []byte(`{"provider":"qoder"}`)))
	if resp.Provider != "qoder" || resp.State == "" || resp.URL == "" {
		t.Fatalf("login start response wrong: %+v", resp)
	}
	// The OAuth portal gets the Qoder authorization URL directly: no
	// intermediate plugin login page.
	if !strings.HasPrefix(resp.URL, "https://qoder.com.cn/device/selectAccounts?") || !strings.Contains(resp.URL, "client_id=1c5e33e1-364d-4ce6-b02c-acaa81274a5c") || !strings.Contains(resp.URL, "challenge_method=S256") {
		t.Fatalf("login URL should be the Qoder device URL, got %q", resp.URL)
	}
	loginFlowsMu.Lock()
	flow := loginFlows[resp.State]
	loginFlowsMu.Unlock()
	if flow == nil || flow.ExpiresAt.Before(time.Now()) || flow.Region != "cn" || flow.Provider != "qoder" || flow.Ticket == nil || flow.Method != "oauth" {
		t.Fatalf("login flow not stored: %+v", flow)
	}
	if resp.Metadata["region"] != "cn" || !strings.Contains(resp.URL, "redirect_uri=") {
		t.Fatalf("cn portal metadata/url wrong: %+v", resp)
	}
	if page, _ := resp.Metadata["login_page"].(string); !strings.HasPrefix(page, "http://127.0.0.1:8317/v0/resource/plugins/cpa-qoder/login?state=") {
		t.Fatalf("fallback login page link wrong: %q", page)
	}
	// A flow that has no ticket (manual PAT page) polls as pending without
	// contacting Qoder.
	loginFlowsMu.Lock()
	loginFlows["pending-no-ticket"] = &loginFlow{ExpiresAt: time.Now().UTC().Add(time.Minute)}
	loginFlowsMu.Unlock()
	pollResp := decodeResult[pluginapi.AuthLoginPollResponse](t, mustHandle(t, pluginabi.MethodAuthLoginPoll, []byte(`{"state":"pending-no-ticket"}`)))
	if pollResp.Status != pluginapi.AuthLoginStatusPending {
		t.Fatalf("poll status = %v", pollResp.Status)
	}
	// Unknown state → error status.
	unknown := decodeResult[pluginapi.AuthLoginPollResponse](t, mustHandle(t, pluginabi.MethodAuthLoginPoll, []byte(`{"state":"nope"}`)))
	if unknown.Status != pluginapi.AuthLoginStatusError {
		t.Fatalf("unknown state poll = %v", unknown.Status)
	}

	// Connect with unknown state fails with 400.
	body, _ := json.Marshal(connectRequest{State: "missing", Method: "pat", PAT: "pat-1234567890abcdef"})
	raw, err := handleManagement(mustJSON(t, pluginapi.ManagementRequest{Method: "POST", Path: managementBasePath + connectRoute, Body: body}))
	if err != nil {
		t.Fatal(err)
	}
	mgmtResp := decodeResult[pluginapi.ManagementResponse](t, raw)
	if mgmtResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("connect unknown state status = %d", mgmtResp.StatusCode)
	}
	// Connect with invalid PAT returns 400 and leaves the flow retryable.
	body, _ = json.Marshal(connectRequest{State: resp.State, Method: "pat", PAT: "short"})
	payload := mustJSON(t, pluginapi.ManagementRequest{Method: "POST", Path: managementBasePath + connectRoute, Body: body})
	raw, err = handleManagement(payload)
	if err != nil {
		t.Fatal(err)
	}
	mgmtResp = decodeResult[pluginapi.ManagementResponse](t, raw)
	if mgmtResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(mgmtResp.Body), "PAT") {
		t.Fatalf("connect invalid PAT response: %d %s", mgmtResp.StatusCode, mgmtResp.Body)
	}
	// Unsupported method → 400.
	body, _ = json.Marshal(connectRequest{State: resp.State, Method: "magic"})
	payload = mustJSON(t, pluginapi.ManagementRequest{Method: "POST", Path: managementBasePath + connectRoute, Body: body})
	raw, err = handleManagement(payload)
	if err != nil {
		t.Fatal(err)
	}
	mgmtResp = decodeResult[pluginapi.ManagementResponse](t, raw)
	if mgmtResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsupported connect method status = %d", mgmtResp.StatusCode)
	}
}

func TestLoginStartPortalsAndOAuthRegionFallback(t *testing.T) {
	resetPluginState(t)
	defer resetPluginState(t)

	cn := decodeResult[pluginapi.AuthLoginStartResponse](t, mustHandle(t, pluginabi.MethodAuthLoginStart, []byte(`{"provider":"qoder"}`)))
	global := decodeResult[pluginapi.AuthLoginStartResponse](t, mustHandle(t, pluginabi.MethodAuthLoginStart, []byte(`{"provider":"qoder-ai"}`)))
	if cn.Provider != "qoder" || !strings.HasPrefix(cn.URL, "https://qoder.com.cn/device/selectAccounts?") || cn.Metadata["region"] != "cn" {
		t.Fatalf("cn login start wrong: %+v", cn)
	}
	if global.Provider != "qoder-ai" || !strings.HasPrefix(global.URL, "https://qoder.com/device/selectAccounts?") || global.Metadata["region"] != "global" {
		t.Fatalf("global login start wrong: %+v", global)
	}
	loginFlowsMu.Lock()
	globalFlow := loginFlows[global.State]
	cnFlow := loginFlows[cn.State]
	loginFlowsMu.Unlock()
	if globalFlow == nil || globalFlow.Region != "global" || globalFlow.Provider != "qoder-ai" || globalFlow.Ticket == nil {
		t.Fatalf("global flow wrong: %+v", globalFlow)
	}
	if cnFlow == nil || cnFlow.Region != "cn" || cnFlow.Provider != "qoder" || cnFlow.Ticket == nil {
		t.Fatalf("cn flow wrong: %+v", cnFlow)
	}

	startOAuth := func(state string, region string) connectResponse {
		t.Helper()
		body, _ := json.Marshal(connectRequest{State: state, Method: "oauth", Region: region})
		raw, err := handleManagement(mustJSON(t, pluginapi.ManagementRequest{Method: "POST", Path: managementBasePath + connectRoute, Body: body}))
		if err != nil {
			t.Fatal(err)
		}
		resp := decodeResult[pluginapi.ManagementResponse](t, raw)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("connect oauth status = %d body=%s", resp.StatusCode, resp.Body)
		}
		var out connectResponse
		if err := json.Unmarshal(resp.Body, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// No explicit region: the portal's region from auth.login.start is used.
	globalAuth := startOAuth(global.State, "")
	if globalAuth.Status != "authorization_required" || !strings.HasPrefix(globalAuth.URL, "https://qoder.com/device/selectAccounts?") {
		t.Fatalf("global oauth URL wrong: %+v", globalAuth)
	}
	if strings.Contains(globalAuth.URL, "&amp;") || !strings.Contains(globalAuth.URL, "client_id=e883ade2-e6e3-4d6d-adf7-f92ceff5fdcb") || strings.Contains(globalAuth.URL, "redirect_uri=") {
		t.Fatalf("global oauth params wrong: %s", globalAuth.URL)
	}
	cnAuth := startOAuth(cn.State, "")
	if cnAuth.Status != "authorization_required" || !strings.HasPrefix(cnAuth.URL, "https://qoder.com.cn/device/selectAccounts?") {
		t.Fatalf("cn oauth URL wrong: %+v", cnAuth)
	}
	if !strings.Contains(cnAuth.URL, "client_id=1c5e33e1-364d-4ce6-b02c-acaa81274a5c") || !strings.Contains(cnAuth.URL, "redirect_uri=") {
		t.Fatalf("cn oauth params wrong: %s", cnAuth.URL)
	}
	// The portal already handed out this exact URL from auth.login.start.
	if globalAuth.URL != global.URL || cnAuth.URL != cn.URL {
		t.Fatalf("connect did not reuse portal ticket: %q vs %q / %q vs %q", globalAuth.URL, global.URL, cnAuth.URL, cn.URL)
	}
	// Calling connect again for the same flow is idempotent.
	if again := startOAuth(global.State, ""); again.URL != globalAuth.URL {
		t.Fatalf("connect oauth not idempotent: %q vs %q", again.URL, globalAuth.URL)
	}
	// Asking the panel dialog for the other region replaces the portal ticket.
	if switched := startOAuth(global.State, "cn"); !strings.HasPrefix(switched.URL, "https://qoder.com.cn/device/selectAccounts?") {
		t.Fatalf("region switch did not regenerate ticket: %q", switched.URL)
	}
}

func TestResolveExecutorModelPrefixes(t *testing.T) {
	resetPluginState(t)
	defer resetPluginState(t)
	cnCred := &qoder.Credential{AuthMethod: "pat", Region: "cn", PAT: "pat-1234567890abcdef"}
	globalCred := &qoder.Credential{AuthMethod: "oauth", Region: "global", UID: "u-g", AccessToken: "a", RefreshToken: "r"}

	if got, err := resolveExecutorModel(cnCred, "qoder/Qwen3.8-Max"); err != nil || got != "Qwen3.8-Max" {
		t.Fatalf("cn prefixed = %q, %v", got, err)
	}
	if got, err := resolveExecutorModel(cnCred, "QODER/qwen3.8-max"); err != nil || got != "qwen3.8-max" {
		t.Fatalf("cn prefixed case-insensitive = %q, %v", got, err)
	}
	if _, err := resolveExecutorModel(cnCred, "Qwen3.8-Max"); err == nil || pluginError(err).HTTPStatus != http.StatusBadRequest {
		t.Fatalf("cn unprefixed should fail while prefix enabled: %v", err)
	}
	if _, err := resolveExecutorModel(cnCred, "qoder-ai/qwen3.8-max"); err == nil || !strings.Contains(err.Error(), "qoder-ai/") {
		t.Fatalf("cn credential must reject qoder-ai prefix: %v", err)
	}
	if _, err := resolveExecutorModel(cnCred, "qoder/"); err == nil {
		t.Fatal("empty model after prefix accepted")
	}
	if got, err := resolveExecutorModel(globalCred, "qoder-ai/Qwen3.8-Max"); err != nil || got != "Qwen3.8-Max" {
		t.Fatalf("global prefixed = %q, %v", got, err)
	}
	if _, err := resolveExecutorModel(globalCred, "qoder/qwen3.8-max"); err == nil {
		t.Fatal("global credential accepted cn prefix")
	}
	if _, err := resolveExecutorModel(globalCred, "qwen3.8-max"); err == nil {
		t.Fatal("global credential accepted unprefixed while prefix enabled")
	}

	// Prefixes disabled: raw names accepted, prefixed names still accepted.
	settingsMu.Lock()
	off := false
	pluginSettings.CNModelPrefix = &off
	pluginSettings.IntlModelPrefix = &off
	settingsMu.Unlock()
	if got, err := resolveExecutorModel(cnCred, "Qwen3.8-Max"); err != nil || got != "Qwen3.8-Max" {
		t.Fatalf("cn unprefixed with prefix off = %q, %v", got, err)
	}
	if got, err := resolveExecutorModel(cnCred, "qoder/Qwen3.8-Max"); err != nil || got != "Qwen3.8-Max" {
		t.Fatalf("cn prefixed with prefix off = %q, %v", got, err)
	}
	if got, err := resolveExecutorModel(globalCred, "qmodel_38max"); err != nil || got != "qmodel_38max" {
		t.Fatalf("global unprefixed with prefix off = %q, %v", got, err)
	}
	if _, err := resolveExecutorModel(cnCred, "qoder-ai/qwen3.8-max"); err == nil {
		t.Fatal("cross-region prefix accepted with prefix off")
	}

	// Only the CN prefix disabled: global still requires qoder-ai/.
	settingsMu.Lock()
	pluginSettings.IntlModelPrefix = nil
	settingsMu.Unlock()
	if _, err := resolveExecutorModel(globalCred, "qwen3.8-max"); err == nil {
		t.Fatal("global accepted unprefixed with intl prefix default on")
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParsePATInput(t *testing.T) {
	cases := []struct {
		raw, cred, hint string
		wantPAT         string
		wantRegion      string
		wantErr         bool
	}{
		{"pat-1234567890abcdef", "", "", "pat-1234567890abcdef", "cn", false},
		{"global:pat-1234567890abcdef", "", "cn", "pat-1234567890abcdef", "global", false},
		{"intl:pat-1234567890abcdef", "", "", "pat-1234567890abcdef", "global", false},
		{"cn:pat-1234567890abcdef", "", "global", "pat-1234567890abcdef", "cn", false},
		{"", `{"pat":"pat-json-12345678","region":"global"}`, "", "pat-json-12345678", "global", false},
		{"", `{"api_key":"pat-key-12345678"}`, "cn", "pat-key-12345678", "cn", false},
		{"", `{"pat":"pat-hint-12345678"}`, "global", "pat-hint-12345678", "global", false},
		{"", "", "", "", "", true},
		{"short", "", "", "", "", true},
		{"", `{"pat":123}`, "", "", "", true},
		{"", `{bad json`, "", "", "", true},
	}
	for _, tc := range cases {
		pat, region, err := parsePATInput(tc.raw, tc.cred, tc.hint)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parsePATInput(%q,%q,%q) expected error", tc.raw, tc.cred, tc.hint)
			}
			continue
		}
		if err != nil {
			t.Fatalf("parsePATInput(%q,%q,%q): %v", tc.raw, tc.cred, tc.hint, err)
		}
		if pat != tc.wantPAT || region.Name != tc.wantRegion {
			t.Fatalf("parsePATInput(%q) = %q/%q, want %q/%q", tc.raw, pat, region.Name, tc.wantPAT, tc.wantRegion)
		}
	}
}

func TestPanelViewWithMockHost(t *testing.T) {
	resetPluginState(t)
	defer resetPluginState(t)
	dir := t.TempDir()
	hostAuthDir.Store(dir)
	oldNow := panelNow
	panelNow = func() time.Time { return time.Date(2026, 12, 26, 10, 0, 0, 0, time.Local) }
	t.Cleanup(func() { panelNow = oldNow })

	patCred := `{"type":"qoder","auth_method":"pat","region":"cn","uid":"u-cn","nickname":"国内号","pat":"pat-1234567890abcdef","expires_at":""}`
	oauthCred := `{"type":"qoder","auth_method":"oauth","region":"global","uid":"u-gl","nickname":"国际号","access_token":"a","refresh_token":"r","expires_at":"2030-01-01T00:00:00Z","qoder_model_catalog":[{"key":"auto","name":"Auto","credits":"1x"},{"key":"qwen3.5-plus","name":"Qwen3.5 Plus","credits":"0.5x"}]}`
	files := []pluginapi.HostAuthFileEntry{
		{AuthIndex: "idx-1", Name: "qoder-pat-cn.json", Provider: "qoder", Type: "qoder", Disabled: true},
		{AuthIndex: "idx-2", Name: "qoder-oauth-gl.json", Provider: "qoder", Type: "qoder", Disabled: true},
		{AuthIndex: "idx-3", Name: "kiro.json", Provider: "kiro", Type: "kiro"},
	}
	fakeHost(t, func(method string, request []byte) ([]byte, error) {
		switch method {
		case pluginabi.MethodHostAuthList:
			return hostOK(t, map[string]any{"files": files}), nil
		case pluginabi.MethodHostAuthGet:
			var req pluginapi.HostAuthGetRequest
			_ = json.Unmarshal(request, &req)
			payload := patCred
			if req.AuthIndex == "idx-2" {
				payload = oauthCred
			}
			return hostOK(t, map[string]any{"auth_index": req.AuthIndex, "name": "x.json", "json": json.RawMessage(payload)}), nil
		}
		return nil, errors.New("unexpected host call: " + method)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	view := buildPanelView(ctx, "", false)
	if view.Error != "" {
		t.Fatalf("view error: %s", view.Error)
	}
	if view.Totals.Accounts != 2 || view.Totals.Disabled != 2 || view.Totals.Online != 0 || view.Totals.CN != 1 || view.Totals.Global != 1 {
		t.Fatalf("totals wrong: %+v", view.Totals)
	}
	if len(view.Accounts) != 2 {
		t.Fatalf("accounts = %d", len(view.Accounts))
	}
	for _, account := range view.Accounts {
		if account.StatusKey != "disabled" || account.Status != "已禁用" {
			t.Fatalf("disabled account status wrong: %+v", account)
		}
		if account.Checkin == nil {
			t.Fatalf("disabled account missing checkin placeholder")
		}
	}
	if len(view.Models) != 2 || view.Models[0].Accounts != 1 {
		t.Fatalf("model aggregation wrong: %+v", view.Models)
	}
	if view.Models[0].ID != "Auto" || len(view.Models[0].CallNames) != 1 || view.Models[0].CallNames[0] != "qoder-ai/Auto" {
		t.Fatalf("model call names wrong: %+v", view.Models[0])
	}
	if !view.Config.CNModelPrefix || !view.Config.IntlModelPrefix {
		t.Fatalf("prefix config flags wrong: %+v", view.Config)
	}
	if !strings.Contains(strings.Join(view.Config.CheckinConfig, "\n"), "cn_model_prefix: true") {
		t.Fatalf("config snippet missing prefix flags: %v", view.Config.CheckinConfig)
	}
	if view.Schedule.Enabled != true || view.Schedule.NextRun == "" || view.Schedule.Time != "09:00" {
		t.Fatalf("schedule wrong: %+v", view.Schedule)
	}
	if view.Config.PluginID != pluginID || len(view.Config.CheckinConfig) == 0 {
		t.Fatalf("config block wrong: %+v", view.Config)
	}
}

func TestPanelViewAPIAndCheckinValidation(t *testing.T) {
	resetPluginState(t)
	defer resetPluginState(t)
	hostAuthDir.Store(t.TempDir())
	fakeHost(t, func(method string, request []byte) ([]byte, error) {
		if method == pluginabi.MethodHostAuthList {
			return hostOK(t, map[string]any{"files": []pluginapi.HostAuthFileEntry{}}), nil
		}
		return nil, errors.New("unexpected host call: " + method)
	})
	raw := mustHandle(t, pluginabi.MethodManagementHandle, mustJSON(t, pluginapi.ManagementRequest{Method: "GET", Path: managementBasePath + panelViewRoute}))
	view := decodeManagementBody[panelView](t, raw)
	if view.Totals.Accounts != 0 || view.GeneratedAt == "" {
		t.Fatalf("empty view wrong: %+v", view)
	}
	raw = mustHandle(t, pluginabi.MethodManagementHandle, mustJSON(t, pluginapi.ManagementRequest{Method: "POST", Path: managementBasePath + panelCheckinRoute, Body: []byte(`{"all":true}`)}))
	checkin := decodeManagementBody[map[string]any](t, raw)
	if results, ok := checkin["results"].([]any); !ok || len(results) != 0 {
		t.Fatalf("empty all checkin wrong: %v", checkin)
	}
	raw = mustHandle(t, pluginabi.MethodManagementHandle, mustJSON(t, pluginapi.ManagementRequest{Method: "POST", Path: managementBasePath + panelCheckinRoute, Body: []byte(`{"auth_index":"nope"}`)}))
	resp := decodeResult[pluginapi.ManagementResponse](t, raw)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown account checkin status = %d", resp.StatusCode)
	}
	raw = mustHandle(t, pluginabi.MethodManagementHandle, mustJSON(t, pluginapi.ManagementRequest{Method: "GET", Path: managementBasePath + panelCheckinRoute}))
	resp = decodeResult[pluginapi.ManagementResponse](t, raw)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET checkin status = %d", resp.StatusCode)
	}
}

func TestPanelShellsAndCSP(t *testing.T) {
	resetPluginState(t)
	raw := mustHandle(t, pluginabi.MethodManagementHandle, mustJSON(t, pluginapi.ManagementRequest{Method: "GET", Path: resourceBasePath + usageResourcePath}))
	resp := decodeResult[pluginapi.ManagementResponse](t, raw)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("panel shell status = %d", resp.StatusCode)
	}
	body := string(resp.Body)
	for _, want := range []string{"Qoder 控制面板", "概览与凭证", "今日签到", "添加 Qoder 凭证", "data:image/png;base64,", "qoder-auth-url", "get-auth-status"} {
		if !strings.Contains(body, want) {
			t.Fatalf("panel shell missing %q", want)
		}
	}
	if body != string(panelShell.Body) {
		t.Fatal("panel shell bytes unstable")
	}
	// Primary actions live in the toolbar row rather than the top-right corner,
	// where browser extensions or host overlays can cover them.
	headerEnd := strings.Index(body, "</header>")
	if headerEnd < 0 {
		t.Fatal("panel shell has no header")
	}
	for _, id := range []string{`id="btnRefreshAll"`, `id="btnAdd"`, `id="btnCheckinAll"`} {
		if pos := strings.Index(body, id); pos < 0 || pos < headerEnd {
			t.Fatalf("action %s must be below the header (pos=%d, headerEnd=%d)", id, pos, headerEnd)
		}
	}
	if strings.Index(body, `id="autoPill"`) > headerEnd {
		t.Fatal("auto check-in pill should stay in the header")
	}
	csp := resp.Headers.Get("Content-Security-Policy")
	if !strings.Contains(csp, "sha256-") || !strings.Contains(csp, "connect-src 'self'") || !strings.Contains(csp, "frame-ancestors 'self'") {
		t.Fatalf("panel CSP wrong: %q", csp)
	}
	loginRaw := mustHandle(t, pluginabi.MethodManagementHandle, mustJSON(t, pluginapi.ManagementRequest{Method: "GET", Path: resourceBasePath + loginResourcePath}))
	loginResp := decodeResult[pluginapi.ManagementResponse](t, loginRaw)
	if loginResp.StatusCode != http.StatusOK || !strings.Contains(string(loginResp.Body), "Qoder 账号登录") {
		t.Fatalf("login shell wrong: %d", loginResp.StatusCode)
	}
	notFound := mustHandle(t, pluginabi.MethodManagementHandle, mustJSON(t, pluginapi.ManagementRequest{Method: "GET", Path: managementBasePath + "/plugins/qoder/none"}))
	nf := decodeResult[pluginapi.ManagementResponse](t, notFound)
	if nf.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown route status = %d", nf.StatusCode)
	}
}

func TestCheckinStateScheduleAndCompose(t *testing.T) {
	resetPluginState(t)
	defer resetPluginState(t)
	hostAuthDir.Store(t.TempDir())
	oldNow := panelNow
	panelNow = func() time.Time { return time.Date(2026, 12, 26, 10, 30, 0, 0, time.Local) }
	t.Cleanup(func() { panelNow = oldNow })

	recordAccountCheckin("a.json", &qoder.CheckinResult{OK: true, Claimed: 1, Message: "签到成功"}, nil, false)
	st := accountStateFor("a.json")
	if st == nil || st.Date != "2026-12-26" || st.Status != "checked" || !st.OK {
		t.Fatalf("recorded state wrong: %+v", st)
	}
	composed := composeCheckin("a.json", nil, "probe failed", time.Time{})
	if composed == nil || composed.Status != "checked" {
		t.Fatalf("composeCheckin should keep recorded success: %+v", composed)
	}
	if fromState := checkinFromState("a.json"); fromState.Status != "checked" || fromState.Claimed != 1 {
		t.Fatalf("checkinFromState wrong: %+v", fromState)
	}
	// Next day the stored state expires.
	panelNow = func() time.Time { return time.Date(2026, 12, 27, 10, 30, 0, 0, time.Local) }
	if stale := composeCheckin("a.json", nil, "", time.Time{}); stale.Status != "unknown" {
		t.Fatalf("stale state reused: %+v", stale)
	}
	// Probe with claimable wins over unknown state.
	probe := &qoder.CheckinResult{Claimable: 2, Message: "可领取 2 项"}
	if got := composeCheckin("b.json", probe, "", time.Now()); got.Status != "claimable" || got.Claimable != 2 {
		t.Fatalf("claimable probe wrong: %+v", got)
	}
	if got := composeCheckin("c.json", &qoder.CheckinResult{Claimed: 1, Already: true}, "", time.Now()); got.Status != "checked" {
		t.Fatalf("already probe wrong: %+v", got)
	}
	if got := composeCheckin("d.json", &qoder.CheckinResult{Info: true, Message: "暂无"}, "", time.Now()); got.Status != "none" {
		t.Fatalf("info probe wrong: %+v", got)
	}

	// Schedule: at 10:30 with 09:00 schedule, next run is tomorrow 09:00.
	panelNow = func() time.Time { return time.Date(2026, 12, 26, 10, 30, 0, 0, time.Local) }
	sched := buildPanelSchedule(&panelStateFile{})
	if sched.NextRunText != "12-27 09:00" {
		t.Fatalf("next run = %q", sched.NextRunText)
	}
	panelNow = func() time.Time { return time.Date(2026, 12, 26, 8, 0, 0, 0, time.Local) }
	if sched := buildPanelSchedule(&panelStateFile{}); sched.NextRunText != "12-26 09:00" {
		t.Fatalf("same-day next run = %q", sched.NextRunText)
	}
	panelNow = func() time.Time { return time.Date(2026, 12, 26, 10, 30, 0, 0, time.Local) }
	settingsMu.Lock()
	off := false
	pluginSettings.AutoCheckin = &off
	settingsMu.Unlock()
	if sched := buildPanelSchedule(&panelStateFile{}); sched.Enabled || sched.NextRun != "" {
		t.Fatalf("disabled schedule wrong: %+v", sched)
	}
}

func TestQuotaFromAccount(t *testing.T) {
	account := panelAccount{UserTag: "Pro", Plan: "PLAN_TIER_PRO", Quota: &panelQuota{
		Total: 100, Used: 25, Remaining: 75, ExpiresAtMs: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC).UnixMilli(),
	}}
	resp := quotaFromAccount(account)
	if resp.Subscription == nil || resp.Subscription.Plan != "Pro" || resp.Subscription.TierID != "PLAN_TIER_PRO" {
		t.Fatalf("subscription wrong: %+v", resp.Subscription)
	}
	if len(resp.Groups) != 1 || len(resp.Groups[0].Buckets) != 1 {
		t.Fatalf("groups wrong: %+v", resp.Groups)
	}
	bucket := resp.Groups[0].Buckets[0]
	if bucket.RemainingFraction != 0.75 || bucket.Description != "25 / 100" || bucket.ResetTime == "" {
		t.Fatalf("bucket wrong: %+v", bucket)
	}
	if len(resp.Summary) != 3 {
		t.Fatalf("summary = %+v", resp.Summary)
	}
	empty := quotaFromAccount(panelAccount{})
	if empty.Subscription != nil || len(empty.Groups) != 0 {
		t.Fatalf("empty quota should be bare: %+v", empty)
	}
	if raw, err := handleQuotaDescribe(); err != nil || !strings.Contains(string(raw), `"supported_providers":["qoder"]`) {
		t.Fatalf("quota describe wrong: %s %v", raw, err)
	}
}

func TestPluginErrorMappingAndTokenCount(t *testing.T) {
	busy := &qauth.BusyError{Status: 403, Code: qauth.QoderBusyCode, Message: "busy", Retry: 7 * time.Second}
	mapped := pluginError(busy)
	if mapped.HTTPStatus != 429 || mapped.RetryAfterSeconds != 7 || !mapped.Retryable {
		t.Fatalf("busy mapping wrong: %+v", mapped)
	}
	upstream := &qauth.UpstreamError{Status: 503, Body: "down"}
	if m := pluginError(upstream); m.HTTPStatus != 503 || !m.Retryable {
		t.Fatalf("upstream mapping wrong: %+v", m)
	}
	if m := pluginError(pluginStatusError{status: 400, message: "bad"}); m.HTTPStatus != 400 || m.Retryable {
		t.Fatalf("status error mapping wrong: %+v", m)
	}
	if m := pluginError(context.DeadlineExceeded); m.HTTPStatus != http.StatusGatewayTimeout {
		t.Fatalf("deadline mapping wrong: %+v", m)
	}
	if n := estimateInputTokens([]byte(`{"model":"m","messages":[{"role":"user","content":"你好，帮我查一下上海今天的天气"}]}`)); n <= 0 {
		t.Fatalf("token estimate = %d", n)
	}
	if n := estimateInputTokens(nil); n != 0 {
		t.Fatalf("empty token estimate = %d", n)
	}
}

func TestExecutorRejectsBadCredential(t *testing.T) {
	resetPluginState(t)
	payload := mustJSON(t, pluginapi.ExecutorRequest{AuthID: "a", AuthProvider: "qoder", StorageJSON: []byte(`{}`), Model: "auto", Payload: []byte(`{"messages":[{"role":"user","content":"hi"}]}`)})
	raw, err := handleMethod(pluginabi.MethodExecutorExecute, payload)
	if err == nil {
		t.Fatalf("expected error, got %s", raw)
	}
	if m := pluginError(err); m.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", m.HTTPStatus)
	}
}

func TestConcurrentPanelCacheAccess(t *testing.T) {
	hostAuthDir.Store(t.TempDir())
	key := "a.json|uid|x"
	entry := panelCacheEntryFor(key)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = panelCacheEntryFor(key)
			_ = entry
		}()
	}
	wg.Wait()
	invalidatePanelCache("a.json")
	if got := panelCacheEntryFor(key); got == nil {
		t.Fatal("cache entry lost after invalidation")
	}
}

func TestModelsForAuthUsesFriendlyIDs(t *testing.T) {
	resetPluginState(t)
	cred := &qoder.Credential{
		Type: "qoder", AuthMethod: "pat", Region: "cn", UID: "u-models", PAT: "pat-1234567890abcdef",
		ModelCatalog: qoder.EncodeCatalog([]qoder.ModelEntry{
			{Key: "qmodel_38max", Name: "Qwen3.8-Max", Credits: "2x"},
			{Key: "jmodel", Name: "Step 5", Credits: "1x"},
			{Key: "bare_key"},
		}),
	}
	if err := qoder.NormalizeCredential(cred); err != nil {
		t.Fatal(err)
	}
	raw, err := handleMethod(pluginabi.MethodModelForAuth, mustJSON(t, pluginapi.AuthModelRequest{
		AuthID: "a.json", StorageJSON: credentialStorage(cred), Attributes: map[string]string{"path": "a.json"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	resp := decodeResult[pluginapi.ModelResponse](t, raw)
	if len(resp.Models) != 3 {
		t.Fatalf("models = %+v", resp.Models)
	}
	if resp.Models[0].ID != "qoder/Qwen3.8-Max" || resp.Models[0].DisplayName != "Qwen3.8-Max" || resp.Models[0].OwnedBy != "qoder" || resp.Models[0].Name != "Qwen3.8-Max" {
		t.Fatalf("first model wrong: %+v", resp.Models[0])
	}
	if resp.Models[1].ID != "qoder/Step-5" || resp.Models[1].DisplayName != "Step 5" {
		t.Fatalf("second model wrong: %+v", resp.Models[1])
	}
	if resp.Models[2].ID != "qoder/bare_key" || resp.Models[2].DisplayName != "bare_key" {
		t.Fatalf("fallback model wrong: %+v", resp.Models[2])
	}
	if resp.AuthUpdate.Provider != "" {
		t.Fatalf("cached catalog must not send AuthUpdate: %+v", resp.AuthUpdate)
	}

	// Global credentials expose the qoder-ai/ prefix.
	globalCred := &qoder.Credential{
		Type: "qoder", AuthMethod: "oauth", Region: "global", UID: "u-g", AccessToken: "acc", RefreshToken: "ref",
		ModelCatalog: qoder.EncodeCatalog([]qoder.ModelEntry{{Key: "qmodel_38max", Name: "Qwen3.8-Max", Credits: "2x"}}),
	}
	if err := qoder.NormalizeCredential(globalCred); err != nil {
		t.Fatal(err)
	}
	raw, err = handleMethod(pluginabi.MethodModelForAuth, mustJSON(t, pluginapi.AuthModelRequest{
		AuthID: "g.json", StorageJSON: credentialStorage(globalCred), Attributes: map[string]string{"path": "g.json"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	globalResp := decodeResult[pluginapi.ModelResponse](t, raw)
	if len(globalResp.Models) != 1 || globalResp.Models[0].ID != "qoder-ai/Qwen3.8-Max" || globalResp.Models[0].DisplayName != "Qwen3.8-Max" {
		t.Fatalf("global prefixed models wrong: %+v", globalResp.Models)
	}

	// Disabling a prefix exposes raw friendly IDs for that region.
	settingsMu.Lock()
	off := false
	pluginSettings.CNModelPrefix = &off
	pluginSettings.IntlModelPrefix = &off
	settingsMu.Unlock()
	raw, err = handleMethod(pluginabi.MethodModelForAuth, mustJSON(t, pluginapi.AuthModelRequest{
		AuthID: "a.json", StorageJSON: credentialStorage(cred), Attributes: map[string]string{"path": "a.json"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	unprefixed := decodeResult[pluginapi.ModelResponse](t, raw)
	if unprefixed.Models[0].ID != "Qwen3.8-Max" || unprefixed.Models[1].ID != "Step-5" {
		t.Fatalf("unprefixed models wrong: %+v", unprefixed.Models)
	}
	raw, err = handleMethod(pluginabi.MethodModelForAuth, mustJSON(t, pluginapi.AuthModelRequest{
		AuthID: "g.json", StorageJSON: credentialStorage(globalCred), Attributes: map[string]string{"path": "g.json"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	globalUnprefixed := decodeResult[pluginapi.ModelResponse](t, raw)
	if globalUnprefixed.Models[0].ID != "Qwen3.8-Max" {
		t.Fatalf("global unprefixed models wrong: %+v", globalUnprefixed.Models)
	}
}
