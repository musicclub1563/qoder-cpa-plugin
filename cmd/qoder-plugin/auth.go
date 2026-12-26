package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qoder"
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

const (
	refreshIntervalKey     = "refresh_interval_seconds"
	refreshIntervalSeconds = 3600
	modelListTimeout       = 25 * time.Second
	loginFlowLifetime      = 10 * time.Minute
)

type loginFlow struct {
	ExpiresAt time.Time
	Region    string
	Provider  string // "qoder" (CN) or "qoder-ai" (international)
	Method    string // "oauth" | "pat"
	Ticket    *qauth.DeviceFlowTicket
	Completed *qoder.Credential
	Message   string
	Attempts  int
	Used      bool
	Polling   bool
}

// authProviderRegion maps a login provider identifier to its Qoder region.
// "qoder" is the domestic portal, "qoder-ai" the international one; legacy or
// empty values default to the domestic portal.
func authProviderRegion(provider string) (region, identifier string) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "qoder-ai", "qoder-intl", "qoder-international", "qoder-global":
		return "global", "qoder-ai"
	default:
		return "cn", "qoder"
	}
}

var credentialLocks sync.Map

func credentialLock(key string) *sync.Mutex {
	actual, _ := credentialLocks.LoadOrStore(key, &sync.Mutex{})
	return actual.(*sync.Mutex)
}

// loginPageLink is the plugin's own sign-in page for one flow. The OAuth
// portals return the Qoder authorization URL directly; this page remains as a
// manual fallback (and for PAT import) and is exposed through the resource
// route /v0/resource/plugins/<id>/login.
func loginPageLink(state, region string) string {
	path := resourceBasePath + loginResourcePath + "?state=" + url.QueryEscape(state) + "&region=" + url.QueryEscape(qoder.NormalizeRegion(region))
	if base := currentLoginBaseURL(); base != "" {
		return base + path
	}
	return path
}

// --- Credential decoding / normalization ---

func decodeCredential(raw []byte) (*qoder.Credential, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed[0] != '{' {
		return nil, errors.New("credential JSON is empty")
	}
	var cred qoder.Credential
	if err := json.Unmarshal(raw, &cred); err != nil {
		return nil, err
	}
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(raw, &shape); err != nil {
		return nil, err
	}
	decodeString := func(dst *string, keys ...string) {
		if strings.TrimSpace(*dst) != "" {
			return
		}
		for _, key := range keys {
			if value, ok := shape[key]; ok {
				var s string
				if json.Unmarshal(value, &s) == nil && strings.TrimSpace(s) != "" {
					*dst = s
					return
				}
			}
		}
	}
	decodeString(&cred.AuthMethod, "auth_method", "authMethod", "method")
	decodeString(&cred.Region, "region", "realm")
	decodeString(&cred.UID, "uid", "user_id", "userId")
	decodeString(&cred.Nickname, "nickname", "name")
	decodeString(&cred.Email, "email")
	decodeString(&cred.Plan, "plan")
	decodeString(&cred.AccessToken, "access_token", "accessToken", "token")
	decodeString(&cred.RefreshToken, "refresh_token", "refreshToken")
	decodeString(&cred.PAT, "pat", "personal_token", "api_key", "apiKey")
	decodeString(&cred.ExpiresAt, "expires_at", "expiresAt")
	decodeString(&cred.ProxyURL, "proxy_url", "proxyUrl")
	decodeString(&cred.Note, "note")
	if value, ok := shape["priority"]; ok && cred.Priority == 0 {
		_ = json.Unmarshal(value, &cred.Priority)
	}
	if value, ok := shape["weight"]; ok && cred.Weight == 0 {
		_ = json.Unmarshal(value, &cred.Weight)
	}
	if value, ok := shape["disabled"]; ok {
		_ = json.Unmarshal(value, &cred.Disabled)
	}
	if len(cred.ModelCatalog) == 0 {
		if value, ok := shape[modelCatalogKey]; ok && len(value) > 0 && string(value) != "null" {
			cred.ModelCatalog = append(json.RawMessage(nil), value...)
		}
	}
	cred.Extra = make(map[string]json.RawMessage, len(shape))
	for k, v := range shape {
		cred.Extra[k] = append(json.RawMessage(nil), v...)
	}
	if err := qoder.NormalizeCredential(&cred); err != nil {
		return nil, err
	}
	if cred.AuthMethod == "pat" && strings.TrimSpace(cred.UID) == "" {
		return nil, errors.New("Qoder PAT uid derivation failed")
	}
	return &cred, nil
}

func looksLikeQoderCredential(raw []byte) bool {
	var shape map[string]json.RawMessage
	if json.Unmarshal(raw, &shape) != nil {
		return false
	}
	if t, ok := shape["type"]; ok {
		var s string
		if json.Unmarshal(t, &s) == nil && strings.EqualFold(strings.TrimSpace(s), providerName) {
			return true
		}
	}
	if _, ok := shape[modelCatalogKey]; ok {
		return true
	}
	if _, ok := shape["pat"]; ok {
		if _, hasMethod := shape["auth_method"]; hasMethod {
			return true
		}
	}
	if _, hasAuth := shape["auth_method"]; hasAuth {
		if _, hasRegion := shape["region"]; hasRegion {
			if _, hasRefresh := shape["refresh_token"]; hasRefresh {
				return true
			}
		}
	}
	return false
}

func isQoderProviderLabel(value string) bool {
	normalized := strings.ToLower(strings.TrimSpace(value))
	switch normalized {
	case "", providerName, "qoder-cn", "qoder-intl", "qoder-global", "qoderwork", "qoder-work":
		return true
	}
	return strings.HasPrefix(normalized, "qoder") || strings.HasPrefix(normalized, "cpa-qoder")
}

func applyHostOwnedSettings(cred *qoder.Credential, metadata map[string]any, attributes map[string]string) {
	if cred == nil {
		return
	}
	cred.HostMetadata = cloneAnyMap(metadata)
	cred.HostAttributes = cloneStringMap(attributes)
	if metadata != nil {
		if v, ok := metadata["priority"]; ok {
			if n := intValue(v, cred.Priority); n != 0 {
				cred.Priority = n
			}
		}
		if v, ok := metadata["weight"]; ok {
			if n := intValue(v, cred.Weight); n != 0 {
				cred.Weight = n
			}
		}
		if v, ok := metadata["note"].(string); ok && strings.TrimSpace(v) != "" {
			cred.Note = strings.TrimSpace(v)
		}
		if v, ok := metadata["disabled"].(bool); ok {
			cred.Disabled = v
		}
		if v, ok := metadata["proxy_url"].(string); ok && strings.TrimSpace(v) != "" {
			cred.ProxyURL = strings.TrimSpace(v)
		}
		if v, ok := metadata["email"].(string); ok && cred.Email == "" && qoder.LooksLikeEmail(v) {
			cred.Email = strings.TrimSpace(v)
		}
		if v, ok := metadata["nickname"].(string); ok && cred.Nickname == "" && strings.TrimSpace(v) != "" {
			cred.Nickname = strings.TrimSpace(v)
		}
		if v, ok := metadata["plan"].(string); ok && cred.Plan == "" && strings.TrimSpace(v) != "" {
			cred.Plan = strings.TrimSpace(v)
		}
	}
	if attributes != nil {
		if v := strings.TrimSpace(attributes[coreauth.AttributeWeight]); v != "" && cred.Weight == 0 {
			cred.Weight = intValue(v, 0)
		}
		if v := strings.TrimSpace(attributes["priority"]); v != "" && cred.Priority == 0 {
			cred.Priority = intValue(v, 0)
		}
	}
}

func cloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func cloneStringMap(src map[string]string) map[string]string {
	if src == nil {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func intValue(value any, fallback int) int {
	switch v := value.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	case string:
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(v), "%d", &n); err == nil {
			return n
		}
	}
	return fallback
}

// --- AuthData construction ---

var credentialCanonicalKeys = map[string]struct{}{
	"type": {}, "auth_method": {}, "authMethod": {}, "method": {}, "region": {}, "realm": {},
	"uid": {}, "user_id": {}, "userId": {}, "nickname": {}, "name": {}, "email": {}, "plan": {},
	"pat": {}, "personal_token": {}, "api_key": {}, "apiKey": {},
	"access_token": {}, "accessToken": {}, "token": {},
	"refresh_token": {}, "refreshToken": {},
	"expires_at": {}, "expiresAt": {}, "proxy_url": {}, "proxyUrl": {},
	"note": {}, "priority": {}, "weight": {}, "disabled": {}, "auth_kind": {},
	modelCatalogKey: {},
}

func credentialStorage(cred *qoder.Credential) []byte {
	storage := make(map[string]any)
	for key, raw := range cred.Extra {
		if _, canonical := credentialCanonicalKeys[key]; canonical {
			continue
		}
		var value any
		if json.Unmarshal(raw, &value) == nil {
			storage[key] = value
		}
	}
	for key, value := range cred.HostMetadata {
		if key == modelCatalogKey {
			continue
		}
		storage[key] = value
	}
	storage["type"] = providerName
	storage["auth_method"] = cred.AuthMethod
	storage["region"] = cred.Region
	storage["uid"] = cred.UID
	storage["nickname"] = cred.Nickname
	storage["email"] = cred.Email
	storage["plan"] = cred.Plan
	storage["pat"] = cred.PAT
	storage["access_token"] = cred.AccessToken
	storage["refresh_token"] = cred.RefreshToken
	storage["expires_at"] = cred.ExpiresAt
	storage["proxy_url"] = cred.ProxyURL
	storage["note"] = cred.Note
	storage["auth_kind"] = coreauth.AuthKindOAuth
	if cred.Priority != 0 {
		storage["priority"] = cred.Priority
	}
	if cred.Weight != 0 {
		storage["weight"] = cred.Weight
	}
	if cred.Disabled {
		storage["disabled"] = true
	}
	if len(cred.ModelCatalog) > 0 {
		storage[modelCatalogKey] = json.RawMessage(cred.ModelCatalog)
	}
	raw, _ := json.Marshal(storage)
	return raw
}

func setCredentialKeys(metadata map[string]any, cred *qoder.Credential) {
	for _, field := range []struct {
		value        string
		camel, snake string
	}{
		{cred.AccessToken, "accessToken", "access_token"},
		{cred.RefreshToken, "refreshToken", "refresh_token"},
		{cred.PAT, "pat", "pat"},
		{cred.ExpiresAt, "expiresAt", "expires_at"},
		{cred.AuthMethod, "authMethod", "auth_method"},
		{cred.Region, "region", "region"},
		{cred.UID, "uid", "uid"},
		{cred.Nickname, "nickname", "nickname"},
		{cred.Email, "email", "email"},
		{cred.Plan, "plan", "plan"},
	} {
		metadata[field.camel] = field.value
		metadata[field.snake] = field.value
	}
}

func credentialMetadata(cred *qoder.Credential) map[string]any {
	metadata := cloneAnyMap(cred.HostMetadata)
	if metadata == nil {
		metadata = make(map[string]any)
	}
	delete(metadata, modelCatalogKey)
	for key, raw := range cred.Extra {
		if _, exists := metadata[key]; exists {
			continue
		}
		var value any
		if json.Unmarshal(raw, &value) == nil {
			metadata[key] = value
		}
	}
	metadata["type"] = providerName
	metadata["auth_kind"] = coreauth.AuthKindOAuth
	setCredentialKeys(metadata, cred)
	if label := qoder.IdentityLabel(cred); label != "" {
		metadata["email"] = label
		metadata["display_name"] = label
	}
	if strings.TrimSpace(cred.UID) != "" {
		metadata["identity"] = cred.UID
	}
	if cred.AuthMethod == "oauth" {
		if _, set := metadata[refreshIntervalKey]; !set {
			metadata[refreshIntervalKey] = refreshIntervalSeconds
		}
	}
	if cred.Priority != 0 {
		metadata["priority"] = cred.Priority
	}
	if cred.Weight != 0 {
		metadata["weight"] = cred.Weight
	}
	if cred.Note != "" {
		metadata["note"] = cred.Note
	}
	if cred.Disabled {
		metadata["disabled"] = true
	}
	if cred.ProxyURL != "" {
		metadata["proxy_url"] = cred.ProxyURL
	}
	return metadata
}

func credentialAttributes(cred *qoder.Credential) map[string]string {
	attrs := cloneStringMap(cred.HostAttributes)
	if attrs == nil {
		attrs = make(map[string]string)
	}
	attrs["auth_method"] = cred.AuthMethod
	attrs["region"] = cred.Region
	attrs[coreauth.AttributeAuthKind] = coreauth.AuthKindOAuth
	if label := qoder.IdentityLabel(cred); label != "" {
		attrs["email"] = label
	}
	if strings.TrimSpace(cred.UID) != "" {
		attrs["uid"] = cred.UID
		attrs["identity"] = cred.UID
	}
	if cred.Priority != 0 {
		attrs["priority"] = fmt.Sprintf("%d", cred.Priority)
	}
	if cred.Weight != 0 {
		attrs[coreauth.AttributeWeight] = fmt.Sprintf("%d", cred.Weight)
	}
	return attrs
}

func authData(cred *qoder.Credential, fileName string) pluginapi.AuthData {
	if fileName == "" {
		fileName = qoder.FileName(cred)
	}
	fileName = filepath.Base(fileName)
	label := qoder.DisplayName(cred)
	next := time.Time{}
	if cred.AuthMethod == "oauth" {
		if expiresAt := qoder.ExpiresAtTime(cred); !expiresAt.IsZero() {
			next = expiresAt.Add(-10 * time.Minute)
			if next.Before(time.Now().UTC().Add(time.Minute)) {
				next = time.Now().UTC().Add(time.Minute)
			}
		}
	}
	return pluginapi.AuthData{
		Provider:         providerName,
		ID:               fileName,
		FileName:         fileName,
		Label:            label,
		ProxyURL:         strings.TrimSpace(cred.ProxyURL),
		StorageJSON:      credentialStorage(cred),
		Metadata:         credentialMetadata(cred),
		Attributes:       credentialAttributes(cred),
		Disabled:         cred.Disabled,
		NextRefreshAfter: next,
	}
}

// authDataForHostUpdate keeps the credential's existing file identity on host
// update paths.
func authDataForHostUpdate(cred *qoder.Credential, attributes map[string]string, authID string) pluginapi.AuthData {
	name := resolveAuthFileName(attributes, authID)
	data := authData(cred, name)
	if attributes != nil {
		if path := strings.TrimSpace(attributes[coreauth.AttributePath]); path != "" {
			if data.Attributes == nil {
				data.Attributes = make(map[string]string)
			}
			data.Attributes[coreauth.AttributePath] = path
			source := strings.TrimSpace(attributes[coreauth.AttributeSource])
			if source == "" {
				source = path
			}
			data.Attributes[coreauth.AttributeSource] = source
			backend := strings.TrimSpace(attributes[coreauth.AttributeSourceBackend])
			if backend == "" {
				backend = coreauth.AuthSourceFile
			}
			data.Attributes[coreauth.AttributeSourceBackend] = backend
		}
	}
	return data
}

func resolveAuthFileName(attributes map[string]string, authID string) string {
	name := ""
	if attributes != nil {
		name = strings.TrimSpace(attributes[coreauth.AttributePath])
	}
	if name == "" {
		name = strings.TrimSpace(authID)
	}
	if name == "" {
		return ""
	}
	name = filepath.Base(name)
	if name == "." || name == ".." || name == string(filepath.Separator) {
		return ""
	}
	return name
}

// --- AuthParse ---

func handleParseAuth(raw []byte) ([]byte, error) {
	var req pluginapi.AuthParseRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	noteHostConfig(req.Host)
	if req.Provider != "" && !isQoderProviderLabel(req.Provider) {
		return okEnvelope(pluginapi.AuthParseResponse{Handled: false})
	}
	if !strings.Contains(strings.ToLower(req.FileName), "qoder") && !looksLikeQoderCredential(req.RawJSON) {
		return okEnvelope(pluginapi.AuthParseResponse{Handled: false})
	}
	payload := req.RawJSON
	if len(strings.TrimSpace(string(payload))) == 0 && strings.TrimSpace(req.Path) != "" {
		data, err := os.ReadFile(req.Path)
		if err != nil {
			return nil, fmt.Errorf("read Qoder credential: %w", err)
		}
		payload = data
	}
	cred, err := decodeCredential(payload)
	if err != nil {
		return nil, fmt.Errorf("parse Qoder credential: %w", err)
	}
	return okEnvelope(pluginapi.AuthParseResponse{Handled: true, Auth: authData(cred, req.FileName)})
}

// --- Login start / poll ---

func handleLoginStart(raw []byte) ([]byte, error) {
	var req pluginapi.AuthLoginStartRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	noteHostConfig(req.Host)
	stateBytes := make([]byte, 16)
	if _, err := rand.Read(stateBytes); err != nil {
		return nil, err
	}
	state := hex.EncodeToString(stateBytes)
	expiresAt := time.Now().UTC().Add(loginFlowLifetime)
	regionName, identifier := authProviderRegion(req.Provider)
	// Start the Qoder device authorization right away and hand its URL straight
	// to the OAuth card, so the browser lands on Qoder without an intermediate
	// plugin page. auth.login.poll then polls this ticket to completion.
	region := qauth.RegionByName(regionName)
	ticket, err := qauth.StartDeviceFlow(region.Name)
	if err != nil {
		return nil, fmt.Errorf("start Qoder device authorization: %w", err)
	}
	loginFlowsMu.Lock()
	cleanupLoginFlowsLocked(time.Now().UTC())
	loginFlows[state] = &loginFlow{
		ExpiresAt: expiresAt,
		Region:    region.Name,
		Provider:  identifier,
		Method:    "oauth",
		Ticket:    ticket,
		Used:      true,
		Message:   "等待浏览器完成 Qoder 授权",
	}
	loginFlowsMu.Unlock()
	return okEnvelope(pluginapi.AuthLoginStartResponse{
		Provider:  identifier,
		URL:       ticket.URL,
		State:     state,
		ExpiresAt: expiresAt,
		Metadata: map[string]any{
			"region":     region.Name,
			"portal":     identifier,
			"login_page": loginPageLink(state, region.Name),
		},
	})
}

func handleLoginPoll(raw []byte) ([]byte, error) {
	var req pluginapi.AuthLoginPollRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	noteHostConfig(req.Host)
	loginFlowsMu.Lock()
	flow, found := loginFlows[req.State]
	if !found || flow == nil {
		loginFlowsMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "Qoder login state was not found"})
	}
	if time.Now().UTC().After(flow.ExpiresAt) {
		delete(loginFlows, req.State)
		loginFlowsMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "Qoder login expired"})
	}
	if flow.Completed != nil {
		completed := flow.Completed
		message := flow.Message
		delete(loginFlows, req.State)
		loginFlowsMu.Unlock()
		invalidatePanelCache("")
		return okEnvelope(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusSuccess,
			Message: defaultString(message, "Qoder credential connected"),
			Auth:    authData(completed, ""),
		})
	}
	if flow.Ticket == nil {
		loginFlowsMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusPending, Message: "等待在登录页选择 Qoder 登录方式"})
	}
	if flow.Polling {
		loginFlowsMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusPending, Message: "等待浏览器完成 Qoder 授权"})
	}
	ticket := flow.Ticket
	flow.Polling = true
	loginFlowsMu.Unlock()

	deviceCred, ok, err := qauth.PollDeviceFlow(context.Background(), ticket, effectiveProxyURL(""))
	loginFlowsMu.Lock()
	flow, stillThere := loginFlows[req.State]
	if !stillThere || flow == nil {
		loginFlowsMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "Qoder login expired"})
	}
	flow.Polling = false
	if err != nil {
		delete(loginFlows, req.State)
		loginFlowsMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "Qoder 授权轮询失败: " + err.Error()})
	}
	if !ok || deviceCred == nil {
		loginFlowsMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusPending, Message: "等待浏览器完成 Qoder 授权"})
	}
	cred := qoder.CredentialFromDeviceFlow(deviceCred)
	if cred == nil {
		delete(loginFlows, req.State)
		loginFlowsMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "Qoder 授权返回了空凭证"})
	}
	if err := qoder.NormalizeCredential(cred); err != nil {
		delete(loginFlows, req.State)
		loginFlowsMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "Qoder 凭证无效: " + err.Error()})
	}
	delete(loginFlows, req.State)
	loginFlowsMu.Unlock()
	invalidatePanelCache("")
	return okEnvelope(pluginapi.AuthLoginPollResponse{
		Status:  pluginapi.AuthLoginStatusSuccess,
		Message: "Qoder 授权登录成功",
		Auth:    authData(cred, ""),
	})
}

// --- Auth refresh ---

func handleRefreshAuth(raw []byte) ([]byte, error) {
	var req pluginapi.AuthRefreshRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	noteHostConfig(req.Host)
	cred, err := decodeCredential(req.StorageJSON)
	if err != nil {
		return nil, pluginStatusError{status: http.StatusUnauthorized, message: "invalid Qoder credential: " + err.Error()}
	}
	applyHostOwnedSettings(cred, req.Metadata, req.Attributes)
	lock := credentialLock("refresh:" + defaultString(req.AuthID, cred.UID))
	lock.Lock()
	defer lock.Unlock()

	nextRefresh := time.Time{}
	if cred.AuthMethod == "oauth" {
		if strings.TrimSpace(cred.RefreshToken) != "" {
			changed, refreshErr := qoder.RefreshOAuth(context.Background(), cred, effectiveProxyURL(cred.ProxyURL))
			if refreshErr != nil {
				return nil, refreshErr
			}
			if changed {
				invalidatePanelCache("")
			}
		}
		if expiresAt := qoder.ExpiresAtTime(cred); !expiresAt.IsZero() && strings.TrimSpace(cred.RefreshToken) != "" {
			nextRefresh = expiresAt.Add(-10 * time.Minute)
			if nextRefresh.Before(time.Now().UTC().Add(time.Minute)) {
				nextRefresh = time.Now().UTC().Add(time.Minute)
			}
		}
	}
	return okEnvelope(pluginapi.AuthRefreshResponse{
		Auth:             authDataForHostUpdate(cred, req.Attributes, req.AuthID),
		NextRefreshAfter: nextRefresh,
	})
}

// --- Models for auth ---

func handleModelsForAuth(raw []byte) ([]byte, error) {
	var req pluginapi.AuthModelRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	noteHostConfig(req.Host)
	cred, err := decodeCredential(req.StorageJSON)
	if err != nil {
		return nil, pluginStatusError{status: http.StatusUnauthorized, message: "invalid Qoder credential: " + err.Error()}
	}
	applyHostOwnedSettings(cred, req.Metadata, req.Attributes)
	if cached := qoder.ParseCatalog(cred.ModelCatalog); len(cached) > 0 {
		return okEnvelope(pluginapi.ModelResponse{Provider: providerName, Models: modelInfos(cached, cred.Region)})
	}
	lock := credentialLock("models:" + defaultString(req.AuthID, cred.UID))
	lock.Lock()
	defer lock.Unlock()
	ctx, cancel := contextWithTimeout(modelListTimeout)
	defer cancel()
	entries, err := qoder.FetchModels(ctx, execManager, cred, effectiveProxyURL(cred.ProxyURL))
	if err != nil {
		return nil, err
	}
	cred.ModelCatalog = qoder.EncodeCatalog(entries)
	update := authDataForHostUpdate(cred, req.Attributes, req.AuthID)
	return okEnvelope(pluginapi.ModelResponse{Provider: providerName, Models: modelInfos(entries, cred.Region), AuthUpdate: update})
}

func modelInfos(entries []qoder.ModelEntry, region string) []pluginapi.ModelInfo {
	out := make([]pluginapi.ModelInfo, 0, len(entries))
	ids := qoder.ModelIDs(entries)
	prefix := modelPrefixForRegion(region)
	for i, entry := range entries {
		name := strings.TrimSpace(entry.Name)
		if name == "" {
			name = entry.Key
		}
		friendly := ids[i]
		out = append(out, pluginapi.ModelInfo{
			ID:          prefix + friendly,
			Object:      "model",
			OwnedBy:     providerName,
			Type:        "chat",
			Name:        friendly,
			DisplayName: name,
		})
	}
	return out
}

// contextWithTimeout exists so tests can swap timeouts without touching context.
var contextWithTimeout = func(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// --- Helpers ---

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func stableHashHex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
