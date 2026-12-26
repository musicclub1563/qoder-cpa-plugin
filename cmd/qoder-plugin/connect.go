package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qoder"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

const maxConnectRequest = 128 << 10

type connectRequest struct {
	State          string `json:"state"`
	Method         string `json:"method"`
	Region         string `json:"region"`
	PAT            string `json:"pat"`
	CredentialJSON string `json:"credential_json"`
}

type connectResponse struct {
	Status  string `json:"status"`
	URL     string `json:"url,omitempty"`
	Message string `json:"message,omitempty"`
}

func connectJSON(status int, value any) ([]byte, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return jsonManagementResponse(status, body), nil
}

func connectError(status int, message string) ([]byte, error) {
	return connectJSON(status, map[string]string{"error": message})
}

func parsePATInput(raw, credentialJSON, regionHint string) (string, *qauth.RegionConfig, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		text = strings.TrimSpace(credentialJSON)
	}
	if text == "" {
		return "", nil, errors.New("请填写 Qoder PAT")
	}
	region := strings.TrimSpace(regionHint)
	pat := text
	lower := strings.ToLower(text)
	switch {
	case strings.HasPrefix(lower, "global:"):
		region = "global"
		pat = strings.TrimSpace(text[strings.Index(text, ":")+1:])
	case strings.HasPrefix(lower, "intl:"):
		region = "global"
		pat = strings.TrimSpace(text[strings.Index(text, ":")+1:])
	case strings.HasPrefix(lower, "cn:"):
		region = "cn"
		pat = strings.TrimSpace(text[strings.Index(text, ":")+1:])
	case strings.HasPrefix(text, "{"):
		var m map[string]any
		if err := json.Unmarshal([]byte(text), &m); err != nil {
			return "", nil, fmt.Errorf("JSON 解析失败: %v", err)
		}
		pat = ""
		for _, key := range []string{"pat", "api_key", "apiKey", "personal_token", "personalToken"} {
			if v, ok := m[key].(string); ok && strings.TrimSpace(v) != "" {
				pat = strings.TrimSpace(v)
				break
			}
		}
		if pat == "" {
			return "", nil, errors.New("JSON 中缺少 pat / api_key 字段")
		}
		if v, ok := m["region"].(string); ok && strings.TrimSpace(v) != "" {
			region = v
		}
	}
	reg := qauth.RegionByName(region)
	if len(pat) < 8 || len(pat) > 512 {
		return "", nil, errors.New("PAT 长度不合法（请在 Qoder 控制台 → 设置 → API Token 创建）")
	}
	return pat, reg, nil
}

// validatePAT exchanges a PAT for a COSY job token to verify it and read the
// account identity.
func validatePAT(ctx context.Context, pat string, region *qauth.RegionConfig, proxyURL string) (*qoder.Credential, error) {
	id, token, typ, _ := qauth.DeriveMachineIdentity(pat)
	jt, err := qauth.ExchangeJobToken(ctx, pat, id, token, typ, region, proxyURL)
	if err != nil {
		return nil, err
	}
	uid := qauth.JobTokenID(jt)
	nickname := qauth.JobTokenName(jt)
	cred := &qoder.Credential{
		Type:       providerName,
		AuthMethod: "pat",
		Region:     region.Name,
		UID:        uid,
		Nickname:   nickname,
		PAT:        pat,
	}
	if err := qoder.NormalizeCredential(cred); err != nil {
		return nil, err
	}
	return cred, nil
}

// handleConnectAPI handles the sign-in page / panel "connect" action. It is the
// shared entry for both OAuth device authorization and PAT import.
func handleConnectAPI(req pluginapi.ManagementRequest) ([]byte, error) {
	if !strings.EqualFold(req.Method, http.MethodPost) {
		return connectError(http.StatusMethodNotAllowed, "method not allowed")
	}
	if len(req.Body) > maxConnectRequest {
		return connectError(http.StatusRequestEntityTooLarge, "Qoder connection request is too large")
	}
	var input connectRequest
	decoder := json.NewDecoder(strings.NewReader(string(req.Body)))
	if err := decoder.Decode(&input); err != nil {
		return connectError(http.StatusBadRequest, "invalid Qoder connection request")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return connectError(http.StatusBadRequest, "invalid Qoder connection request")
	}
	state := strings.TrimSpace(input.State)
	if state == "" {
		return connectError(http.StatusBadRequest, "login state is required")
	}
	loginFlowsMu.Lock()
	flow, found := loginFlows[state]
	if !found || flow == nil {
		loginFlowsMu.Unlock()
		return connectError(http.StatusBadRequest, "Qoder sign-in state was not found or already used; start a new sign-in")
	}
	if time.Now().UTC().After(flow.ExpiresAt) {
		delete(loginFlows, state)
		loginFlowsMu.Unlock()
		return connectError(http.StatusBadRequest, "Qoder sign-in expired; start a new sign-in")
	}
	if flow.Completed != nil {
		loginFlowsMu.Unlock()
		return connectJSON(http.StatusOK, connectResponse{Status: "connected"})
	}
	if flow.Attempts >= 10 {
		delete(loginFlows, state)
		loginFlowsMu.Unlock()
		return connectError(http.StatusBadRequest, "too many attempts; start a new Qoder sign-in")
	}
	flow.Attempts++
	loginFlowsMu.Unlock()

	method := strings.ToLower(strings.TrimSpace(input.Method))
	switch method {
	case "oauth", "device":
		return connectOAuth(state, input.Region)
	case "pat", "token", "import":
		return connectPAT(state, input.PAT, input.CredentialJSON, input.Region)
	default:
		return connectError(http.StatusBadRequest, "不支持的 Qoder 登录方式")
	}
}

func connectOAuth(state, rawRegion string) ([]byte, error) {
	loginFlowsMu.Lock()
	flow, ok := loginFlows[state]
	if !ok || flow == nil {
		loginFlowsMu.Unlock()
		return connectError(http.StatusBadRequest, "Qoder sign-in state was not found")
	}
	regionName := strings.TrimSpace(rawRegion)
	if regionName == "" {
		regionName = flow.Region
	}
	region := qauth.RegionByName(regionName)
	// auth.login.start already created the ticket for its portal; reuse it when
	// the requested region matches so a browser that opened the first URL keeps
	// waiting on the same ticket.
	if flow.Ticket != nil && qauth.NormalizeRegion(flow.Region) == region.Name {
		urlStr := flow.Ticket.URL
		loginFlowsMu.Unlock()
		return connectJSON(http.StatusOK, connectResponse{Status: "authorization_required", URL: urlStr})
	}
	loginFlowsMu.Unlock()

	ticket, err := qauth.StartDeviceFlow(region.Name)
	if err != nil {
		return connectError(http.StatusBadGateway, "无法发起 Qoder 授权: "+err.Error())
	}
	loginFlowsMu.Lock()
	flow, ok = loginFlows[state]
	if !ok || flow == nil {
		loginFlowsMu.Unlock()
		return connectError(http.StatusBadRequest, "Qoder sign-in state was not found")
	}
	flow.Ticket = ticket
	flow.Method = "oauth"
	flow.Region = region.Name
	flow.Used = true
	flow.Message = "等待浏览器完成 Qoder 授权"
	loginFlows[state] = flow
	loginFlowsMu.Unlock()
	return connectJSON(http.StatusOK, connectResponse{Status: "authorization_required", URL: ticket.URL})
}

func connectPAT(state, rawPAT, credentialJSON, rawRegion string) ([]byte, error) {
	pat, region, err := parsePATInput(rawPAT, credentialJSON, rawRegion)
	if err != nil {
		loginFlowsMu.Lock()
		if flow, ok := loginFlows[state]; ok && flow != nil {
			flow.Used = false
		}
		loginFlowsMu.Unlock()
		return connectError(http.StatusBadRequest, err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cred, err := validatePAT(ctx, pat, region, effectiveProxyURL(""))
	if err != nil {
		loginFlowsMu.Lock()
		if flow, ok := loginFlows[state]; ok && flow != nil {
			flow.Used = false
		}
		loginFlowsMu.Unlock()
		return connectError(http.StatusBadRequest, "PAT 校验失败: "+err.Error())
	}
	loginFlowsMu.Lock()
	flow, ok := loginFlows[state]
	if !ok || flow == nil {
		loginFlowsMu.Unlock()
		return connectError(http.StatusBadRequest, "Qoder sign-in state was not found")
	}
	flow.Completed = cred
	flow.Method = "pat"
	flow.Region = region.Name
	flow.Used = true
	flow.Message = "Qoder PAT 已连接"
	loginFlows[state] = flow
	loginFlowsMu.Unlock()
	invalidatePanelCache("")
	return connectJSON(http.StatusOK, connectResponse{Status: "connected"})
}
