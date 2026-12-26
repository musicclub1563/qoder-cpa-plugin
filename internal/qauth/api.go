package qauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// --- Job token (COSY session exchange) ---

type jobTokenInnerStruct struct {
	PersonalToken      string          `json:"personalToken"`
	SecurityOauthToken string          `json:"securityOauthToken"`
	RefreshToken       string          `json:"refreshToken"`
	NeedRefresh        bool            `json:"needRefresh"`
	AuthInfo           json.RawMessage `json:"authInfo"`
}

type jobTokenOuterStruct struct {
	Payload       string `json:"payload"`
	EncodeVersion string `json:"encodeVersion"`
}

var emptyJSON = json.RawMessage("{}")

func requestJobToken(ctx context.Context, personalToken, refreshToken, securityOauthToken string, needRefresh bool, machineID, machineToken, machineType string, region *RegionConfig, proxyURL string) (map[string]interface{}, error) {
	urlStr := AuthURL(region, "/algo/api/v3/user/jobToken?Encode=1")
	inner := jobTokenInnerStruct{
		PersonalToken:      personalToken,
		SecurityOauthToken: securityOauthToken,
		RefreshToken:       refreshToken,
		NeedRefresh:        needRefresh,
		AuthInfo:           emptyJSON,
	}
	innerJSON, err := marshalNoEscape(inner)
	if err != nil {
		return nil, err
	}
	outer := jobTokenOuterStruct{
		Payload:       string(innerJSON),
		EncodeVersion: "1",
	}
	return postEncoded(ctx, urlStr, outer, machineID, machineToken, machineType, proxyURL)
}

// ExchangeJobToken exchanges a personal access token for a COSY job session.
func ExchangeJobToken(ctx context.Context, personalToken, machineID, machineToken, machineType string, region *RegionConfig, proxyURL string) (map[string]interface{}, error) {
	if region == nil {
		region = CN
	}
	return requestJobToken(ctx, personalToken, "", "", false, machineID, machineToken, machineType, region, proxyURL)
}

// RefreshJobToken rotates a COSY job session.
func RefreshJobToken(ctx context.Context, personalToken, refreshToken, securityOauthToken, machineID, machineToken, machineType string, region *RegionConfig, proxyURL string) (map[string]interface{}, error) {
	if region == nil {
		region = CN
	}
	return requestJobToken(ctx, personalToken, refreshToken, securityOauthToken, true, machineID, machineToken, machineType, region, proxyURL)
}

// --- Account status (subscription tier + billing cycle) ---

// userStatusInnerStruct is the /user/status payload. Field order MUST match
// the official client's dict insertion order for signature compatibility.
type userStatusInnerStruct struct {
	UserID             string          `json:"userId"`
	PersonalToken      string          `json:"personalToken"`
	SecurityOauthToken string          `json:"securityOauthToken"`
	RefreshToken       string          `json:"refreshToken"`
	NeedRefresh        bool            `json:"needRefresh"`
	AuthInfo           json.RawMessage `json:"authInfo"`
}

// AccountStatus combines identity metadata from the gateway status endpoint
// with the authoritative allowance returned by Qoder OpenAPI.
type AccountStatus struct {
	UserType             string
	Plan                 string
	UserTag              string
	OrgName              string
	NextResetAtMs        int64
	IsQuotaExceeded      bool
	TotalUsagePercentage float64
	UserQuota            *Quota
	AddOnQuota           *Quota
	OrgResourcePackage   *OrgResourcePackage
}

// Quota is an authoritative credit allowance returned by Qoder OpenAPI.
type Quota struct {
	Total      float64 `json:"total"`
	Used       float64 `json:"used"`
	Remaining  float64 `json:"remaining"`
	Percentage float64 `json:"percentage"`
	Unit       string  `json:"unit"`
	DetailURL  string  `json:"detailUrl,omitempty"`
}

// OrgResourcePackage is the shared organization credit pool.
type OrgResourcePackage struct {
	Used       float64 `json:"used"`
	Cap        float64 `json:"cap"`
	Remaining  float64 `json:"remaining"`
	Percentage float64 `json:"percentage"`
	Available  bool    `json:"available"`
	Unit       string  `json:"unit"`
}

// QuotaUsage is the full cycle-scoped allowance returned by the OpenAPI usage
// endpoint.
type QuotaUsage struct {
	UserID               string              `json:"userId"`
	UserType             string              `json:"userType"`
	UsageType            string              `json:"usageType"`
	TotalUsagePercentage float64             `json:"totalUsagePercentage"`
	IsQuotaExceeded      bool                `json:"isQuotaExceeded"`
	ExpiresAtMs          int64               `json:"expiresAt"`
	UpgradeURL           string              `json:"upgradeUrl"`
	UserQuota            *Quota              `json:"userQuota"`
	AddOnQuota           *Quota              `json:"addOnQuota,omitempty"`
	OrgResourcePackage   *OrgResourcePackage `json:"orgResourcePackage,omitempty"`
	IsPlanQuotaProrated  bool                `json:"isPlanQuotaProrated"`
}

// FetchUserStatus queries the account's subscription state.
func FetchUserStatus(ctx context.Context, userID, machineID, machineToken, machineType string, region *RegionConfig, proxyURL string) (map[string]interface{}, error) {
	if region == nil {
		region = CN
	}
	urlStr := AuthURL(region, "/algo/api/v3/user/status?Encode=1")
	inner := userStatusInnerStruct{
		UserID:      userID,
		NeedRefresh: false,
		AuthInfo:    emptyJSON,
	}
	innerJSON, err := marshalNoEscape(inner)
	if err != nil {
		return nil, err
	}
	outer := jobTokenOuterStruct{
		Payload:       string(innerJSON),
		EncodeVersion: "1",
	}
	return postEncoded(ctx, urlStr, outer, machineID, machineToken, machineType, proxyURL)
}

// FetchQuotaUsage retrieves the authoritative current-cycle allowance.
func FetchQuotaUsage(ctx context.Context, bearer string, region *RegionConfig, proxyURL string) (*QuotaUsage, error) {
	if bearer == "" {
		return nil, fmt.Errorf("quota usage requires a bearer token")
	}
	if region == nil {
		region = CN
	}
	urlStr := OpenAPIURL(region, "/api/v2/quota/usage")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", UserAgentForURL(urlStr))
	req.Header.Set("Authorization", "Bearer "+bearer)

	resp, err := HTTPClient(proxyURL, 15*time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("quota usage returned HTTP %d: %s", resp.StatusCode, TruncateErrorBody(body))
	}
	var usage QuotaUsage
	if err := json.Unmarshal(body, &usage); err != nil {
		return nil, fmt.Errorf("decode quota usage: %w", err)
	}
	if usage.UserID == "" || usage.UserQuota == nil {
		return nil, fmt.Errorf("quota usage response shape unexpected")
	}
	return &usage, nil
}

// --- OpenAPI bearer (regions whose quota API rejects the COSY token) ---

// OpenAPIToken is the bearer pair minted by the OpenAPI jobToken exchange.
type OpenAPIToken struct {
	Token        string
	RefreshToken string
	// ExpiresAtMs is the token expiry in epoch millis (0 when unreported).
	ExpiresAtMs int64
}

// openAPITokenResponse is the wire shape of /api/v1/jobToken/exchange and
// /api/v1/jobToken/refresh.
type openAPITokenResponse struct {
	Token              string      `json:"token"`
	AccessToken        string      `json:"access_token"`
	DeviceToken        string      `json:"device_token"`
	RefreshToken       string      `json:"refresh_token"`
	ExpiresAt          interface{} `json:"expires_at"`
	ExpiresIn          int64       `json:"expires_in"`
	RefreshTokenExpire interface{} `json:"refresh_token_expires_at"`
}

func (r openAPITokenResponse) token() string {
	if r.Token != "" {
		return r.Token
	}
	if r.AccessToken != "" {
		return r.AccessToken
	}
	return r.DeviceToken
}

func (r openAPITokenResponse) expiryMs() int64 {
	switch v := r.ExpiresAt.(type) {
	case string:
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t.UnixMilli()
		}
	case float64:
		if v > 0 {
			return int64(v)
		}
	}
	if r.ExpiresIn > 0 {
		return time.Now().Add(time.Duration(r.ExpiresIn) * time.Millisecond).UnixMilli()
	}
	return 0
}

func openAPITokenRequest(ctx context.Context, urlStr string, payload interface{}, region *RegionConfig, proxyURL string) (*OpenAPIToken, error) {
	plain, err := marshalNoEscape(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlStr, bytes.NewReader(plain))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", UserAgentForURL(urlStr))

	resp, err := HTTPClient(proxyURL, 15*time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("openapi token endpoint HTTP %d: %s", resp.StatusCode, TruncateErrorBody(body))
	}
	var parsed openAPITokenResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode openapi token: %w", err)
	}
	tok := parsed.token()
	if tok == "" {
		return nil, fmt.Errorf("openapi token response carried no token")
	}
	return &OpenAPIToken{Token: tok, RefreshToken: parsed.RefreshToken, ExpiresAtMs: parsed.expiryMs()}, nil
}

// ExchangeOpenAPIToken mints an OpenAPI bearer from a personal access token.
func ExchangeOpenAPIToken(ctx context.Context, personalToken string, region *RegionConfig, proxyURL string) (*OpenAPIToken, error) {
	if region == nil {
		region = CN
	}
	urlStr := OpenAPIURL(region, "/api/v1/jobToken/exchange")
	return openAPITokenRequest(ctx, urlStr, map[string]string{"personal_token": personalToken}, region, proxyURL)
}

// RefreshOpenAPIToken rotates an OpenAPI bearer using its refresh token.
func RefreshOpenAPIToken(ctx context.Context, refreshToken string, region *RegionConfig, proxyURL string) (*OpenAPIToken, error) {
	if region == nil {
		region = CN
	}
	urlStr := OpenAPIURL(region, "/api/v1/jobToken/refresh")
	return openAPITokenRequest(ctx, urlStr, map[string]string{"refresh_token": refreshToken}, region, proxyURL)
}

// ParseAccountStatus converts a raw /user/status response into AccountStatus.
func ParseAccountStatus(raw map[string]interface{}) (AccountStatus, bool) {
	if raw == nil {
		return AccountStatus{}, false
	}
	userType, _ := raw["userType"].(string)
	plan, _ := raw["plan"].(string)
	if userType == "" && plan == "" && raw["nextResetAt"] == nil {
		return AccountStatus{}, false
	}
	st := AccountStatus{
		UserType: userType,
		Plan:     plan,
	}
	st.UserTag, _ = raw["userTag"].(string)
	st.OrgName, _ = raw["orgName"].(string)
	st.NextResetAtMs = toInt64Ms(raw["nextResetAt"])
	st.IsQuotaExceeded, _ = raw["isQuotaExceeded"].(bool)
	return st, true
}

func toInt64Ms(v interface{}) int64 {
	if f, ok := v.(float64); ok {
		return int64(f)
	}
	return 0
}

// toInt64Any coerces a JSON number (or numeric string) into int64.
func toInt64Any(v interface{}) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i
		}
	case string:
		s := strings.TrimSpace(n)
		if i, err := jsonNumberToInt64(s); err == nil {
			return i
		}
	}
	return 0
}

func jsonNumberToInt64(s string) (int64, error) {
	var f float64
	if _, err := fmt.Sscanf(s, "%f", &f); err != nil {
		return 0, err
	}
	return int64(f), nil
}

// JobTokenName returns the account display name reported by a jobToken payload.
func JobTokenName(raw map[string]interface{}) string {
	name, _ := raw["name"].(string)
	return strings.TrimSpace(name)
}

// JobTokenID returns the account id reported by a jobToken payload.
func JobTokenID(raw map[string]interface{}) string {
	id, _ := raw["id"].(string)
	return strings.TrimSpace(id)
}

// JobTokenExpireMs returns the COSY session expiry in epoch millis, 0 if absent.
func JobTokenExpireMs(raw map[string]interface{}) int64 {
	return toInt64Any(raw["expireTime"])
}

// JobTokens extracts the rotated securityOauthToken and refreshToken.
func JobTokens(raw map[string]interface{}) (securityOauth, refreshToken string) {
	securityOauth, _ = raw["securityOauthToken"].(string)
	refreshToken, _ = raw["refreshToken"].(string)
	return strings.TrimSpace(securityOauth), strings.TrimSpace(refreshToken)
}

// StringValue returns raw[key] as a trimmed string.
func StringValue(raw map[string]interface{}, key string) string {
	s, _ := raw[key].(string)
	return strings.TrimSpace(s)
}
