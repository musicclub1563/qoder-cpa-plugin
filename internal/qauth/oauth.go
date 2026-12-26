package qauth

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	pathDevicePoll    = "/api/v1/deviceToken/poll"
	pathDeviceRefresh = "/api/v1/deviceToken/refresh"
	pathUserinfo      = "/api/v1/userinfo"
)

// QoderCredential represents a stored CPA authentication document for Qoder (CN or Global, OAuth or PAT).
type QoderCredential struct {
	Type         string          `json:"type,omitempty"`
	AuthMethod   string          `json:"auth_method,omitempty"` // "oauth" | "pat"
	Region       string          `json:"region,omitempty"`      // "cn" | "global"
	UID          string          `json:"uid,omitempty"`
	Nickname     string          `json:"nickname,omitempty"`
	Email        string          `json:"email,omitempty"`
	Plan         string          `json:"plan,omitempty"`
	AccessToken  string          `json:"access_token,omitempty"`
	RefreshToken string          `json:"refresh_token,omitempty"`
	PAT          string          `json:"pat,omitempty"`
	ExpiresAt    string          `json:"expires_at,omitempty"`
	ProxyURL     string          `json:"proxy_url,omitempty"`
	Note         string          `json:"note,omitempty"`
	Priority     int             `json:"priority,omitempty"`
	Weight       int             `json:"weight,omitempty"`
	Disabled     bool            `json:"disabled,omitempty"`
	ModelCatalog json.RawMessage `json:"qoder_model_catalog,omitempty"`

	// Runtime host-owned metadata preserved across refreshes
	Extra          map[string]json.RawMessage `json:"-"`
	HostMetadata   map[string]any             `json:"-"`
	HostAttributes map[string]string          `json:"-"`
}

// DeviceFlowTicket holds PKCE state for an active OAuth device authorization session.
type DeviceFlowTicket struct {
	Region   string    `json:"region"`
	URL      string    `json:"url"`
	Verifier string    `json:"verifier"`
	Nonce    string    `json:"nonce"`
	Created  time.Time `json:"created"`
}

// StartDeviceFlow generates the browser OAuth authorization URL and PKCE parameters for CN or Global.
func StartDeviceFlow(regionName string) (*DeviceFlowTicket, error) {
	reg := RegionByName(regionName)
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	nonce := strings.ReplaceAll(uuid.New().String(), "-", "")
	if reg.OAuthNonceDashed {
		nonce = uuid.New().String()
	}

	// Stable per-region virtual machine id, matching the proven convention in
	// ChinaCPA (realm key "cn" / "intl").
	realmKey := reg.Name
	if reg.Name == Global.Name {
		realmKey = "intl"
	}
	machineSum := md5.Sum([]byte("qoder-machine:" + realmKey))
	machineID := hex.EncodeToString(machineSum[:16])

	q := url.Values{}
	q.Set("challenge", challenge)
	q.Set("challenge_method", "S256")
	q.Set("nonce", nonce)
	if reg.OAuthSendRedirect {
		q.Set("redirect_uri", reg.OAuthRedirectURI)
	}
	q.Set("client_id", reg.OAuthClientID)
	q.Set("machine_id", machineID)

	return &DeviceFlowTicket{
		Region:   reg.Name,
		URL:      reg.Website + "/device/selectAccounts?" + q.Encode(),
		Verifier: verifier,
		Nonce:    nonce,
		Created:  time.Now().UTC(),
	}, nil
}

// PollDeviceFlow checks if the user completed browser authorization.
// Returns (nil, false, nil) while still pending (HTTP 404 or 202).
func PollDeviceFlow(ctx context.Context, ticket *DeviceFlowTicket, proxyURL string) (*QoderCredential, bool, error) {
	if ticket == nil {
		return nil, false, fmt.Errorf("ticket is nil")
	}
	reg := RegionByName(ticket.Region)
	q := url.Values{}
	q.Set("nonce", ticket.Nonce)
	q.Set("verifier", ticket.Verifier)
	q.Set("challenge_method", "S256")

	pollURL := reg.OpenAPIBase + pathDevicePoll + "?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", reg.OAuthUserAgent)

	resp, err := HTTPClient(proxyURL, 15*time.Second).Do(req)
	if err != nil {
		// Transient network hiccup during polling stays pending
		return nil, false, nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusAccepted {
		return nil, false, nil
	}
	if resp.StatusCode >= 400 {
		return nil, false, fmt.Errorf("Qoder OAuth poll returned HTTP %d: %s", resp.StatusCode, TruncateErrorBody(body))
	}

	var data struct {
		Token        string `json:"token"`
		DeviceToken  string `json:"device_token"`
		RefreshToken string `json:"refresh_token"`
		UserID       string `json:"user_id"`
		ExpiresIn    int64  `json:"expires_in"`
		ExpiresAt    string `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, false, nil
	}
	token := strings.TrimSpace(data.Token)
	if token == "" {
		token = strings.TrimSpace(data.DeviceToken)
	}
	if token == "" {
		return nil, false, nil
	}

	uid, nickname, email := strings.TrimSpace(data.UserID), "", ""
	if infoUID, infoName, infoEmail, err := FetchOAuthUserInfo(ctx, reg, token, proxyURL); err == nil {
		if infoUID != "" {
			uid = infoUID
		}
		nickname = infoName
		email = infoEmail
	}
	if uid == "" {
		if len(ticket.Nonce) >= 16 {
			uid = "q-" + ticket.Nonce[:16]
		} else {
			uid = "q-" + uuid.New().String()[:8]
		}
	}

	expiresAt := time.Now().UTC().Add(30 * 24 * time.Hour)
	if data.ExpiresIn > 0 {
		// Qoder returns expires_in in milliseconds (or seconds if small)
		if data.ExpiresIn > 10_000_000 {
			expiresAt = time.Now().UTC().Add(time.Duration(data.ExpiresIn) * time.Millisecond)
		} else {
			expiresAt = time.Now().UTC().Add(time.Duration(data.ExpiresIn) * time.Second)
		}
	} else if data.ExpiresAt != "" {
		if parsed, err := parseFlexibleTime(data.ExpiresAt); err == nil {
			expiresAt = parsed
		}
	}

	cred := &QoderCredential{
		Type:         "qoder",
		AuthMethod:   "oauth",
		Region:       reg.Name,
		UID:          uid,
		Nickname:     nickname,
		Email:        email,
		AccessToken:  token,
		RefreshToken: strings.TrimSpace(data.RefreshToken),
		ExpiresAt:    expiresAt.UTC().Format(time.RFC3339),
	}
	return cred, true, nil
}

// FetchOAuthUserInfo retrieves UID, name, and email via OpenAPI /api/v1/userinfo.
func FetchOAuthUserInfo(ctx context.Context, reg *RegionConfig, bearer, proxyURL string) (uid, name, email string, err error) {
	if reg == nil {
		reg = CN
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reg.OpenAPIBase+pathUserinfo, nil)
	if err != nil {
		return "", "", "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", reg.OAuthUserAgent)
	req.Header.Set("Authorization", "Bearer "+bearer)

	resp, err := HTTPClient(proxyURL, 12*time.Second).Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", "", "", fmt.Errorf("userinfo HTTP %d", resp.StatusCode)
	}
	var ui struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	if err := json.Unmarshal(raw, &ui); err != nil {
		return "", "", "", err
	}
	return strings.TrimSpace(ui.ID), strings.TrimSpace(ui.Name), strings.TrimSpace(ui.Email), nil
}

// RefreshDeviceToken rotates an OAuth credential's access/refresh token via /api/v1/deviceToken/refresh.
func RefreshDeviceToken(ctx context.Context, reg *RegionConfig, refreshToken, proxyURL string) (accessToken, newRefresh string, expiresAt time.Time, err error) {
	if reg == nil {
		reg = CN
	}
	body, _ := json.Marshal(map[string]string{"refresh_token": strings.TrimSpace(refreshToken)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reg.OpenAPIBase+pathDeviceRefresh, bytes.NewReader(body))
	if err != nil {
		return "", "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", reg.OAuthUserAgent)

	resp, err := HTTPClient(proxyURL, 15*time.Second).Do(req)
	if err != nil {
		return "", "", time.Time{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		status := resp.StatusCode
		if status == http.StatusBadRequest || status == http.StatusForbidden {
			status = http.StatusUnauthorized
		}
		return "", "", time.Time{}, &AuthError{Status: status, Detail: fmt.Sprintf("deviceToken refresh HTTP %d: %s", resp.StatusCode, TruncateErrorBody(raw))}
	}
	var data struct {
		Token        string `json:"token"`
		DeviceToken  string `json:"device_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		ExpiresAt    string `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return "", "", time.Time{}, fmt.Errorf("decode deviceToken refresh: %w", err)
	}
	tok := strings.TrimSpace(data.Token)
	if tok == "" {
		tok = strings.TrimSpace(data.DeviceToken)
	}
	if tok == "" {
		return "", "", time.Time{}, fmt.Errorf("deviceToken refresh returned empty token")
	}
	nextRefresh := strings.TrimSpace(data.RefreshToken)
	if nextRefresh == "" {
		nextRefresh = refreshToken
	}
	exp := time.Now().UTC().Add(30 * 24 * time.Hour)
	if data.ExpiresIn > 0 {
		if data.ExpiresIn > 10_000_000 {
			exp = time.Now().UTC().Add(time.Duration(data.ExpiresIn) * time.Millisecond)
		} else {
			exp = time.Now().UTC().Add(time.Duration(data.ExpiresIn) * time.Second)
		}
	} else if data.ExpiresAt != "" {
		if parsed, perr := parseFlexibleTime(data.ExpiresAt); perr == nil {
			exp = parsed
		}
	}
	return tok, nextRefresh, exp, nil
}

func parseFlexibleTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02T15:04:05"} {
		v := raw
		if layout == "2006-01-02T15:04:05" && len(v) > 19 {
			v = v[:19]
		}
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized timestamp %q", raw)
}
