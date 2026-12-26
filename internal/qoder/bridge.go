// Package qoder implements the high-level Qoder provider: session bridges,
// quota, check-in, model discovery and chat streaming conversion.
package qoder

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
)

// Credential is the persisted Qoder authentication document.
type Credential = qauth.QoderCredential

// Bridge holds the live COSY session state for one credential.
type Bridge struct {
	mu sync.Mutex

	key       string
	region    *qauth.RegionConfig
	source    string // "pat" | "oauth"
	pat       string
	proxyURL  string
	uid       string
	accessTok string

	machineID    string
	machineToken string
	machineType  string
	machineCode  string

	sess          *qauth.SessionContext
	identity      *qauth.AuthIdentity
	refreshToken  string
	securityOauth string
	expireMs      int64

	openapiMu        sync.Mutex
	openapiBearer    string
	openapiRefresh   string
	openapiFetchedAt time.Time
}

// Manager caches one Bridge per credential source so token exchanges are not
// repeated for every request.
type Manager struct {
	mu      sync.Mutex
	bridges map[string]*Bridge
}

// NewManager creates an empty bridge cache.
func NewManager() *Manager {
	return &Manager{bridges: make(map[string]*Bridge)}
}

// DefaultManager is the process-wide bridge cache.
var DefaultManager = NewManager()

// BridgeFor returns the cached bridge for the credential, rebuilding it when
// the underlying secret or proxy changed.
func (m *Manager) BridgeFor(cred *Credential, proxyURL string) *Bridge {
	if cred == nil {
		return nil
	}
	region := qauth.RegionByName(cred.Region)
	source := NormalizeAuthMethod(cred)
	secret := strings.TrimSpace(cred.PAT)
	if source != "pat" {
		secret = strings.TrimSpace(cred.AccessToken)
	}
	fingerprint := shortHash(source + "|" + region.Name + "|" + strings.TrimSpace(cred.UID) + "|" + secret)
	key := fingerprint

	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.bridges[key]; ok && existing != nil {
		existing.setProxyURL(proxyURL)
		return existing
	}
	b := newBridge(cred, region, source, proxyURL, key)
	m.bridges[key] = b
	return b
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:16])
}

func newBridge(cred *Credential, region *qauth.RegionConfig, source, proxyURL, key string) *Bridge {
	uid := strings.TrimSpace(cred.UID)
	seed := strings.TrimSpace(cred.PAT)
	if source != "pat" {
		if uid == "" {
			uid = "qoder-" + shortHash(cred.AccessToken)[:16]
		}
		seed = uid
	}
	id, token, typ, code := qauth.DeriveMachineIdentity(seed)
	b := &Bridge{
		key:          key,
		region:       region,
		source:       source,
		pat:          strings.TrimSpace(cred.PAT),
		proxyURL:     strings.TrimSpace(proxyURL),
		uid:          uid,
		accessTok:    strings.TrimSpace(cred.AccessToken),
		machineID:    id,
		machineToken: token,
		machineType:  typ,
		machineCode:  code,
	}
	if source != "pat" {
		identity := qauth.AuthIdentity{
			Name:               strings.TrimSpace(cred.Nickname),
			Aid:                uid,
			UID:                uid,
			UserType:           "personal_professional_trial",
			SecurityOauthToken: b.accessTok,
			RefreshToken:       strings.TrimSpace(cred.RefreshToken),
		}
		b.securityOauth = b.accessTok
		b.refreshToken = strings.TrimSpace(cred.RefreshToken)
		b.identity = &identity
		b.sess = qauth.NewSession(identity, id, token, typ)
		if exp, err := time.Parse(time.RFC3339, strings.TrimSpace(cred.ExpiresAt)); err == nil {
			b.expireMs = exp.UnixMilli()
		}
	}
	return b
}

func (b *Bridge) setProxyURL(proxyURL string) {
	p := strings.TrimSpace(proxyURL)
	if b.proxyURL == p {
		return
	}
	b.mu.Lock()
	b.proxyURL = p
	b.mu.Unlock()
}

// Region returns the region configuration for this bridge.
func (b *Bridge) Region() *qauth.RegionConfig { return b.region }

// Session returns the current signed session (nil until EnsureFresh succeeds).
func (b *Bridge) Session() *qauth.SessionContext {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sess
}

// Source returns "pat" or "oauth".
func (b *Bridge) Source() string { return b.source }

// Machine returns the device identity used by growth endpoints.
func (b *Bridge) Machine() qauth.CampaignMachine {
	return qauth.CampaignMachine{
		UID:          b.uid,
		MachineID:    b.machineID,
		MachineToken: b.machineToken,
		MachineType:  b.machineType,
		MachineCode:  b.machineCode,
	}
}

// EnsureFresh makes sure the COSY session is usable, rotating a PAT job token
// when it is close to expiry.
func (b *Bridge) EnsureFresh(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.source != "pat" {
		if b.sess == nil {
			uid := b.uid
			if uid == "" {
				uid = "qoder-" + shortHash(b.accessTok)[:16]
			}
			identity := qauth.AuthIdentity{
				Name:               b.identityName(),
				Aid:                uid,
				UID:                uid,
				UserType:           "personal_professional_trial",
				SecurityOauthToken: b.accessTok,
				RefreshToken:       b.refreshToken,
			}
			b.identity = &identity
			b.securityOauth = b.accessTok
			b.sess = qauth.NewSession(identity, b.machineID, b.machineToken, b.machineType)
		}
		return nil
	}
	nowMs := time.Now().UnixMilli()
	if b.sess != nil && b.expireMs > 0 && nowMs < b.expireMs-5*60*1000 {
		return nil
	}
	var jt map[string]interface{}
	var err error
	if b.refreshToken != "" {
		jt, err = qauth.RefreshJobToken(ctx, b.pat, b.refreshToken, b.securityOauth, b.machineID, b.machineToken, b.machineType, b.region, b.proxyURL)
	}
	if err != nil || jt == nil {
		jt, err = qauth.ExchangeJobToken(ctx, b.pat, b.machineID, b.machineToken, b.machineType, b.region, b.proxyURL)
		if err != nil {
			return fmt.Errorf("Qoder session exchange failed: %w", err)
		}
	}
	b.applyJobTokenLocked(jt)
	return nil
}

func (b *Bridge) identityName() string {
	if b.identity != nil {
		return b.identity.Name
	}
	return ""
}

func (b *Bridge) applyJobTokenLocked(jt map[string]interface{}) {
	id := qauth.JobTokenID(jt)
	name := qauth.JobTokenName(jt)
	securityOauth, refreshToken := qauth.JobTokens(jt)
	if securityOauth == "" {
		securityOauth = b.securityOauth
	}
	if refreshToken == "" {
		refreshToken = b.refreshToken
	}
	uid := b.uid
	if id != "" {
		uid = id
	}
	if uid == "" {
		uid = "qoder-" + shortHash(b.pat)[:12]
	}
	identity := qauth.AuthIdentity{
		Name:               name,
		Aid:                id,
		UID:                uid,
		UserType:           "personal_standard",
		SecurityOauthToken: securityOauth,
		RefreshToken:       refreshToken,
	}
	b.sess = qauth.NewSession(identity, b.machineID, b.machineToken, b.machineType)
	b.identity = &identity
	b.uid = uid
	b.securityOauth = securityOauth
	b.refreshToken = refreshToken
	if exp := qauth.JobTokenExpireMs(jt); exp > 0 {
		b.expireMs = exp
	} else {
		b.expireMs = time.Now().Add(2 * time.Hour).UnixMilli()
	}
}

// SecurityToken returns the current security OAuth token (or "" before the
// first PAT exchange).
func (b *Bridge) SecurityToken() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.securityOauth
}

// QuotaBearer returns the bearer for quota / growth endpoints. CN accepts the
// COSY security token directly; global requires a separately minted OpenAPI
// bearer (exchanged from the PAT, cached for 50 minutes). For OAuth global
// credentials the access token is used directly and a failure is reported to
// the caller.
func (b *Bridge) QuotaBearer(ctx context.Context) (string, error) {
	b.mu.Lock()
	security := b.securityOauth
	pat := b.pat
	proxyURL := b.proxyURL
	b.mu.Unlock()
	if !b.region.NeedsOpenAPIToken {
		return security, nil
	}
	b.openapiMu.Lock()
	defer b.openapiMu.Unlock()
	if b.openapiBearer != "" && time.Since(b.openapiFetchedAt) < 50*time.Minute {
		return b.openapiBearer, nil
	}
	if pat != "" {
		tok, err := qauth.ExchangeOpenAPIToken(ctx, pat, b.region, proxyURL)
		if err != nil {
			return "", err
		}
		b.openapiBearer = tok.Token
		b.openapiRefresh = tok.RefreshToken
		b.openapiFetchedAt = time.Now()
		return b.openapiBearer, nil
	}
	if security == "" {
		return "", fmt.Errorf("Qoder quota token unavailable")
	}
	return security, nil
}

// NormalizeAuthMethod canonicalizes the credential's auth method.
func NormalizeAuthMethod(cred *Credential) string {
	if cred == nil {
		return "pat"
	}
	switch strings.ToLower(strings.TrimSpace(cred.AuthMethod)) {
	case "oauth", "device", "device_token":
		return "oauth"
	case "pat", "personal_token", "personal_access_token", "apikey", "api_key":
		return "pat"
	}
	if strings.TrimSpace(cred.PAT) != "" && strings.TrimSpace(cred.AccessToken) == "" {
		return "pat"
	}
	if strings.TrimSpace(cred.AccessToken) != "" {
		return "oauth"
	}
	return "pat"
}

// NormalizeRegion canonicalizes the credential's region.
func NormalizeRegion(region string) string {
	return qauth.NormalizeRegion(region)
}

// StableMachineCode derives the machine code for a seed (used for tests and
// compatibility with credentials that already stored a UID).
func StableMachineCode(seed string) string {
	sum := md5.Sum([]byte("machinecode:" + seed))
	return hex.EncodeToString(sum[:])
}
