package qoder

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
)

// NormalizeCredential canonicalizes a credential document and validates that
// the secret material is present and well-formed.
func NormalizeCredential(c *Credential) error {
	if c == nil {
		return fmt.Errorf("Qoder credential is missing")
	}
	c.Type = "qoder"
	c.AuthMethod = NormalizeAuthMethod(c)
	c.Region = NormalizeRegion(c.Region)
	c.UID = strings.TrimSpace(c.UID)
	c.Nickname = strings.TrimSpace(c.Nickname)
	c.Email = strings.TrimSpace(c.Email)
	c.Plan = strings.TrimSpace(c.Plan)
	c.PAT = strings.TrimSpace(c.PAT)
	c.AccessToken = strings.TrimSpace(c.AccessToken)
	c.RefreshToken = strings.TrimSpace(c.RefreshToken)
	c.ExpiresAt = strings.TrimSpace(c.ExpiresAt)
	c.Note = strings.TrimSpace(c.Note)

	if c.AuthMethod == "pat" {
		if c.PAT == "" {
			return fmt.Errorf("Qoder PAT is missing")
		}
		if len(c.PAT) < 8 || len(c.PAT) > 512 {
			return fmt.Errorf("Qoder PAT length is invalid")
		}
		if c.UID == "" {
			c.UID = "qoder-" + stableHash(c.PAT)[:12]
		}
	} else {
		if c.AccessToken == "" && c.RefreshToken == "" {
			return fmt.Errorf("Qoder OAuth access token is missing")
		}
		if c.UID == "" {
			seed := c.AccessToken
			if seed == "" {
				seed = c.RefreshToken
			}
			c.UID = "q-" + stableHash(seed)[:12]
		}
	}
	if c.ExpiresAt != "" {
		if parsed, ok := ParseFlexibleTime(c.ExpiresAt); ok {
			c.ExpiresAt = parsed.UTC().Format(time.RFC3339)
		}
	}
	return nil
}

// ParseFlexibleTime accepts RFC3339 and bare "YYYY-MM-DDTHH:MM:SS" stamps.
func ParseFlexibleTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		v := raw
		if len(layout) == len("2006-01-02T15:04:05") && len(v) > 19 {
			v = v[:19]
		}
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// ExpiresAtTime returns the parsed expiry or the zero time.
func ExpiresAtTime(c *Credential) time.Time {
	if c == nil {
		return time.Time{}
	}
	t, _ := ParseFlexibleTime(c.ExpiresAt)
	return t
}

// DisplayName is the account label shown in the panel and auth list.
func DisplayName(c *Credential) string {
	if c == nil {
		return "Qoder"
	}
	for _, candidate := range []string{c.Nickname, c.Email, c.UID} {
		if v := strings.TrimSpace(candidate); v != "" {
			return v
		}
	}
	return "Qoder"
}

// IdentityLabel is the non-secret identity persisted in auth metadata.
func IdentityLabel(c *Credential) string {
	if c == nil {
		return ""
	}
	if LooksLikeEmail(c.Email) {
		return strings.ToLower(strings.TrimSpace(c.Email))
	}
	if v := strings.TrimSpace(c.Nickname); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.UID); v != "" {
		return v
	}
	if c.AuthMethod == "pat" && c.PAT != "" {
		return "qoder-pat-" + stableHash(c.PAT)[:12]
	}
	if c.RefreshToken != "" {
		return "qoder-oauth-" + stableHash(c.RefreshToken)[:12]
	}
	return ""
}

// FileName derives the stable CPA auth file name for the credential.
func FileName(c *Credential) string {
	method := NormalizeAuthMethod(c)
	id := ""
	if c != nil {
		if LooksLikeEmail(c.Email) {
			id = sanitize(strings.ToLower(c.Email))
		}
		if id == "" {
			id = sanitize(c.UID)
		}
		if id == "" {
			seed := c.PAT
			if seed == "" {
				seed = c.AccessToken
			}
			if seed == "" {
				seed = c.RefreshToken
			}
			if seed != "" {
				id = stableHash(seed)[:12]
			}
		}
	}
	if id == "" {
		id = "account"
	}
	if len(id) > 32 {
		id = id[:32]
	}
	return "qoder-" + method + "-" + id + ".json"
}

// LooksLikeEmail validates an address shape without sending anything.
func LooksLikeEmail(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 254 || !strings.Contains(value, "@") {
		return false
	}
	addr, err := mail.ParseAddress(value)
	return err == nil && strings.EqualFold(addr.Address, value)
}

func sanitize(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		default:
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
				b.WriteByte('-')
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

func stableHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// CredentialFromDeviceFlow converts a completed OAuth device flow into a
// normalized credential.
func CredentialFromDeviceFlow(flow *qauth.QoderCredential) *Credential {
	if flow == nil {
		return nil
	}
	cred := *flow
	cred.Type = "qoder"
	cred.AuthMethod = "oauth"
	cred.Region = NormalizeRegion(flow.Region)
	cred.UID = strings.TrimSpace(flow.UID)
	cred.Nickname = strings.TrimSpace(flow.Nickname)
	cred.Email = strings.TrimSpace(flow.Email)
	cred.AccessToken = strings.TrimSpace(flow.AccessToken)
	cred.RefreshToken = strings.TrimSpace(flow.RefreshToken)
	cred.ExpiresAt = strings.TrimSpace(flow.ExpiresAt)
	if cred.ExpiresAt == "" {
		cred.ExpiresAt = time.Now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339)
	}
	if cred.UID == "" {
		seed := cred.AccessToken
		if seed == "" {
			seed = cred.RefreshToken
		}
		if seed != "" {
			cred.UID = "q-" + stableHash(seed)[:12]
		}
	}
	cred.Extra = nil
	cred.HostMetadata = nil
	cred.HostAttributes = nil
	return &cred
}
