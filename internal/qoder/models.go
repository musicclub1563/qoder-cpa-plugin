package qoder

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
)

// ModelEntry is one Qoder chat model with its credit multiplier label.
type ModelEntry struct {
	Key     string `json:"key"`
	Name    string `json:"name,omitempty"`
	Credits string `json:"credits,omitempty"`
}

// FetchModels reads the live model catalog from the Qoder gateway.
func FetchModels(ctx context.Context, mgr *Manager, cred *Credential, proxyURL string) ([]ModelEntry, error) {
	if mgr == nil {
		mgr = DefaultManager
	}
	b := mgr.BridgeFor(cred, proxyURL)
	if b == nil {
		return nil, fmt.Errorf("Qoder credential is empty")
	}
	if err := b.EnsureFresh(ctx); err != nil {
		return nil, err
	}
	mctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := qauth.FetchModelCatalog(mctx, b.Session(), b.region, b.proxyURL)
	if err != nil {
		return nil, fmt.Errorf("Qoder model catalog: %w", err)
	}
	scene, ok := raw["chat"].([]any)
	if !ok {
		return nil, fmt.Errorf("Qoder model catalog is empty")
	}
	out := make([]ModelEntry, 0, len(scene))
	for _, item := range scene {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		key, _ := m["key"].(string)
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		name, _ := m["display_name"].(string)
		if name == "" {
			name, _ = m["displayName"].(string)
		}
		out = append(out, ModelEntry{Key: key, Name: name, Credits: CreditsOf(m)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("Qoder model catalog is empty")
	}
	return out, nil
}

// CreditsOf renders the pricing multiplier label of a catalog entry.
func CreditsOf(m map[string]any) string {
	if c, _ := m["credits"].(string); strings.TrimSpace(c) != "" {
		return c
	}
	factor, hasFactor := 0.0, false
	switch v := m["price_factor"].(type) {
	case float64:
		factor, hasFactor = v, true
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			factor, hasFactor = f, true
		}
	}
	if hasFactor && factor > 0 {
		return strconv.FormatFloat(factor, 'f', -1, 64) + "x"
	}
	if free, _ := m["is_free"].(bool); free {
		return "免费"
	}
	return ""
}

// ParseCatalog decodes a cached catalog stored in a credential document.
func ParseCatalog(raw json.RawMessage) []ModelEntry {
	if len(raw) == 0 {
		return nil
	}
	var out []ModelEntry
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

// EncodeCatalog serializes a catalog for storage in the credential document.
func EncodeCatalog(entries []ModelEntry) json.RawMessage {
	raw, err := json.Marshal(entries)
	if err != nil {
		return nil
	}
	return raw
}
