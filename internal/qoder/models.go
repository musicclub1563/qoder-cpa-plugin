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

// ModelIDs returns the external model ID for each catalog entry. The ID is
// the Qoder display name itself (for example "Qwen3.8-Max" stays
// "Qwen3.8-Max"); whitespace runs inside a display name become "-" so IDs stay
// shell friendly ("Step 5" becomes "Step-5"). When two entries would map to the
// same ID, later entries fall back to their raw key so every ID stays unique.
func ModelIDs(entries []ModelEntry) []string {
	ids := make([]string, len(entries))
	seen := make(map[string]bool, len(entries))
	for i, entry := range entries {
		id := ModelID(entry)
		if seen[strings.ToLower(id)] {
			id = strings.TrimSpace(entry.Key)
			if id == "" || seen[strings.ToLower(id)] {
				id = ModelID(entry) + "-" + strconv.Itoa(i)
			}
		}
		seen[strings.ToLower(id)] = true
		ids[i] = id
	}
	return ids
}

// ModelID returns the single friendly ID of an entry.
func ModelID(entry ModelEntry) string {
	base := strings.TrimSpace(entry.Name)
	if base == "" {
		base = strings.TrimSpace(entry.Key)
	}
	id := sanitizeModelID(base)
	if id == "" {
		id = sanitizeModelID(entry.Key)
	}
	if id == "" {
		id = "qoder-model"
	}
	return id
}

func sanitizeModelID(value string) string {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return ""
	}
	return strings.Join(fields, "-")
}

// ResolveModel maps a requested model name to the upstream model key. It
// accepts the friendly slug (case-insensitive), the display name as returned
// by Qoder, the raw upstream key, and an optional "qoder/" prefix. Unknown
// names are passed through unchanged (prefix stripped).
func ResolveModel(model string, entries []ModelEntry) string {
	cleaned := TrimModelPrefix(model)
	if cleaned == "" || len(entries) == 0 {
		return cleaned
	}
	lower := strings.ToLower(cleaned)
	ids := ModelIDs(entries)
	for i, id := range ids {
		if strings.ToLower(id) == lower && strings.TrimSpace(entries[i].Key) != "" {
			return strings.TrimSpace(entries[i].Key)
		}
	}
	for _, entry := range entries {
		if name := strings.ToLower(strings.TrimSpace(entry.Name)); name != "" && name == lower && strings.TrimSpace(entry.Key) != "" {
			return strings.TrimSpace(entry.Key)
		}
	}
	for _, entry := range entries {
		if key := strings.ToLower(strings.TrimSpace(entry.Key)); key != "" && key == lower {
			return strings.TrimSpace(entry.Key)
		}
	}
	return cleaned
}
