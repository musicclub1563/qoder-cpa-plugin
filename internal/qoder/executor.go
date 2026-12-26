package qoder

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
)

// StreamChunk is one output chunk of a streaming execution.
type StreamChunk struct {
	Payload []byte
	Err     error
}

// Execute runs a non-streaming request by aggregating the upstream stream.
func Execute(ctx context.Context, mgr *Manager, cred *Credential, model string, body []byte, proxyURL string) ([]byte, error) {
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
	requested := TrimModelPrefix(model)
	catalog := ParseCatalog(cred.ModelCatalog)
	if len(catalog) == 0 {
		if fetched, fetchErr := FetchModels(ctx, mgr, cred, proxyURL); fetchErr == nil {
			catalog = fetched
		}
	}
	plain := BuildChatBody(body, ResolveModel(requested, catalog))
	raw, err := json.Marshal(plain)
	if err != nil {
		return nil, err
	}
	acc := NewAccumulator(requested)
	err = qauth.OpenStreamLines(ctx, b.Session(), qauth.ChatURL(b.region), raw, nil, b.proxyURL, func(line string) error {
		frame, done, ferr := ParseUpstreamLine(line)
		if ferr != nil {
			return ferr
		}
		if done {
			return qauth.ErrStreamStop
		}
		if frame != nil {
			acc.Add(frame)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !acc.received {
		return nil, fmt.Errorf("Qoder returned an empty response")
	}
	return acc.Final(), nil
}

// ExecuteStream runs a streaming request and yields raw OpenAI
// chat.completion.chunk JSON payloads (without the SSE "data:" prefix).
func ExecuteStream(ctx context.Context, mgr *Manager, cred *Credential, model string, body []byte, proxyURL string) (<-chan StreamChunk, error) {
	if mgr == nil {
		mgr = DefaultManager
	}
	b := mgr.BridgeFor(cred, proxyURL)
	if b == nil {
		return nil, fmt.Errorf("Qoder credential is empty")
	}
	// Resolve the session before returning the channel so auth/session errors
	// surface as a normal request error and let CPA fail over or refresh.
	if err := b.EnsureFresh(ctx); err != nil {
		return nil, err
	}
	requested := TrimModelPrefix(model)
	catalog := ParseCatalog(cred.ModelCatalog)
	if len(catalog) == 0 {
		if fetched, fetchErr := FetchModels(ctx, mgr, cred, proxyURL); fetchErr == nil {
			catalog = fetched
		}
	}
	plain := BuildChatBody(body, ResolveModel(requested, catalog))
	raw, err := json.Marshal(plain)
	if err != nil {
		return nil, err
	}
	out := make(chan StreamChunk, 16)
	go func() {
		defer close(out)
		encoder := newStreamEncoder(requested)
		sent := false
		err := qauth.OpenStreamLines(ctx, b.Session(), qauth.ChatURL(b.region), raw, nil, b.proxyURL, func(line string) error {
			frame, done, ferr := ParseUpstreamLine(line)
			if ferr != nil {
				return ferr
			}
			if done {
				return qauth.ErrStreamStop
			}
			if frame == nil {
				return nil
			}
			chunk := encoder.Chunk(frame)
			if len(chunk) == 0 {
				return nil
			}
			sent = true
			select {
			case out <- StreamChunk{Payload: chunk}:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		if err == nil && !sent {
			err = fmt.Errorf("Qoder returned an empty response")
		}
		if err != nil {
			select {
			case out <- StreamChunk{Err: err}:
			case <-ctx.Done():
			}
		}
	}()
	return out, nil
}

// RefreshOAuth rotates an OAuth credential's device token when it is close to
// expiry. PAT credentials never rotate; changed is false for them.
func RefreshOAuth(ctx context.Context, cred *Credential, proxyURL string) (bool, error) {
	if cred == nil || NormalizeAuthMethod(cred) != "oauth" {
		return false, nil
	}
	refreshToken := strings.TrimSpace(cred.RefreshToken)
	if refreshToken == "" {
		return false, fmt.Errorf("Qoder OAuth credential has no refresh token")
	}
	expiresAt, err := time.Parse(time.RFC3339, strings.TrimSpace(cred.ExpiresAt))
	if err == nil && time.Now().UTC().Add(20*time.Minute).Before(expiresAt) {
		// Still fresh; ask the caller to renew only when close to expiry.
		return false, nil
	}
	region := qauth.RegionByName(cred.Region)
	access, newRefresh, exp, err := qauth.RefreshDeviceToken(ctx, region, refreshToken, proxyURL)
	if err != nil {
		return false, err
	}
	cred.AccessToken = access
	if strings.TrimSpace(newRefresh) != "" {
		cred.RefreshToken = newRefresh
	}
	cred.ExpiresAt = exp.UTC().Format(time.RFC3339)
	return true, nil
}
