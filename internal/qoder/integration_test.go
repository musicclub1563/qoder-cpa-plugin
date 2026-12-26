package qoder

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
)

type fakeQoder struct {
	mu          sync.Mutex
	claimed     map[string]bool
	lastChat    map[string]any
	quotaBearer string
	jobTokens   int
	claims      int
	events      []string
}

func (f *fakeQoder) record(event string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
}

func newFakeQoderServer(t *testing.T) (*httptest.Server, *fakeQoder) {
	t.Helper()
	fake := &fakeQoder{claimed: map[string]bool{"c2": true}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/algo/api/v3/user/jobToken":
			fake.handleJobToken(t, w, r)
		case r.URL.Path == "/algo/api/v3/user/status":
			fake.mu.Lock()
			fake.quotaBearer = "status"
			fake.mu.Unlock()
			writeJSON(w, map[string]any{
				"userType": "personal_standard", "plan": "PLAN_FREE", "userTag": "Free",
				"nextResetAt": time.Now().Add(24 * time.Hour).UnixMilli(),
			})
		case r.URL.Path == "/api/v1/jobToken/exchange":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if strings.TrimSpace(body["personal_token"]) == "" {
				http.Error(w, `{"error":"missing personal_token"}`, http.StatusBadRequest)
				return
			}
			writeJSON(w, map[string]any{"token": "open-token", "refresh_token": "open-refresh", "expires_in": 3600000})
		case r.URL.Path == "/api/v2/quota/usage":
			bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			fake.mu.Lock()
			fake.quotaBearer = bearer
			fake.mu.Unlock()
			if bearer != "sec-token" && bearer != "access-token" && bearer != "open-token" {
				http.Error(w, `{"error":"bad bearer"}`, http.StatusUnauthorized)
				return
			}
			writeJSON(w, map[string]any{
				"userId": "u-int", "userType": "personal_standard", "usageType": "plan",
				"totalUsagePercentage": 0.25, "isQuotaExceeded": false,
				"expiresAt":  time.Now().Add(24 * time.Hour).UnixMilli(),
				"userQuota":  map[string]any{"total": 100, "used": 25, "remaining": 75, "percentage": 0.25, "unit": "credits"},
				"addOnQuota": map[string]any{"total": 50, "used": 10, "remaining": 40, "percentage": 0.2, "unit": "credits"},
			})
		case r.URL.Path == "/algo/api/v2/model/list":
			if !strings.HasPrefix(r.Header.Get("authorization"), "Bearer COSY.") || r.Header.Get("cosy-user") != "u-int" {
				http.Error(w, "unsigned model list request", http.StatusUnauthorized)
				return
			}
			writeJSON(w, map[string]any{"chat": []any{
				map[string]any{"key": "auto", "display_name": "Auto", "price_factor": 1},
				map[string]any{"key": "qwen3.5-plus", "display_name": "Qwen3.5 Plus", "price_factor": 0.5, "is_free": true},
				map[string]any{"key": "qmodel_38max", "display_name": "Qwen3.8-Max", "price_factor": 2},
			}})
		case r.URL.Path == "/sash/api/v1/me/campaigns":
			fake.handleCampaigns(t, w, r)
		case strings.HasPrefix(r.URL.Path, "/sash/api/v1/me/campaigns/") && strings.HasSuffix(r.URL.Path, "/claim"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/sash/api/v1/me/campaigns/"), "/claim")
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer sec-token" {
				http.Error(w, "bad claim request", http.StatusBadRequest)
				return
			}
			if r.Header.Get("Cosy-MachineId") == "" || r.Header.Get("Cosy-MachineType") == "" || r.Header.Get("Cosy-MachineCode") == "" {
				http.Error(w, "missing machine headers", http.StatusBadRequest)
				return
			}
			fake.mu.Lock()
			fake.claimed[id] = true
			fake.claims++
			fake.mu.Unlock()
			fake.record("claim:" + id)
			writeJSON(w, map[string]any{"success": true})
		case r.URL.Path == "/algo/api/v2/service/pro/sse/agent_chat_generation":
			fake.handleChat(t, w, r)
		default:
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, fake
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeQoder) handleJobToken(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	raw, _ := io.ReadAll(r.Body)
	plain, err := qauth.Decode(string(raw))
	if err != nil {
		http.Error(w, "bad cosy encoding", http.StatusBadRequest)
		return
	}
	var outer struct {
		Payload string `json:"payload"`
	}
	if json.Unmarshal(plain, &outer) != nil {
		http.Error(w, "bad outer payload", http.StatusBadRequest)
		return
	}
	var inner struct {
		PersonalToken string `json:"personalToken"`
	}
	if json.Unmarshal([]byte(outer.Payload), &inner) != nil || inner.PersonalToken == "" {
		http.Error(w, "missing personalToken", http.StatusBadRequest)
		return
	}
	if r.Header.Get("cosy-machineid") == "" || r.Header.Get("signature") == "" || r.Header.Get("cosy-machinetoken") == "" {
		http.Error(w, "missing cosy headers", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.jobTokens++
	f.mu.Unlock()
	f.record("jobToken")
	writeJSON(w, map[string]any{
		"id": "u-int", "name": "集成号", "securityOauthToken": "sec-token", "refreshToken": "ref-token",
		"expireTime": time.Now().Add(2 * time.Hour).UnixMilli(),
	})
}

func (f *fakeQoder) handleCampaigns(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer sec-token" {
		http.Error(w, "bad campaigns request", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	items := make([]any, 0, len(f.claimed))
	for _, id := range []string{"c1", "c2"} {
		status := "CLAIMABLE"
		if f.claimed[id] {
			status = "CLAIMED"
		}
		items = append(items, map[string]any{"campaignId": id, "actionType": "CLAIM_BENEFIT", "claimStatus": status})
	}
	f.mu.Unlock()
	writeJSON(w, map[string]any{"data": map[string]any{"campaignList": items}})
}

func (f *fakeQoder) handleChat(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("authorization"), "Bearer COSY.") || r.Header.Get("cosy-machineos") == "" || r.Header.Get("cosy-machinehostname") == "" {
		http.Error(w, "bad chat headers", http.StatusUnauthorized)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	plain, err := qauth.Decode(string(raw))
	if err != nil {
		http.Error(w, "bad cosy body", http.StatusBadRequest)
		return
	}
	var body map[string]any
	if json.Unmarshal(plain, &body) != nil {
		http.Error(w, "bad chat json", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.lastChat = body
	f.mu.Unlock()
	f.record("chat")
	w.Header().Set("Content-Type", "text/event-stream")
	flusher, _ := w.(http.Flusher)
	lines := []string{
		`data: {"body":"{\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"你好\"}}]}"}`,
		`data: {"body":"{\"choices\":[{\"delta\":{\"reasoning_content\":\"思考\"}}]}"}`,
		`data: {"body":"{\"choices\":[{\"delta\":{\"content\":\"！\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":3,\"total_tokens\":15}}","statusCodeValue":200}`,
		`data: {"body":"[DONE]"}`,
	}
	for _, line := range lines {
		fmt.Fprintln(w, line)
		if flusher != nil {
			flusher.Flush()
		}
	}
}

func TestIntegrationPATFlows(t *testing.T) {
	srv, fake := newFakeQoderServer(t)
	origCN := *qauth.CN
	origGlobal := *qauth.Global
	t.Cleanup(func() {
		*qauth.CN = origCN
		*qauth.Global = origGlobal
	})
	for _, region := range []*qauth.RegionConfig{qauth.CN, qauth.Global} {
		region.Website = srv.URL
		region.Origin = srv.URL
		region.AuthBase = srv.URL
		region.ChatBase = srv.URL
		region.OpenAPIBase = srv.URL
	}

	cred := &Credential{AuthMethod: "pat", Region: "cn", PAT: "pat-integration-1234567890", UID: "u-int"}
	mgr := NewManager()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	quota, err := FetchQuota(ctx, mgr, cred, "")
	if err != nil {
		t.Fatalf("FetchQuota: %v", err)
	}
	if quota.Total != 150 || quota.Used != 35 || quota.Remaining != 115 {
		t.Fatalf("quota sums wrong: %+v", quota)
	}
	if quota.UserTag != "Free" || quota.Plan != "PLAN_FREE" || quota.UserType != "personal_standard" {
		t.Fatalf("quota plan fields wrong: %+v", quota)
	}
	if quota.ExpiresAtMs <= 0 || quota.IsQuotaExceeded {
		t.Fatalf("quota meta wrong: %+v", quota)
	}
	if fake.quotaBearer != "sec-token" {
		t.Fatalf("CN quota bearer = %q, want security token", fake.quotaBearer)
	}
	if fake.jobTokens != 1 {
		t.Fatalf("jobToken exchanges = %d, want 1 (cached)", fake.jobTokens)
	}

	status, err := CheckinStatus(ctx, mgr, cred, "")
	if err != nil {
		t.Fatalf("CheckinStatus: %v", err)
	}
	if status.Claimed != 1 || status.Claimable != 1 {
		t.Fatalf("probe counts wrong: %+v", status)
	}

	first, err := Checkin(ctx, mgr, cred, "")
	if err != nil {
		t.Fatalf("Checkin: %v", err)
	}
	if !first.OK || first.Already || first.Earned != 1 || first.Claimable != 0 || !strings.Contains(first.Message, "签到成功") {
		t.Fatalf("first checkin wrong: %+v", first)
	}
	if fake.claims != 1 {
		t.Fatalf("claims = %d, want 1", fake.claims)
	}
	second, err := Checkin(ctx, mgr, cred, "")
	if err != nil {
		t.Fatalf("second Checkin: %v", err)
	}
	if !second.OK || !second.Already || second.Earned != 0 || second.Message != "今日已签到" {
		t.Fatalf("second checkin wrong: %+v", second)
	}
	after, err := CheckinStatus(ctx, mgr, cred, "")
	if err != nil {
		t.Fatalf("CheckinStatus after: %v", err)
	}
	if after.Claimable != 0 || after.Claimed != 2 || !after.Already {
		t.Fatalf("probe after claim wrong: %+v", after)
	}

	models, err := FetchModels(ctx, mgr, cred, "")
	if err != nil {
		t.Fatalf("FetchModels: %v", err)
	}
	if len(models) != 3 || models[1].Key != "qwen3.5-plus" || models[1].Credits != "0.5x" || models[0].Credits != "1x" {
		t.Fatalf("models wrong: %+v", models)
	}
	if models[2].Key != "qmodel_38max" || models[2].Name != "Qwen3.8-Max" || models[2].Credits != "2x" {
		t.Fatalf("display-name model entry wrong: %+v", models[2])
	}
	if ids := ModelIDs(models); ids[0] != "Auto" || ids[1] != "Qwen3.5-Plus" || ids[2] != "Qwen3.8-Max" {
		t.Fatalf("friendly model IDs wrong: %+v", ids)
	}
	cred.ModelCatalog = EncodeCatalog(models)

	openAIReq := []byte(`{"model":"qoder/qwen3.5-plus","messages":[{"role":"system","content":"sys"},{"role":"user","content":"say hi"}],"max_tokens":128}`)
	payload, err := Execute(ctx, mgr, cred, "qoder/qwen3.5-plus", openAIReq, "")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var completion map[string]any
	if err := json.Unmarshal(payload, &completion); err != nil {
		t.Fatalf("Execute output not JSON: %v (%s)", err, payload)
	}
	if completion["object"] != "chat.completion" || completion["model"] != "qwen3.5-plus" {
		t.Fatalf("completion envelope wrong: %+v", completion)
	}
	choice := completion["choices"].([]any)[0].(map[string]any)
	msg := choice["message"].(map[string]any)
	if msg["content"] != "你好！" || msg["reasoning_content"] != "思考" || choice["finish_reason"] != "stop" {
		t.Fatalf("completion message wrong: %+v", msg)
	}
	if completion["usage"].(map[string]any)["total_tokens"].(float64) != 15 {
		t.Fatalf("completion usage wrong: %v", completion["usage"])
	}
	fake.mu.Lock()
	chatBody := fake.lastChat
	fake.mu.Unlock()
	if chatBody["model_config"].(map[string]any)["key"] != "qwen3.5-plus" {
		t.Fatalf("upstream model key wrong: %+v", chatBody["model_config"])
	}
	if chatBody["system"] != "sys" {
		t.Fatalf("upstream system wrong: %v", chatBody["system"])
	}
	if params := chatBody["parameters"].(map[string]any); params["max_tokens"].(float64) != 128 {
		t.Fatalf("upstream max_tokens wrong: %v", params)
	}

	// Friendly display-name IDs are accepted as well as raw keys.
	for _, asked := range []string{"Qwen3.8-Max", "qwen3.8-max", "qoder/Qwen3.8-Max", "qmodel_38max"} {
		friendlyPayload, err := Execute(ctx, mgr, cred, asked, openAIReq, "")
		if err != nil {
			t.Fatalf("Execute(%q): %v", asked, err)
		}
		var friendlyCompletion map[string]any
		if err := json.Unmarshal(friendlyPayload, &friendlyCompletion); err != nil {
			t.Fatalf("Execute(%q) output not JSON: %v", asked, err)
		}
		fake.mu.Lock()
		lastBody := fake.lastChat
		fake.mu.Unlock()
		if lastBody["model_config"].(map[string]any)["key"] != "qmodel_38max" {
			t.Fatalf("Execute(%q) upstream key = %v, want qmodel_38max", asked, lastBody["model_config"])
		}
		wantEcho := TrimModelPrefix(asked)
		if friendlyCompletion["model"] != wantEcho {
			t.Fatalf("Execute(%q) echoed model = %v, want %v", asked, friendlyCompletion["model"], wantEcho)
		}
	}

	chunks, err := ExecuteStream(ctx, mgr, cred, "Qwen3.8-Max", openAIReq, "")
	if err != nil {
		t.Fatalf("ExecuteStream: %v", err)
	}
	var streamed []map[string]any
	var contents []string
	var sawReasoning, sawFinish, sawUsage bool
	for chunk := range chunks {
		if chunk.Err != nil {
			t.Fatalf("stream chunk error: %v", chunk.Err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(chunk.Payload, &parsed); err != nil {
			t.Fatalf("stream chunk not JSON: %v (%s)", err, chunk.Payload)
		}
		if strings.HasPrefix(string(chunk.Payload), "data:") {
			t.Fatalf("stream chunk must not carry SSE prefix: %s", chunk.Payload)
		}
		streamed = append(streamed, parsed)
		ch := parsed["choices"].([]any)[0].(map[string]any)
		delta := ch["delta"].(map[string]any)
		if c, ok := delta["content"].(string); ok {
			contents = append(contents, c)
		}
		if _, ok := delta["reasoning_content"]; ok {
			sawReasoning = true
		}
		if ch["finish_reason"] == "stop" {
			sawFinish = true
		}
		if parsed["usage"] != nil {
			sawUsage = true
		}
	}
	if len(streamed) == 0 || strings.Join(contents, "") != "你好！" {
		t.Fatalf("streamed content wrong: %q (%d chunks)", strings.Join(contents, ""), len(streamed))
	}
	if !sawReasoning || !sawFinish || !sawUsage {
		t.Fatalf("stream flags missing: reasoning=%v finish=%v usage=%v", sawReasoning, sawFinish, sawUsage)
	}
	firstDelta := streamed[0]["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)
	if firstDelta["role"] != "assistant" {
		t.Fatalf("first delta missing role: %+v", firstDelta)
	}
	if streamed[0]["model"] != "Qwen3.8-Max" {
		t.Fatalf("stream echoed model = %v, want Qwen3.8-Max", streamed[0]["model"])
	}
	fake.mu.Lock()
	streamedBody := fake.lastChat
	fake.mu.Unlock()
	if streamedBody["model_config"].(map[string]any)["key"] != "qmodel_38max" {
		t.Fatalf("stream upstream key = %v, want qmodel_38max", streamedBody["model_config"])
	}
}

func TestIntegrationGlobalPATUsesOpenAPIToken(t *testing.T) {
	srv, fake := newFakeQoderServer(t)
	origCN := *qauth.CN
	origGlobal := *qauth.Global
	t.Cleanup(func() {
		*qauth.CN = origCN
		*qauth.Global = origGlobal
	})
	for _, region := range []*qauth.RegionConfig{qauth.CN, qauth.Global} {
		region.Website = srv.URL
		region.Origin = srv.URL
		region.AuthBase = srv.URL
		region.ChatBase = srv.URL
		region.OpenAPIBase = srv.URL
	}
	cred := &Credential{AuthMethod: "pat", Region: "global", PAT: "pat-global-1234567890", UID: "u-gl"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	quota, err := FetchQuota(ctx, NewManager(), cred, "")
	if err != nil {
		t.Fatalf("global FetchQuota: %v", err)
	}
	if quota.Remaining != 115 {
		t.Fatalf("global quota wrong: %+v", quota)
	}
	if fake.quotaBearer != "open-token" {
		t.Fatalf("global quota bearer = %q, want open-token", fake.quotaBearer)
	}
}

func TestIntegrationGlobalOAuthFallsBackToAccessToken(t *testing.T) {
	srv, fake := newFakeQoderServer(t)
	origGlobal := *qauth.Global
	t.Cleanup(func() { *qauth.Global = origGlobal })
	qauth.Global.Website = srv.URL
	qauth.Global.Origin = srv.URL
	qauth.Global.AuthBase = srv.URL
	qauth.Global.ChatBase = srv.URL
	qauth.Global.OpenAPIBase = srv.URL
	cred := &Credential{AuthMethod: "oauth", Region: "global", UID: "u-gl", AccessToken: "access-token", RefreshToken: "refresh-token", ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	quota, err := FetchQuota(ctx, NewManager(), cred, "")
	if err != nil {
		t.Fatalf("global oauth FetchQuota: %v", err)
	}
	if quota.Remaining != 115 || fake.quotaBearer != "access-token" {
		t.Fatalf("global oauth quota wrong: bearer=%q quota=%+v", fake.quotaBearer, quota)
	}
}

func TestIntegrationStreamErrorMapping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_, _ = qauth.Decode(string(raw))
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"10605","message":"{\"retryAfterSeconds\":4}"}`))
	}))
	defer srv.Close()
	origCN := *qauth.CN
	t.Cleanup(func() { *qauth.CN = origCN })
	qauth.CN.Website = srv.URL
	qauth.CN.Origin = srv.URL
	qauth.CN.AuthBase = srv.URL
	qauth.CN.ChatBase = srv.URL
	qauth.CN.OpenAPIBase = srv.URL
	cred := &Credential{AuthMethod: "pat", Region: "cn", PAT: "pat-busy-1234567890", UID: "u-busy"}
	_, err := Execute(context.Background(), NewManager(), cred, "auto", []byte(`{"messages":[{"role":"user","content":"hi"}]}`), "")
	if err == nil {
		t.Fatal("expected busy error")
	}
	var busy *qauth.BusyError
	if !asBusy(err, &busy) {
		t.Fatalf("error is not BusyError: %T %v", err, err)
	}
	if busy.StatusCode() != 429 || busy.RetryAfter() == nil || busy.RetryAfter().Seconds() != 4 {
		t.Fatalf("busy mapping wrong: %+v", busy)
	}
}

func asBusy(err error, target **qauth.BusyError) bool {
	for err != nil {
		if b, ok := err.(*qauth.BusyError); ok {
			*target = b
			return true
		}
		type unwrapper interface{ Unwrap() error }
		if u, ok := err.(unwrapper); ok {
			err = u.Unwrap()
			continue
		}
		return false
	}
	return false
}
