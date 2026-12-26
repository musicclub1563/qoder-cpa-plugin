package qoder

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
)

func TestBuildChatBody(t *testing.T) {
	req := []byte(`{
		"model": "qoder/qwen3.5-plus",
		"messages": [
			{"role": "system", "content": "You are helpful."},
			{"role": "developer", "content": [{"type":"text","text":"Be brief."}]},
			{"role": "user", "content": [{"type":"text","text":"天气怎么样"}]},
			{"role": "assistant", "content": "", "tool_calls": [{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"SH\"}"}}]},
			{"role": "tool", "tool_call_id": "call_1", "name": "get_weather", "content": "晴 25C"}
		],
		"tools": [{"type":"function","function":{"name":"get_weather","parameters":{"type":"object"}}}],
		"max_completion_tokens": 4096,
		"temperature": 0.3,
		"enable_thinking": false
	}`)
	body := BuildChatBody(req, "qoder/qwen3.5-plus")
	mc := body["model_config"].(map[string]any)
	if mc["key"] != "qwen3.5-plus" {
		t.Fatalf("model key = %v", mc["key"])
	}
	if body["system"] != "You are helpful.\n\nBe brief." {
		t.Fatalf("system = %q", body["system"])
	}
	if body["stream"] != true || body["session_type"] != "qodercli" || body["agent_id"] != "agent_common" {
		t.Fatalf("unexpected envelope fields: %v", body["session_type"])
	}
	params := body["parameters"].(map[string]any)
	if params["max_tokens"] != int64(4096) {
		t.Fatalf("max_tokens = %v", params["max_tokens"])
	}
	if params["enable_thinking"] != false {
		t.Fatalf("enable_thinking = %v", params["enable_thinking"])
	}
	msgs := body["messages"].([]map[string]any)
	if len(msgs) != 4 {
		t.Fatalf("messages len = %d, want 4 (system + user + assistant + tool)", len(msgs))
	}
	if msgs[0]["role"] != "system" || msgs[1]["role"] != "user" || msgs[1]["content"] != "天气怎么样" {
		t.Fatalf("unexpected leading messages: %+v", msgs[:2])
	}
	for _, m := range msgs {
		if m["role"] == "system" || m["role"] == "developer" {
			if m["role"] != "system" {
				t.Fatalf("developer message not merged: %+v", m)
			}
		}
	}
	assistant := msgs[2]
	if assistant["role"] != "assistant" || assistant["tool_calls"] == nil {
		t.Fatalf("assistant tool_calls lost: %+v", assistant)
	}
	toolMsg := msgs[3]
	if toolMsg["role"] != "tool" || toolMsg["tool_call_id"] != "call_1" || toolMsg["name"] != "get_weather" {
		t.Fatalf("tool message metadata lost: %+v", toolMsg)
	}
	ctx := body["chat_context"].(map[string]any)
	if ctx["text"].(map[string]any)["text"] != "天气怎么样" {
		t.Fatalf("prompt text wrong: %+v", ctx["text"])
	}
	tools := body["tools"].(json.RawMessage)
	if !strings.Contains(string(tools), "get_weather") {
		t.Fatalf("tools not passed through: %s", tools)
	}
	if biz := body["business"].(map[string]any); biz["product"] != "cli" || biz["version"] != qauth.CosyVersion {
		t.Fatalf("business block wrong: %+v", biz)
	}
}

func TestBuildChatBodyDefaults(t *testing.T) {
	body := BuildChatBody([]byte(`{}`), "")
	if body["model_config"].(map[string]any)["key"] != "auto" {
		t.Fatalf("default model key = %v", body["model_config"])
	}
	msgs := body["messages"].([]map[string]any)
	if len(msgs) != 1 || msgs[0]["content"] != "ping" {
		t.Fatalf("default messages = %+v", msgs)
	}
	if body["parameters"].(map[string]any)["max_tokens"] != int64(32000) {
		t.Fatalf("default max_tokens = %v", body["parameters"])
	}
	if string(body["tools"].(json.RawMessage)) != "[]" {
		t.Fatalf("default tools = %s", body["tools"])
	}
}

func TestParseUpstreamLineStringBody(t *testing.T) {
	line := `data: {"body":"{\"choices\":[{\"delta\":{\"content\":\"你好\",\"reasoning_content\":\"思考\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"weather\",\"arguments\":\"{\\\"city\\\"\"}}]},\"finish_reason\":null}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}","statusCodeValue":200}`
	frame, done, err := ParseUpstreamLine(line)
	if err != nil || done || frame == nil {
		t.Fatalf("parse failed: frame=%v done=%v err=%v", frame, done, err)
	}
	if frame.Content != "你好" || frame.Reasoning != "思考" {
		t.Fatalf("content/reasoning wrong: %+v", frame)
	}
	if len(frame.ToolCalls) == 0 || !strings.Contains(string(frame.ToolCalls), "weather") {
		t.Fatalf("tool calls missing: %s", frame.ToolCalls)
	}
	if len(frame.Usage) == 0 {
		t.Fatalf("usage missing")
	}
}

func TestParseUpstreamLineTerminalsAndErrors(t *testing.T) {
	if _, done, _ := ParseUpstreamLine(`data: {"body":"[DONE]"}`); !done {
		t.Fatal("enveloped [DONE] not terminal")
	}
	if _, done, _ := ParseUpstreamLine(`data: [DONE]`); !done {
		t.Fatal("bare [DONE] not terminal")
	}
	if _, done, _ := ParseUpstreamLine(`event:finish`); !done {
		t.Fatal("finish event not terminal")
	}
	if frame, done, err := ParseUpstreamLine(`data: {"body":{"choices":[{"message":{"content":"全量"}}]}}`); err != nil || done || frame == nil || frame.Content != "全量" {
		t.Fatalf("object body/message frame wrong: %+v %v %v", frame, done, err)
	}
	if _, _, err := ParseUpstreamLine(`data: {"body":"{\"error\":{\"message\":\"模型不可用\"}}","statusCodeValue":200}`); err == nil || !strings.Contains(err.Error(), "模型不可用") {
		t.Fatalf("error frame not surfaced: %v", err)
	}
	if frame, done, err := ParseUpstreamLine(`data: {"body":"{\"success\":false,\"msgCode\":500,\"message\":\"Internal Error\"}","statusCodeValue":200}`); err == nil || frame != nil || done {
		t.Fatalf("bare error frame not surfaced: frame=%v done=%v err=%v", frame, done, err)
	}
	for _, ignored := range []string{"", ": comment", "event:ping", "data: not-json", `data: {"foo":"bar"}`} {
		if frame, done, err := ParseUpstreamLine(ignored); err != nil || done || frame != nil {
			t.Fatalf("line %q produced %v/%v/%v", ignored, frame, done, err)
		}
	}
}

func TestStreamEncoderAndAccumulator(t *testing.T) {
	frames := []*UpstreamFrame{
		{Content: "你好", Reasoning: "想"},
		{ToolCalls: json.RawMessage(`[{"index":0,"id":"call_1","type":"function","function":{"name":"weather","arguments":"{\"city\":"}}]`)},
		{ToolCalls: json.RawMessage(`[{"index":0,"function":{"arguments":"\"SH\"}"}}]`)},
		{Content: "！", Finish: "tool_calls", Usage: json.RawMessage(`{"prompt_tokens":10,"completion_tokens":5}`)},
	}
	enc := newStreamEncoder("qwen3.5-plus")
	var firstChunk map[string]any
	for i, frame := range frames {
		raw := enc.Chunk(frame)
		if len(raw) == 0 {
			t.Fatalf("frame %d emitted empty chunk", i)
		}
		var chunk map[string]any
		if err := json.Unmarshal(raw, &chunk); err != nil {
			t.Fatalf("chunk %d not JSON: %v", i, err)
		}
		if chunk["object"] != "chat.completion.chunk" || chunk["model"] != "qwen3.5-plus" {
			t.Fatalf("chunk %d metadata wrong: %+v", i, chunk)
		}
		if i == 0 {
			firstChunk = chunk
		}
	}
	delta := firstChunk["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)
	if delta["role"] != "assistant" || delta["content"] != "你好" || delta["reasoning_content"] != "想" {
		t.Fatalf("first delta wrong: %+v", delta)
	}
	if _, hasRole := firstChunk["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)["role"]; !hasRole {
		t.Fatal("role missing in first chunk")
	}
	if raw := enc.Chunk(frames[1]); strings.Contains(string(raw), `"role"`) {
		t.Fatalf("role repeated on second chunk: %s", raw)
	}

	acc := NewAccumulator("qwen3.5-plus")
	for _, frame := range frames {
		acc.Add(frame)
	}
	var final map[string]any
	if err := json.Unmarshal(acc.Final(), &final); err != nil {
		t.Fatalf("final not JSON: %v", err)
	}
	if final["object"] != "chat.completion" {
		t.Fatalf("final object = %v", final["object"])
	}
	choice := final["choices"].([]any)[0].(map[string]any)
	message := choice["message"].(map[string]any)
	if message["content"] != "你好！" || message["reasoning_content"] != "想" {
		t.Fatalf("aggregated message wrong: %+v", message)
	}
	if choice["finish_reason"] != "tool_calls" {
		t.Fatalf("finish_reason = %v", choice["finish_reason"])
	}
	calls := message["tool_calls"].([]any)
	call := calls[0].(map[string]any)
	fn := call["function"].(map[string]any)
	if call["id"] != "call_1" || fn["name"] != "weather" || fn["arguments"] != `{"city":"SH"}` {
		t.Fatalf("aggregated tool call wrong: %+v", call)
	}
	if final["usage"] == nil {
		t.Fatal("usage lost")
	}
}

func TestAccumulatorDefaultsFinish(t *testing.T) {
	acc := NewAccumulator("m")
	acc.Add(&UpstreamFrame{Content: "hi"})
	var final map[string]any
	if err := json.Unmarshal(acc.Final(), &final); err != nil {
		t.Fatal(err)
	}
	if final["choices"].([]any)[0].(map[string]any)["finish_reason"] != "stop" {
		t.Fatalf("default finish_reason missing: %+v", final["choices"])
	}
}

func TestNormalizeCredentialAndFilename(t *testing.T) {
	cred := &Credential{AuthMethod: "PAT", Region: "INTL", PAT: "pat-1234567890abcdef"}
	if err := NormalizeCredential(cred); err != nil {
		t.Fatalf("normalize pat: %v", err)
	}
	if cred.AuthMethod != "pat" || cred.Region != "global" || cred.UID == "" || cred.Type != "qoder" {
		t.Fatalf("normalized pat wrong: %+v", cred)
	}
	name := FileName(cred)
	if !strings.HasPrefix(name, "qoder-pat-") || !strings.HasSuffix(name, ".json") || strings.ContainsAny(name, `/\`) {
		t.Fatalf("file name = %q", name)
	}
	second := &Credential{AuthMethod: "pat", Region: "cn", PAT: "pat-1234567890abcdef"}
	if err := NormalizeCredential(second); err != nil {
		t.Fatal(err)
	}
	if name != FileName(second) {
		t.Fatalf("file name not stable across normalization: %q vs %q", name, FileName(second))
	}

	missing := &Credential{AuthMethod: "pat"}
	if err := NormalizeCredential(missing); err == nil {
		t.Fatal("missing PAT accepted")
	}
	short := &Credential{AuthMethod: "pat", PAT: "short"}
	if err := NormalizeCredential(short); err == nil {
		t.Fatal("short PAT accepted")
	}

	oauth := &Credential{
		AuthMethod: "oauth", Region: "cn", UID: "u-1", Nickname: "小明", Email: "Ming@Example.com",
		AccessToken: "tok", RefreshToken: "ref", ExpiresAt: "2026-12-30T12:00:00",
	}
	if err := NormalizeCredential(oauth); err != nil {
		t.Fatalf("normalize oauth: %v", err)
	}
	if oauth.Type != "qoder" || oauth.AuthMethod != "oauth" || oauth.Region != "cn" {
		t.Fatalf("normalized oauth wrong: %+v", oauth)
	}
	if oauth.ExpiresAt != "2026-12-30T12:00:00Z" {
		t.Fatalf("expires_at normalized = %q", oauth.ExpiresAt)
	}
	if DisplayName(oauth) != "小明" || IdentityLabel(oauth) != "ming@example.com" {
		t.Fatalf("display/identity wrong: %q / %q", DisplayName(oauth), IdentityLabel(oauth))
	}
	if fn := FileName(oauth); !strings.HasPrefix(fn, "qoder-oauth-ming-example.com") {
		t.Fatalf("oauth file name = %q", fn)
	}
	empty := &Credential{AuthMethod: "oauth", Region: "global"}
	if err := NormalizeCredential(empty); err == nil {
		t.Fatal("oauth without tokens accepted")
	}
}

func TestCredentialFromDeviceFlow(t *testing.T) {
	flow := &qauth.QoderCredential{
		Region: "global", UID: "", AccessToken: "access-token-value", RefreshToken: "refresh-token-value",
		ExpiresAt: "2026-12-31T00:00:00Z", Nickname: "Tester",
	}
	cred := CredentialFromDeviceFlow(flow)
	if cred == nil || cred.AuthMethod != "oauth" || cred.Region != "global" || cred.Type != "qoder" {
		t.Fatalf("converted credential wrong: %+v", cred)
	}
	if cred.UID == "" || !strings.HasPrefix(cred.UID, "q-") {
		t.Fatalf("uid not derived: %q", cred.UID)
	}
	if err := NormalizeCredential(cred); err != nil {
		t.Fatalf("normalize converted credential: %v", err)
	}
}

func TestCreditsAndCatalog(t *testing.T) {
	cases := []struct {
		item map[string]any
		want string
	}{
		{map[string]any{"credits": "2x"}, "2x"},
		{map[string]any{"price_factor": 0.65}, "0.65x"},
		{map[string]any{"price_factor": "1.5"}, "1.5x"},
		{map[string]any{"is_free": true}, "免费"},
		{map[string]any{}, ""},
	}
	for _, tc := range cases {
		if got := CreditsOf(tc.item); got != tc.want {
			t.Fatalf("CreditsOf(%v) = %q, want %q", tc.item, got, tc.want)
		}
	}
	entries := []ModelEntry{{Key: "auto", Name: "Auto", Credits: "1x"}, {Key: "qwen3.5-plus", Name: "Qwen3.5 Plus", Credits: "0.5x"}}
	raw := EncodeCatalog(entries)
	parsed := ParseCatalog(raw)
	if len(parsed) != 2 || parsed[0].Key != "auto" || parsed[1].Credits != "0.5x" {
		t.Fatalf("catalog roundtrip wrong: %+v", parsed)
	}
	if ParseCatalog(nil) != nil || ParseCatalog(json.RawMessage("not-json")) != nil {
		t.Fatal("invalid catalog should be nil")
	}
}

func TestBridgeIdentityStable(t *testing.T) {
	cred := &Credential{AuthMethod: "pat", Region: "cn", PAT: "pat-1234567890abcdef", UID: "u1"}
	mgr := NewManager()
	first := mgr.BridgeFor(cred, "")
	second := mgr.BridgeFor(cred, "")
	if first != second {
		t.Fatal("bridge cache did not reuse the same credential")
	}
	if first.machineID != second.machineID || first.machineToken != second.machineToken || first.machineCode != second.machineCode {
		t.Fatal("machine identity unstable")
	}
	changed := *cred
	changed.PAT = "pat-ffffffffffffffff"
	third := mgr.BridgeFor(&changed, "")
	if third == first {
		t.Fatal("bridge cache reused stale PAT")
	}
	if first.machineID == third.machineID {
		t.Fatal("different PAT derived same machine id")
	}

	oauth := &Credential{AuthMethod: "oauth", Region: "global", UID: "u-9", AccessToken: "a", RefreshToken: "r"}
	b := mgr.BridgeFor(oauth, "")
	if b == nil || b.Session() == nil || b.SecurityToken() != "a" {
		t.Fatalf("oauth bridge not prepared: %+v", b)
	}
	if b.Region().Name != "global" || b.Region().ChatBase == "" {
		t.Fatalf("oauth bridge region wrong: %+v", b.Region())
	}
}

func TestTrimModelPrefix(t *testing.T) {
	if got := TrimModelPrefix("qoder/qwen3.5-plus"); got != "qwen3.5-plus" {
		t.Fatalf("trim prefix = %q", got)
	}
	if got := TrimModelPrefix("QODER/auto"); got != "auto" {
		t.Fatalf("trim uppercase prefix = %q", got)
	}
	if got := TrimModelPrefix("auto"); got != "auto" {
		t.Fatalf("plain model changed: %q", got)
	}
}

func TestModelFriendlyIDsAndResolve(t *testing.T) {
	entries := []ModelEntry{
		{Key: "qmodel_38max", Name: "Qwen3.8-Max"},
		{Key: "qfmodel", Name: "Qwen3.8-Flash"},
		{Key: "jmodel", Name: "Step 5"},
		{Key: "gmodel_latest", Name: "GLM-5.4"},
		{Key: "gfmodel", Name: "GLM-5.3-Flash"},
		{Key: "kmodel_latest", Name: "Kimi-K3.1-Pro"},
		{Key: "dmodel", Name: "DeepSeek-V4-Pro"},
		{Key: "mmodel_latest", Name: "MiniMax-M4"},
		{Key: "bare_key"},
	}
	wantIDs := []string{
		"Qwen3.8-Max", "Qwen3.8-Flash", "Step-5", "GLM-5.4", "GLM-5.3-Flash",
		"Kimi-K3.1-Pro", "DeepSeek-V4-Pro", "MiniMax-M4", "bare_key",
	}
	ids := ModelIDs(entries)
	for i, want := range wantIDs {
		if ids[i] != want {
			t.Fatalf("ModelIDs[%d] = %q, want %q", i, ids[i], want)
		}
	}
	cases := []struct {
		asked string
		want  string
	}{
		{"qwen3.8-max", "qmodel_38max"},
		{"Qwen3.8-Max", "qmodel_38max"},
		{"QWEN3.8-MAX", "qmodel_38max"},
		{"qoder/qwen3.8-max", "qmodel_38max"},
		{"qmodel_38max", "qmodel_38max"},
		{"Step 5", "jmodel"},
		{"step-5", "jmodel"},
		{"qoder/step-5", "jmodel"},
		{"glm-5.4", "gmodel_latest"},
		{"kimi-k3.1-pro", "kmodel_latest"},
		{"deepseek-v4-pro", "dmodel"},
		{"minimax-m4", "mmodel_latest"},
		{"bare_key", "bare_key"},
		{"unknown-model", "unknown-model"},
		{"qoder/unknown-model", "unknown-model"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := ResolveModel(tc.asked, entries); got != tc.want {
			t.Fatalf("ResolveModel(%q) = %q, want %q", tc.asked, got, tc.want)
		}
	}
	if got := ResolveModel("anything", nil); got != "anything" {
		t.Fatalf("ResolveModel without catalog = %q", got)
	}
	// A duplicate display name falls back to the raw key for the second entry.
	dup := []ModelEntry{{Key: "k1", Name: "Same Model"}, {Key: "k2", Name: "Same Model"}}
	dupIDs := ModelIDs(dup)
	if dupIDs[0] != "Same-Model" || dupIDs[1] != "k2" {
		t.Fatalf("duplicate IDs = %+v", dupIDs)
	}
	if got := ResolveModel("k2", dup); got != "k2" {
		t.Fatalf("fallback key resolve = %q", got)
	}
	if got := ResolveModel("Same Model", dup); got != "k1" {
		t.Fatalf("duplicate display name resolve = %q", got)
	}
}
