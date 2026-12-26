package qoder

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
)

// BuildChatBody converts an OpenAI Chat Completions request into Qoder's
// agent_chat_generation payload.
func BuildChatBody(openAIBody []byte, modelName string) map[string]any {
	var req struct {
		Model               string            `json:"model"`
		Messages            []json.RawMessage `json:"messages"`
		Tools               json.RawMessage   `json:"tools"`
		ToolChoice          json.RawMessage   `json:"tool_choice"`
		MaxTokens           *int64            `json:"max_tokens"`
		MaxCompletionTokens *int64            `json:"max_completion_tokens"`
		Temperature         *float64          `json:"temperature"`
		TopP                *float64          `json:"top_p"`
		EnableThinking      *bool             `json:"enable_thinking"`
		PresencePenalty     *float64          `json:"presence_penalty"`
		FrequencyPenalty    *float64          `json:"frequency_penalty"`
		Seed                *int64            `json:"seed"`
	}
	_ = json.Unmarshal(openAIBody, &req)

	var systemParts []string
	messages := make([]map[string]any, 0, len(req.Messages))
	prompt := ""
	for _, raw := range req.Messages {
		var m struct {
			Role             string          `json:"role"`
			Content          json.RawMessage `json:"content"`
			ToolCalls        json.RawMessage `json:"tool_calls"`
			ToolCallID       string          `json:"tool_call_id"`
			Name             string          `json:"name"`
			ReasoningContent string          `json:"reasoning_content"`
		}
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		text := contentToText(m.Content)
		role := strings.ToLower(strings.TrimSpace(m.Role))
		if role == "system" || role == "developer" {
			if text != "" {
				systemParts = append(systemParts, text)
			}
			continue
		}
		if role == "" {
			role = "user"
		}
		entry := map[string]any{"role": role, "content": text}
		switch role {
		case "assistant":
			if len(m.ToolCalls) > 0 && string(m.ToolCalls) != "null" {
				entry["tool_calls"] = m.ToolCalls
				if text == "" {
					entry["content"] = ""
				}
			}
			if strings.TrimSpace(m.ReasoningContent) != "" {
				entry["reasoning_content"] = m.ReasoningContent
			}
		case "tool", "function":
			if strings.TrimSpace(m.ToolCallID) != "" {
				entry["tool_call_id"] = m.ToolCallID
			}
			if strings.TrimSpace(m.Name) != "" {
				entry["name"] = m.Name
			}
		}
		messages = append(messages, entry)
		if role == "user" && text != "" {
			prompt = text
		}
	}
	systemText := strings.Join(systemParts, "\n\n")
	if systemText != "" {
		messages = append([]map[string]any{{"role": "system", "content": systemText}}, messages...)
	}
	if len(messages) == 0 {
		messages = []map[string]any{{"role": "user", "content": "ping"}}
	}
	if prompt == "" {
		prompt = "chat"
	}

	maxTokens := int64(32000)
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		maxTokens = *req.MaxTokens
	} else if req.MaxCompletionTokens != nil && *req.MaxCompletionTokens > 0 {
		maxTokens = *req.MaxCompletionTokens
	}
	parameters := map[string]any{"max_tokens": maxTokens}
	if req.Temperature != nil {
		parameters["temperature"] = *req.Temperature
	}
	if req.TopP != nil {
		parameters["top_p"] = *req.TopP
	}
	if req.EnableThinking != nil {
		parameters["enable_thinking"] = *req.EnableThinking
	}
	if req.PresencePenalty != nil {
		parameters["presence_penalty"] = *req.PresencePenalty
	}
	if req.FrequencyPenalty != nil {
		parameters["frequency_penalty"] = *req.FrequencyPenalty
	}
	if req.Seed != nil {
		parameters["seed"] = *req.Seed
	}
	tools := json.RawMessage("[]")
	if len(req.Tools) > 0 && string(req.Tools) != "null" {
		tools = req.Tools
	}

	key := strings.TrimSpace(modelName)
	if key == "" {
		key = strings.TrimSpace(req.Model)
	}
	key = TrimModelPrefix(key)
	if key == "" {
		key = "auto"
	}
	name := prompt
	if len(name) > 40 {
		name = name[:40]
	}
	now := time.Now().UnixMilli()
	return map[string]any{
		"request_id":     newQoderID(),
		"request_set_id": newQoderID(),
		"chat_record_id": newQoderID(),
		"session_id":     newQoderID(),
		"stream":         true,
		"chat_task":      "FREE_INPUT",
		"chat_context": map[string]any{
			"text":     map[string]any{"type": "text", "text": prompt},
			"features": []any{},
			"extra": map[string]any{
				"modelConfig":     map[string]any{"key": key, "is_reasoning": false},
				"originalContent": map[string]any{"type": "text", "text": prompt},
			},
			"chatPrompt": "",
			"imageUrls":  nil,
		},
		"is_reply":     false,
		"is_retry":     false,
		"source":       1,
		"version":      "3",
		"agent_id":     "agent_common",
		"task_id":      "common",
		"session_type": "qodercli",
		"model_config": map[string]any{
			"key": key, "display_name": key, "model": "", "format": "openai",
			"is_vl": true, "is_reasoning": false, "api_key": "", "url": "",
			"source": "system", "max_input_tokens": 180000,
		},
		"custom_model": nil,
		"system":       systemText,
		"messages":     messages,
		"tools":        tools,
		"parameters":   parameters,
		"business": map[string]any{
			"product": "cli", "version": qauth.CosyVersion, "type": "agent",
			"id": newQoderID(), "name": name, "begin_at": now, "stage": "start",
		},
	}
}

// TrimModelPrefix strips the provider routing prefix ("qoder/...").
func TrimModelPrefix(model string) string {
	model = strings.TrimSpace(model)
	if len(model) > 6 && strings.EqualFold(model[:6], "qoder/") {
		return strings.TrimSpace(model[6:])
	}
	return model
}

// contentToText converts OpenAI content (string or array of parts) to text.
func contentToText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var arr []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &arr) == nil {
		var parts []string
		for _, p := range arr {
			if p.Text != "" {
				parts = append(parts, p.Text)
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func newQoderID() string {
	return md5Sum16(time.Now().Format("20060102150405.000000000") + fmt.Sprint(time.Now().UnixNano()))
}

func md5Sum16(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:16])
}

// --- Upstream frame parsing ---

// UpstreamFrame is one parsed delta frame from Qoder's SSE stream.
type UpstreamFrame struct {
	Content   string
	Reasoning string
	ToolCalls json.RawMessage
	Finish    string
	Usage     json.RawMessage
}

// ParseUpstreamLine parses one SSE line into a frame. done reports terminal
// markers ([DONE] / event:finish).
func ParseUpstreamLine(line string) (frame *UpstreamFrame, done bool, err error) {
	s := strings.TrimSpace(line)
	if s == "" {
		return nil, false, nil
	}
	if strings.HasPrefix(s, "event:") {
		if strings.TrimSpace(s[len("event:"):]) == "finish" {
			return nil, true, nil
		}
		return nil, false, nil
	}
	if !strings.HasPrefix(s, "data:") {
		return nil, false, nil
	}
	data := strings.TrimSpace(strings.TrimPrefix(s, "data:"))
	if data == "" {
		return nil, false, nil
	}
	if data == "[DONE]" {
		return nil, true, nil
	}
	var outer map[string]json.RawMessage
	if err := json.Unmarshal([]byte(data), &outer); err != nil {
		return nil, false, nil
	}
	bodyRaw := json.RawMessage(data)
	if rawBody, ok := outer["body"]; ok && len(rawBody) > 0 {
		trimmed := strings.TrimSpace(string(rawBody))
		if trimmed == `"[DONE]"` {
			return nil, true, nil
		}
		var bodyStr string
		if json.Unmarshal(rawBody, &bodyStr) == nil {
			bodyStr = strings.TrimSpace(bodyStr)
			if bodyStr == "[DONE]" {
				return nil, true, nil
			}
			if bodyStr != "" && (bodyStr[0] == '{' || bodyStr[0] == '[') {
				bodyRaw = json.RawMessage(bodyStr)
			} else {
				bodyRaw = nil
			}
		} else if trimmed[0] == '{' {
			bodyRaw = rawBody
		} else {
			bodyRaw = nil
		}
	}
	if len(bodyRaw) == 0 {
		return nil, false, nil
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(bodyRaw, &body); err != nil {
		return nil, false, nil
	}
	// Error frames can ride inside a 200 stream.
	if rawErr, ok := body["error"]; ok && len(rawErr) > 0 && strings.TrimSpace(string(rawErr)) != "null" {
		msg := extractErrorText(rawErr)
		if msg == "" {
			msg = "Qoder upstream returned an error"
		}
		return nil, false, fmt.Errorf("%s", msg)
	}
	if rawSuccess, ok := body["success"]; ok && strings.TrimSpace(string(rawSuccess)) == "false" {
		msg := jsonString(body["message"])
		if msg == "" {
			msg = jsonString(body["msgInfo"])
		}
		if msg != "" {
			return nil, false, fmt.Errorf("%s", msg)
		}
	}

	out := &UpstreamFrame{}
	if usage, ok := body["usage"]; ok && len(usage) > 0 && string(usage) != "null" {
		out.Usage = usage
	}
	var choices []json.RawMessage
	if rawChoices, ok := body["choices"]; ok {
		_ = json.Unmarshal(rawChoices, &choices)
	}
	if len(choices) == 0 {
		if out.Usage != nil {
			return out, false, nil
		}
		return nil, false, nil
	}
	var choice map[string]json.RawMessage
	if json.Unmarshal(choices[0], &choice) != nil {
		return nil, false, nil
	}
	if rawFinish, ok := choice["finish_reason"]; ok {
		out.Finish = strings.TrimSpace(jsonString(rawFinish))
	}
	var part map[string]json.RawMessage
	for _, key := range []string{"delta", "message"} {
		if raw, ok := choice[key]; ok && len(raw) > 0 && string(raw) != "null" {
			var m map[string]json.RawMessage
			if json.Unmarshal(raw, &m) == nil {
				part = m
				break
			}
		}
	}
	if part == nil {
		return out, false, nil
	}
	out.Content = jsonString(part["content"])
	if out.Content == "" {
		out.Content = contentToText(part["content"])
	}
	out.Reasoning = jsonString(part["reasoning_content"])
	if out.Reasoning == "" {
		out.Reasoning = jsonString(part["reasoning"])
	}
	if rawTools, ok := part["tool_calls"]; ok && len(rawTools) > 0 {
		trimmed := strings.TrimSpace(string(rawTools))
		if trimmed != "null" && trimmed != "[]" {
			out.ToolCalls = rawTools
		}
	}
	if out.Content == "" && out.Reasoning == "" && len(out.ToolCalls) == 0 && out.Finish == "" && out.Usage == nil {
		return nil, false, nil
	}
	return out, false, nil
}

func jsonString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

func extractErrorText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var m struct {
		Message string `json:"message"`
		Code    any    `json:"code"`
		Type    string `json:"type"`
	}
	if json.Unmarshal(raw, &m) == nil {
		if m.Message != "" {
			return m.Message
		}
		if m.Type != "" {
			return m.Type
		}
		if m.Code != nil {
			return fmt.Sprint(m.Code)
		}
	}
	return strings.TrimSpace(string(raw))
}

// --- Stream chunk encoding ---

type streamEncoder struct {
	ID       string
	Model    string
	Created  int64
	roleSent bool
}

func newStreamEncoder(model string) *streamEncoder {
	return &streamEncoder{
		ID:      "chatcmpl-" + newQoderID(),
		Model:   model,
		Created: time.Now().Unix(),
	}
}

// Chunk renders one OpenAI chat.completion.chunk JSON object (no "data:").
func (s *streamEncoder) Chunk(frame *UpstreamFrame) []byte {
	if frame == nil {
		return nil
	}
	delta := map[string]any{}
	if !s.roleSent {
		delta["role"] = "assistant"
		s.roleSent = true
	}
	if frame.Content != "" {
		delta["content"] = frame.Content
	}
	if frame.Reasoning != "" {
		delta["reasoning_content"] = frame.Reasoning
	}
	if len(frame.ToolCalls) > 0 {
		delta["tool_calls"] = frame.ToolCalls
	}
	choice := map[string]any{"index": 0, "delta": delta}
	if frame.Finish != "" {
		choice["finish_reason"] = frame.Finish
	}
	chunk := map[string]any{
		"id": s.ID, "object": "chat.completion.chunk", "created": s.Created,
		"model": s.Model, "choices": []any{choice},
	}
	if len(frame.Usage) > 0 {
		chunk["usage"] = frame.Usage
	}
	raw, err := json.Marshal(chunk)
	if err != nil {
		return nil
	}
	return raw
}

// --- Non-streaming aggregation ---

type aggToolCall struct {
	id   string
	typ  string
	name string
	args strings.Builder
}

// Accumulator folds streamed delta frames into one completion response.
type Accumulator struct {
	ID       string
	Model    string
	Created  int64
	content  strings.Builder
	reason   strings.Builder
	tools    map[int]*aggToolCall
	finish   string
	usage    json.RawMessage
	received bool
}

// NewAccumulator creates an empty accumulator for the given model.
func NewAccumulator(model string) *Accumulator {
	return &Accumulator{
		ID:      "chatcmpl-" + newQoderID(),
		Model:   model,
		Created: time.Now().Unix(),
		tools:   make(map[int]*aggToolCall),
	}
}

// Add folds one frame into the accumulator.
func (a *Accumulator) Add(frame *UpstreamFrame) {
	if frame == nil {
		return
	}
	a.received = true
	if frame.Content != "" {
		a.content.WriteString(frame.Content)
	}
	if frame.Reasoning != "" {
		a.reason.WriteString(frame.Reasoning)
	}
	if frame.Finish != "" {
		a.finish = frame.Finish
	}
	if len(frame.Usage) > 0 {
		a.usage = frame.Usage
	}
	if len(frame.ToolCalls) > 0 {
		a.addToolCalls(frame.ToolCalls)
	}
}

func (a *Accumulator) addToolCalls(raw json.RawMessage) {
	var items []struct {
		Index    int    `json:"index"`
		ID       string `json:"id"`
		Type     string `json:"type"`
		Function *struct {
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	}
	if json.Unmarshal(raw, &items) != nil {
		return
	}
	for i, item := range items {
		idx := item.Index
		if idx == 0 && len(items) > 1 && i > 0 {
			idx = i
		}
		tc := a.tools[idx]
		if tc == nil {
			tc = &aggToolCall{typ: "function"}
			a.tools[idx] = tc
		}
		if item.ID != "" {
			tc.id = item.ID
		}
		if item.Type != "" {
			tc.typ = item.Type
		}
		if item.Function != nil {
			if item.Function.Name != "" {
				tc.name = item.Function.Name
			}
			tc.args.WriteString(item.Function.Arguments)
		}
	}
}

// Final renders the aggregated OpenAI chat.completion JSON object.
func (a *Accumulator) Final() []byte {
	message := map[string]any{
		"role":    "assistant",
		"content": a.content.String(),
	}
	if a.reason.Len() > 0 {
		message["reasoning_content"] = a.reason.String()
	}
	if len(a.tools) > 0 {
		indices := make([]int, 0, len(a.tools))
		for idx := range a.tools {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		calls := make([]any, 0, len(indices))
		for _, idx := range indices {
			tc := a.tools[idx]
			id := tc.id
			if id == "" {
				id = fmt.Sprintf("call_%s_%d", a.ID, idx)
			}
			typ := tc.typ
			if typ == "" {
				typ = "function"
			}
			calls = append(calls, map[string]any{
				"id": id, "type": typ,
				"function": map[string]any{"name": tc.name, "arguments": tc.args.String()},
			})
		}
		message["tool_calls"] = calls
	}
	finish := a.finish
	if finish == "" {
		finish = "stop"
	}
	resp := map[string]any{
		"id": a.ID, "object": "chat.completion", "created": a.Created, "model": a.Model,
		"choices": []any{map[string]any{"index": 0, "message": message, "finish_reason": finish}},
	}
	if len(a.usage) > 0 {
		resp["usage"] = a.usage
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return []byte(`{"error":{"message":"encode completion failed"}}`)
	}
	return raw
}
