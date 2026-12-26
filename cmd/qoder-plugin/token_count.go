package main

import (
	"encoding/json"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/tiktoken-go/tokenizer"
)

var (
	tokenizerOnce  sync.Once
	tokenizerCodec tokenizer.Codec
	tokenizerErr   error
)

// estimateInputTokens provides a local compatibility estimate for the
// Anthropic count_tokens route; Qoder exposes no count endpoint. It uses the
// o200k tokenizer when available and falls back to a rune estimate.
func estimateInputTokens(payload []byte) int64 {
	if len(strings.TrimSpace(string(payload))) == 0 {
		return 0
	}
	var value any
	if json.Unmarshal(payload, &value) != nil {
		return fallbackTokenEstimate(string(payload))
	}
	var parts []string
	collectJSONStrings(value, &parts)
	if len(parts) == 0 {
		return 0
	}
	text := strings.Join(parts, "\n")
	tokenizerOnce.Do(func() {
		tokenizerCodec, tokenizerErr = tokenizer.Get(tokenizer.O200kBase)
	})
	if tokenizerErr == nil && tokenizerCodec != nil {
		if count, err := tokenizerCodec.Count(text); err == nil {
			return int64(count)
		}
	}
	return fallbackTokenEstimate(text)
}

func fallbackTokenEstimate(text string) int64 {
	runes := utf8.RuneCountInString(text)
	if runes == 0 {
		return 0
	}
	count := (runes + 3) / 4
	if count < 1 {
		count = 1
	}
	return int64(count)
}

func collectJSONStrings(value any, out *[]string) {
	switch v := value.(type) {
	case string:
		if strings.TrimSpace(v) != "" {
			*out = append(*out, v)
		}
	case []any:
		for _, item := range v {
			collectJSONStrings(item, out)
		}
	case map[string]any:
		for _, key := range sortedKeys(v) {
			collectJSONStrings(v[key], out)
		}
	}
}
