package qauth

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// AuthError is a 401/403 gateway rejection of the COSY session.
type AuthError struct {
	Status int
	Detail string
}

func (e *AuthError) Error() string {
	s := fmt.Sprintf("Qoder HTTP %d", e.Status)
	if e.Detail != "" {
		s += " " + TruncateErrorBody([]byte(e.Detail))
	}
	return s
}

// StatusCode implements the status-aware error interface the plugin host uses.
func (e *AuthError) StatusCode() int { return 401 }

// RetryAfter implements the retry hint interface; auth failures carry none.
func (e *AuthError) RetryAfter() *time.Duration { return nil }

// QoderBusyCode is the gateway's business code for queue/admission-control
// rejections. It rides HTTP 401/403 envelopes (and in-stream frames with a
// matching statusCodeValue) even though the session is valid:
//
//	{"code":"10605","message":"{\"isQueued\":false,...,\"retryAfterSeconds\":2,...}"}
//
// Treating it as an auth failure causes a pointless token refresh followed
// by an immediate retry that slams into the same concurrency window.
const QoderBusyCode = "10605"

// BusyError is a gateway queue/concurrency rejection (business code 10605).
type BusyError struct {
	Status  int
	Code    string
	Message string
	Retry   time.Duration
}

func (e *BusyError) Error() string {
	s := fmt.Sprintf("Qoder gateway busy (%s): %s", e.Code, e.Message)
	if e.Retry > 0 {
		s += fmt.Sprintf(" (retry after %s)", e.Retry)
	}
	return s
}

// StatusCode maps a busy rejection to 429 for the host's cooldown handling.
func (e *BusyError) StatusCode() int { return 429 }

// RetryAfter reports the gateway's suggested backoff.
func (e *BusyError) RetryAfter() *time.Duration {
	d := e.Retry
	if d <= 0 {
		d = 2 * time.Second
	}
	return &d
}

// UpstreamError describes a non-2xx gateway response outside the dedicated
// session and admission-control categories.
type UpstreamError struct {
	Status int
	Body   string
	Retry  time.Duration
}

func (e *UpstreamError) Error() string {
	if e.Status == StatusClientVersionTooLow {
		return fmt.Sprintf("Qoder gateway HTTP 430: client version too low, upgrade required: %s", e.Body)
	}
	return fmt.Sprintf("Qoder gateway HTTP %d: %s", e.Status, e.Body)
}

// StatusCode preserves the gateway HTTP status.
func (e *UpstreamError) StatusCode() int { return e.Status }

// RetryAfter reports an upstream Retry-After when present.
func (e *UpstreamError) RetryAfter() *time.Duration {
	if e.Retry <= 0 {
		return nil
	}
	d := e.Retry
	return &d
}

// StatusClientVersionTooLow is Qoder's hard gate for outdated clients.
const StatusClientVersionTooLow = 430

// InStreamError describes a gateway failure delivered inside the SSE stream
// (HTTP status is still 200).
type InStreamError struct {
	Status int
	Detail string
}

func (e *InStreamError) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("Qoder in-stream error (HTTP %d): %s", e.Status, e.Detail)
	}
	return fmt.Sprintf("Qoder in-stream error: %s", e.Detail)
}

// StatusCode maps the embedded status, defaulting to 502.
func (e *InStreamError) StatusCode() int {
	if e.Status >= 400 {
		return e.Status
	}
	return 502
}

// RetryAfter implements the retry hint interface; in-stream errors carry none.
func (e *InStreamError) RetryAfter() *time.Duration { return nil }

// errBodyCap bounds how much of an upstream error response is read.
const errBodyCap = 4 << 10

// maxBusyMessageRunes caps the upstream-provided busy message.
const maxBusyMessageRunes = 512

// maxErrorBodyChars caps how much of an upstream error body is embedded in an
// error message.
const maxErrorBodyChars = 200

// redactedErrorKeys are JSON keys whose values are stripped from an upstream
// error body before it is embedded in an error message.
var redactedErrorKeys = []string{"userId", "userType", "traceId", "traceID", "requestId"}

// TruncateErrorBody returns a short, single-line, identity-free prefix of an
// upstream error body for embedding in an error message.
func TruncateErrorBody(body []byte) string {
	s := strings.TrimSpace(string(body))
	for _, key := range redactedErrorKeys {
		s = redactJSONValue(s, key)
	}
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) <= maxErrorBodyChars {
		return s
	}
	cut := maxErrorBodyChars
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func redactJSONValue(s, key string) string {
	needle := `"` + key + `"`
	var out strings.Builder
	for {
		keyStart := strings.Index(s, needle)
		if keyStart < 0 {
			break
		}
		valueStart, ok := jsonValueStart(s, keyStart+len(needle))
		if !ok {
			out.WriteString(s[:keyStart+len(needle)])
			s = s[keyStart+len(needle):]
			continue
		}
		out.WriteString(s[:valueStart])
		if s[valueStart] == '"' {
			out.WriteString(`"[REDACTED]"`)
		} else {
			out.WriteString("[REDACTED]")
		}
		s = s[jsonValueEnd(s, valueStart):]
	}
	out.WriteString(s)
	return out.String()
}

func jsonValueStart(s string, from int) (int, bool) {
	i := from
	for i < len(s) && isJSONSpace(s[i]) {
		i++
	}
	if i >= len(s) || s[i] != ':' {
		return 0, false
	}
	i++
	for i < len(s) && isJSONSpace(s[i]) {
		i++
	}
	if i >= len(s) {
		return 0, false
	}
	return i, true
}

func jsonValueEnd(s string, start int) int {
	if s[start] == '"' {
		for i := start + 1; i < len(s); i++ {
			if s[i] == '\\' {
				i++
				continue
			}
			if s[i] == '"' {
				return i + 1
			}
		}
		return len(s)
	}
	for i := start; i < len(s); i++ {
		switch s[i] {
		case ',', '}', ']', ' ', '\t', '\n', '\r':
			return i
		}
	}
	return len(s)
}

func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func busyCodeOf(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var n float64
	if json.Unmarshal(raw, &n) == nil && n == float64(int64(n)) {
		return strconv.FormatInt(int64(n), 10)
	}
	return ""
}

// ParseBusyEnvelope returns the queue/concurrency rejection carried by an
// upstream error body, or nil. Only 401/403/429 envelopes are considered.
func ParseBusyEnvelope(statusCode int, body []byte) *BusyError {
	switch statusCode {
	case 401, 403, 429:
		return busyFromAuthEnvelope(statusCode, body)
	}
	return nil
}

func busyFromAuthEnvelope(statusCode int, body []byte) *BusyError {
	s := strings.TrimSpace(string(body))
	if i := strings.IndexByte(s, '{'); i > 0 {
		s = s[i:]
	}
	var outer struct {
		Code    json.RawMessage `json:"code"`
		Message string          `json:"message"`
	}
	if json.Unmarshal([]byte(s), &outer) != nil || busyCodeOf(outer.Code) != QoderBusyCode {
		return nil
	}
	busy := &BusyError{Status: statusCode, Code: QoderBusyCode}
	if outer.Message != "" {
		busy.Message = truncateBusyMessage(outer.Message)
		busy.Retry = busyMeta(outer.Message)
	}
	return busy
}

func retryAfterHeader(h string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(h))
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

func busyMeta(msg string) time.Duration {
	var meta struct {
		RetryAfterSeconds int `json:"retryAfterSeconds"`
	}
	if strings.HasPrefix(strings.TrimSpace(msg), "{") && json.Unmarshal([]byte(msg), &meta) == nil && meta.RetryAfterSeconds > 0 {
		return time.Duration(meta.RetryAfterSeconds) * time.Second
	}
	return 0
}

func truncateBusyMessage(s string) string {
	r := []rune(s)
	if len(r) <= maxBusyMessageRunes {
		return s
	}
	return string(r[:maxBusyMessageRunes]) + "…"
}

func drainBody(body io.Reader) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 1<<20))
}
