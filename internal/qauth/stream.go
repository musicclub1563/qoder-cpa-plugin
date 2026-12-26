package qauth

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// StreamCallback is called for each non-empty SSE line.
type StreamCallback func(line string) error

// StreamTimeouts bundles the chat stream timeouts.
type StreamTimeouts struct {
	Header time.Duration // wait for the chat stream to start responding
	Idle   time.Duration // max silence on an established SSE stream
}

func (t StreamTimeouts) normalized() StreamTimeouts {
	if t.Header <= 0 {
		t.Header = DefaultChatHeaderTimeout
	}
	if t.Idle <= 0 {
		t.Idle = DefaultChatIdleTimeout
	}
	return t
}

var streamTimeoutsVal atomic.Pointer[StreamTimeouts]

func init() {
	SetStreamTimeouts(DefaultChatHeaderTimeout, DefaultChatIdleTimeout)
}

// SetStreamTimeouts configures the chat stream timeouts. New requests pick
// the values up immediately; in-flight streams keep running with the old ones.
func SetStreamTimeouts(header, idle time.Duration) {
	t := StreamTimeouts{Header: header, Idle: idle}.normalized()
	streamTimeoutsVal.Store(&t)
}

// CurrentStreamTimeouts returns the effective stream timeouts.
func CurrentStreamTimeouts() StreamTimeouts {
	if t := streamTimeoutsVal.Load(); t != nil {
		return *t
	}
	return StreamTimeouts{}.normalized()
}

// isDoneLine reports whether an SSE line carries the terminal [DONE] marker.
// The Qoder gateway wraps [DONE] inside its Encode-layer envelope
// ({"body":"[DONE]",...}) rather than emitting a bare "data: [DONE]".
func isDoneLine(line string) bool {
	if !strings.HasPrefix(line, "data:") {
		return false
	}
	payload := strings.TrimSpace(line[5:])
	if payload == "[DONE]" {
		return true
	}
	var env struct {
		Body json.RawMessage `json:"body"`
	}
	if json.Unmarshal([]byte(payload), &env) == nil {
		if strings.TrimSpace(string(env.Body)) == `"[DONE]"` {
			return true
		}
	}
	return false
}

// isFinishEvent reports whether an SSE line is the gateway's terminal
// "event:finish" marker.
func isFinishEvent(line string) bool {
	return strings.HasPrefix(line, "event:") && strings.TrimSpace(line[len("event:"):]) == "finish"
}

// isErrorEvent reports whether an SSE line is the gateway's terminal
// "event:error" marker.
func isErrorEvent(line string) bool {
	return strings.HasPrefix(line, "event:") && strings.TrimSpace(line[len("event:"):]) == "error"
}

// detectInStreamGatewayError extracts a terminal gateway/provider failure
// from an SSE data line.
func detectInStreamGatewayError(line string) *InStreamError {
	if !strings.HasPrefix(line, "data:") {
		return nil
	}
	payload := strings.TrimSpace(line[len("data:"):])
	var env struct {
		Body        json.RawMessage `json:"body"`
		StatusCode  string          `json:"statusCode"`
		StatusValue int             `json:"statusCodeValue"`
	}
	if err := json.Unmarshal([]byte(payload), &env); err != nil {
		return nil
	}
	if env.StatusValue >= 400 {
		detail := strings.TrimSpace(string(env.Body))
		detail = strings.Trim(detail, `"`)
		if detail == "" {
			detail = env.StatusCode
		}
		return &InStreamError{Status: env.StatusValue, Detail: trimJSONMessage(detail)}
	}
	if len(env.Body) > 0 || env.StatusCode != "" {
		// A well-formed envelope with a 2xx status is a normal frame.
		return nil
	}
	var bare struct {
		Success bool   `json:"success"`
		MsgCode int    `json:"msgCode"`
		MsgInfo string `json:"msgInfo"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(payload), &bare); err != nil {
		return nil
	}
	if !bare.Success && (bare.MsgCode >= 400 || bare.Message != "" || bare.MsgInfo != "") {
		detail := bare.Message
		if detail == "" {
			detail = bare.MsgInfo
		}
		if detail == "" {
			detail = fmt.Sprintf("msgCode %d", bare.MsgCode)
		}
		return &InStreamError{Status: bare.MsgCode, Detail: detail}
	}
	return nil
}

func trimJSONMessage(body string) string {
	var m struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(body), &m); err == nil {
		if m.Code != "" && m.Message != "" {
			return m.Code + ": " + m.Message
		}
		if m.Message != "" {
			return m.Message
		}
	}
	return strings.TrimSpace(body)
}

// OpenStreamLines sends a signed POST and reads the SSE response line by line.
// proxyURL follows the credential's proxy selection; an empty value uses the
// process environment.
func OpenStreamLines(ctx context.Context, sess *SessionContext, fullURL string, jsonBody []byte, extraHeaders map[string]string, proxyURL string, callback StreamCallback) error {
	pathSig := sigPath(fullURL)
	body := Encode(jsonBody)
	date := strconv.FormatInt(time.Now().Unix(), 10)
	bearer := buildBearer(sess, date, body, pathSig)
	headers := makeCommonHeaders(sess, date, bearer, "text/event-stream")
	applyClientFingerprint(headers, fullURL, sess.Identity.UID, true)
	headers.Set("cache-control", "no-cache")
	for k, v := range extraHeaders {
		headers.Set(k, v)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header = headers

	timeouts := CurrentStreamTimeouts()
	client := StreamHTTPClient(proxyURL, timeouts.Header)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, errBodyCap))
		drainBody(resp.Body)
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			if busy := busyFromAuthEnvelope(resp.StatusCode, errBody); busy != nil {
				return busy
			}
			return &AuthError{Status: 401, Detail: string(errBody)}
		}
		return &UpstreamError{Status: resp.StatusCode, Body: TruncateErrorBody(errBody), Retry: retryAfterHeader(resp.Header.Get("Retry-After"))}
	}

	// Cut off silent streams: long generations are fine (lines keep
	// arriving), only a silent connection is killed.
	idleErr := fmt.Errorf("stream idle for over %s", timeouts.Idle)
	var lastLineNs atomic.Int64
	lastLineNs.Store(time.Now().UnixNano())
	var idleFired atomic.Bool
	cancelRead := func() {
		if c, ok := resp.Body.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = c.SetReadDeadline(time.Now())
		} else {
			resp.Body.Close()
		}
	}

	sawDone := false
	var gwErr *InStreamError
	var busyErr *BusyError

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	done := make(chan struct{})
	defer close(done)
	go func() {
		checkEvery := timeouts.Idle / 4
		if checkEvery < 10*time.Millisecond {
			checkEvery = 10 * time.Millisecond
		}
		ticker := time.NewTicker(checkEvery)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if time.Since(time.Unix(0, lastLineNs.Load())) >= timeouts.Idle {
					idleFired.Store(true)
					cancelRead()
					return
				}
			}
		}
	}()
	for scanner.Scan() {
		line := scanner.Text()
		lastLineNs.Store(time.Now().UnixNano())
		if line == "" {
			continue
		}
		if isDoneLine(line) || isFinishEvent(line) {
			sawDone = true
		}
		if isErrorEvent(line) {
			if gwErr == nil {
				gwErr = &InStreamError{Detail: "upstream stream failed (event:error)"}
			}
		}
		if e := detectInStreamGatewayError(line); e != nil && gwErr == nil {
			gwErr = e
		}
		if busy := detectInStreamBusyError(line); busy != nil {
			busyErr = busy
			return busy
		}
		if isAuthErr, detail := detectInStreamAuthError(line); isAuthErr {
			return &AuthError{Status: 401, Detail: detail}
		}
		if err := callback(line); err != nil {
			if errors.Is(err, ErrStreamStop) {
				// Caller saw a terminal frame and no longer needs lines, but
				// keep draining until EOF would waste tokens; abort now.
				return nil
			}
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if err := scanner.Err(); err != nil {
		if idleFired.Load() || errors.Is(err, os.ErrDeadlineExceeded) {
			return idleErr
		}
		return err
	}
	if busyErr != nil {
		return busyErr
	}
	if !sawDone {
		if gwErr != nil {
			return gwErr
		}
		return fmt.Errorf("stream ended without [DONE] marker (connection truncated?)")
	}
	return nil
}

// ErrStreamStop lets a callback stop consumption cleanly once it has seen a
// terminal frame such as [DONE].
var ErrStreamStop = errors.New("stream stop")

// detectInStreamBusyError reports whether an SSE frame carries the gateway's
// queue/concurrency rejection (code 10605) under a 401/403 statusCodeValue.
func detectInStreamBusyError(line string) *BusyError {
	s := strings.TrimSpace(line)
	if !strings.HasPrefix(s, "data:") || !strings.Contains(s, "statusCodeValue") {
		return nil
	}
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(s[5:])), &obj); err != nil {
		return nil
	}
	scv, ok := obj["statusCodeValue"].(float64)
	if !ok || (scv != 401 && scv != 403) {
		return nil
	}
	bodyMap, ok := parseBody(obj).(map[string]interface{})
	if !ok {
		return nil
	}
	code := ""
	switch c := bodyMap["code"].(type) {
	case string:
		code = c
	case float64:
		if c == float64(int64(c)) {
			code = strconv.FormatInt(int64(c), 10)
		}
	}
	if code != QoderBusyCode {
		return nil
	}
	busy := &BusyError{Status: int(scv), Code: code}
	if msg, _ := bodyMap["message"].(string); msg != "" {
		busy.Message = truncateBusyMessage(msg)
		busy.Retry = busyMeta(msg)
	}
	return busy
}

// detectInStreamAuthError detects auth failures inside the SSE stream.
func detectInStreamAuthError(line string) (bool, string) {
	s := strings.TrimSpace(line)
	if !strings.HasPrefix(s, "data:") {
		return false, ""
	}
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(s[5:])), &obj); err != nil {
		return false, ""
	}
	if detectInStreamBusyError(line) != nil {
		return false, ""
	}
	scv, ok := obj["statusCodeValue"].(float64)
	if ok && (scv == 401 || scv == 403) {
		return true, fmt.Sprintf("%v %s", scv, extractBodyMessage(obj))
	}
	msg := extractBodyMessage(obj)
	if bodyMap, ok := parseBody(obj).(map[string]interface{}); ok {
		code := bodyMap["code"]
		if code == "105" || code == float64(105) {
			if msg != "" {
				return true, msg
			}
			return true, "Login expired"
		}
	}
	return false, ""
}

func parseBody(obj map[string]interface{}) interface{} {
	body, ok := obj["body"]
	if !ok {
		return nil
	}
	switch b := body.(type) {
	case map[string]interface{}, []interface{}:
		return b
	case string:
		var parsed interface{}
		if err := json.Unmarshal([]byte(b), &parsed); err != nil {
			return nil
		}
		return parsed
	}
	return nil
}

func extractBodyMessage(obj map[string]interface{}) string {
	bodyMap, ok := parseBody(obj).(map[string]interface{})
	if !ok {
		return ""
	}
	if msg, ok := bodyMap["message"].(string); ok && msg != "" {
		return msg
	}
	if code, ok := bodyMap["code"]; ok && code != nil {
		s := fmt.Sprintf("%v", code)
		if s != "" && s != "<nil>" {
			return s
		}
	}
	return ""
}
