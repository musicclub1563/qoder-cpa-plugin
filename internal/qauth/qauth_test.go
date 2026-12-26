package qauth

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	for _, size := range []int{0, 1, 2, 3, 4, 15, 16, 17, 48, 129, 1024} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte(i*31 + 7)
		}
		encoded := Encode(plain)
		decoded, err := Decode(encoded)
		if err != nil {
			t.Fatalf("size %d: Decode error: %v", size, err)
		}
		if !bytes.Equal(plain, decoded) {
			t.Fatalf("size %d: roundtrip mismatch", size)
		}
	}
	if _, err := Decode("not-valid-$$$"); err == nil {
		t.Fatal("Decode accepted invalid characters")
	}
}

func TestSignAndPayload(t *testing.T) {
	first := Sign("Mon, 02 Jan 2006 15:04:05 GMT")
	second := Sign("Mon, 02 Jan 2006 15:04:05 GMT")
	if first != second || len(first) != 32 {
		t.Fatalf("Sign not deterministic md5 hex: %q", first)
	}
	payload := BuildPayloadB64("infob64")
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		t.Fatalf("payload is not standard base64: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	if fields["cosyVersion"] != CosyVersion || fields["info"] != "infob64" {
		t.Fatalf("payload fields wrong: %v", fields)
	}
}

func TestNewSessionAndBearerShape(t *testing.T) {
	identity := AuthIdentity{Name: "demo", UID: "u1", Aid: "a1", UserType: "personal_standard", SecurityOauthToken: "tok"}
	sess := NewSession(identity, "mid", "mtok", "mtype")
	if sess.CosyKey == "" || sess.Info == "" || len(sess.TempKey) != 16 {
		t.Fatalf("session fields missing: %+v", sess)
	}
	date := "1700000000"
	bearer := buildBearer(sess, date, "body", "/api/v2/model/list")
	if !strings.HasPrefix(bearer, "Bearer COSY.") {
		t.Fatalf("bearer prefix: %q", bearer)
	}
	parts := strings.Split(bearer, ".")
	if len(parts) != 3 {
		t.Fatalf("bearer parts: %d", len(parts))
	}
	payloadRaw, err := json.Marshal(map[string]any{"cosyVersion": CosyVersion})
	if err != nil || len(payloadRaw) == 0 {
		t.Fatal("unreachable")
	}
}

func TestErrorTaxonomy(t *testing.T) {
	busy := ParseBusyEnvelope(401, []byte(`{"code":"10605","message":"{\"isQueued\":false,\"retryAfterSeconds\":7}"}`))
	if busy == nil {
		t.Fatal("ParseBusyEnvelope missed 10605")
	}
	if busy.StatusCode() != 429 {
		t.Fatalf("busy status = %d, want 429", busy.StatusCode())
	}
	if d := busy.RetryAfter(); d == nil || d.Seconds() != 7 {
		t.Fatalf("busy retryAfter = %v, want 7s", d)
	}
	if busy := ParseBusyEnvelope(403, []byte(`403 {"code":10605,"message":"queued"}`)); busy == nil {
		t.Fatal("busy envelope with numeric code / prefix not parsed")
	}
	authErr := &AuthError{Status: 401, Detail: `{"userId":"u-secret","message":"bad token"}`}
	if authErr.StatusCode() != 401 {
		t.Fatalf("auth status = %d", authErr.StatusCode())
	}
	if strings.Contains(authErr.Error(), "u-secret") {
		t.Fatalf("auth error leaked userId: %s", authErr.Error())
	}
	upstream := &UpstreamError{Status: 429, Body: "slow down", Retry: 0}
	if upstream.StatusCode() != 429 || upstream.RetryAfter() != nil {
		t.Fatalf("upstream error mapping wrong")
	}
	upstream = &UpstreamError{Status: 503, Body: "down", Retry: 3 * time.Second}
	if d := upstream.RetryAfter(); d == nil || *d != 3*time.Second {
		t.Fatalf("upstream retryAfter wrong: %v", d)
	}
	inStream := &InStreamError{Status: 0, Detail: "oops"}
	if inStream.StatusCode() != 502 {
		t.Fatalf("in-stream default status = %d", inStream.StatusCode())
	}
}

func TestTruncateErrorBodyRedactsAndCaps(t *testing.T) {
	body := []byte(`{"userId": "user-123", "traceId": "trace-9", "message": "` + strings.Repeat("x", 400) + `"}`)
	out := TruncateErrorBody(body)
	if strings.Contains(out, "user-123") || strings.Contains(out, "trace-9") {
		t.Fatalf("identity leaked: %s", out)
	}
	if len(out) > maxErrorBodyChars+4 {
		t.Fatalf("not truncated: %d", len(out))
	}
}

func TestStreamLineMarkers(t *testing.T) {
	if !isDoneLine(`data: [DONE]`) {
		t.Fatal("bare [DONE] not detected")
	}
	if !isDoneLine(`data: {"body":"[DONE]"}`) {
		t.Fatal("enveloped [DONE] not detected")
	}
	if !isFinishEvent("event:finish") || !isErrorEvent("event: error") {
		t.Fatal("event markers not detected")
	}
	if detectInStreamGatewayError(`data: {"body":"{\"code\":\"provider_error\",\"message\":\"All backends failed\"}","statusCodeValue":429}`) == nil {
		t.Fatal("gateway error frame not detected")
	}
	if detectInStreamGatewayError(`data: {"body":"{\"choices\":[]}","statusCodeValue":200}`) != nil {
		t.Fatal("normal frame flagged as error")
	}
	busy := detectInStreamBusyError(`data: {"body":"{\"code\":\"10605\",\"message\":\"busy\"}","statusCodeValue":403}`)
	if busy == nil || busy.StatusCode() != 429 {
		t.Fatalf("in-stream busy frame not detected: %+v", busy)
	}
	if isAuth, _ := detectInStreamAuthError(`data: {"body":"{\"code\":\"10605\",\"message\":\"busy\"}","statusCodeValue":403}`); isAuth {
		t.Fatal("busy frame misclassified as auth error")
	}
	if isAuth, _ := detectInStreamAuthError(`data: {"body":"{\"code\":\"105\",\"message\":\"Login expired\"}","statusCodeValue":401}`); !isAuth {
		t.Fatal("auth frame not detected")
	}
}

func TestCampaignsFromAndCounts(t *testing.T) {
	raw := map[string]any{
		"data": map[string]any{
			"campaignList": []any{
				map[string]any{"campaignId": "c1", "actionType": "CLAIM_BENEFIT", "claimStatus": "CLAIMABLE"},
				map[string]any{"campaignId": "c2", "actionType": "CLAIM_BENEFIT", "claimStatus": "CLAIMED"},
				map[string]any{"campaignId": "c3", "actionType": "OTHER", "claimStatus": "CLAIMABLE"},
			},
		},
	}
	items := CampaignsFrom(raw)
	if len(items) != 3 {
		t.Fatalf("items = %d", len(items))
	}
	claimed, claimable := CampaignCounts(items)
	if claimed != 1 || claimable != 1 {
		t.Fatalf("counts = %d/%d, want 1/1", claimed, claimable)
	}
	if CampaignID(items[0]) != "c1" {
		t.Fatalf("campaign id = %q", CampaignID(items[0]))
	}
}

func TestStartDeviceFlowParams(t *testing.T) {
	cnTicket, err := StartDeviceFlow("cn")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(cnTicket.URL)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Host != "qoder.com.cn" || parsed.Path != "/device/selectAccounts" {
		t.Fatalf("cn device URL wrong: %s", cnTicket.URL)
	}
	q := parsed.Query()
	if q.Get("client_id") != CN.OAuthClientID || q.Get("challenge_method") != "S256" {
		t.Fatalf("cn query basics wrong: %v", q)
	}
	if !strings.Contains(q.Get("nonce"), "-") || q.Get("redirect_uri") != CN.OAuthRedirectURI {
		t.Fatalf("cn nonce/redirect wrong: %v", q)
	}
	sum := sha256.Sum256([]byte(cnTicket.Verifier))
	if q.Get("challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatalf("cn challenge does not match verifier")
	}
	cnMachine := md5.Sum([]byte("qoder-machine:cn"))
	if q.Get("machine_id") != hex.EncodeToString(cnMachine[:16]) {
		t.Fatalf("cn machine_id = %q", q.Get("machine_id"))
	}

	globalTicket, err := StartDeviceFlow("global")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = url.Parse(globalTicket.URL)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Host != "qoder.com" || parsed.Path != "/device/selectAccounts" {
		t.Fatalf("global device URL wrong: %s", globalTicket.URL)
	}
	q = parsed.Query()
	if q.Get("client_id") != Global.OAuthClientID || q.Get("challenge_method") != "S256" {
		t.Fatalf("global query basics wrong: %v", q)
	}
	if len(q.Get("nonce")) != 32 || strings.Contains(q.Get("nonce"), "-") {
		t.Fatalf("global nonce = %q, want 32 hex chars", q.Get("nonce"))
	}
	if q.Has("redirect_uri") {
		t.Fatalf("global URL must not carry redirect_uri: %v", q)
	}
	globalMachine := md5.Sum([]byte("qoder-machine:intl"))
	if q.Get("machine_id") != hex.EncodeToString(globalMachine[:16]) {
		t.Fatalf("global machine_id = %q", q.Get("machine_id"))
	}
	sum = sha256.Sum256([]byte(globalTicket.Verifier))
	if q.Get("challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatalf("global challenge does not match verifier")
	}
	if strings.Contains(cnTicket.URL, "&amp;") || strings.Contains(globalTicket.URL, "&amp;") {
		t.Fatal("device URL contains HTML entities")
	}
}
