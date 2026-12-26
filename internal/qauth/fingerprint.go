package qauth

import (
	"crypto/md5"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	CosyVersion        = "1.1.32"
	OAuthClientVersion = "1.1.75"
	CosyMachineOS      = "x86_64_linux"

	userAgentProductCN     = "QoderWork"
	userAgentProductGlobal = "Qoder"

	DefaultChatHeaderTimeout = 120 * time.Second
	DefaultChatIdleTimeout   = 5 * time.Minute
)

// RegionConfig defines all endpoints and OAuth parameters for a Qoder region ("cn" or "global").
type RegionConfig struct {
	Name              string
	DisplayName       string
	Website           string
	Origin            string
	AuthBase          string
	ChatBase          string
	FallbackChatBase  string
	OpenAPIBase       string
	OAuthClientID     string
	OAuthRedirectURI  string
	OAuthSendRedirect bool
	OAuthNonceDashed  bool
	OAuthUserAgent    string
	NeedsOpenAPIToken bool
}

var (
	CN = &RegionConfig{
		Name:              "cn",
		DisplayName:       "国内版 (CN)",
		Website:           "https://qoder.com.cn",
		Origin:            "https://qoder.com.cn",
		AuthBase:          "https://gateway.qoder.com.cn",
		ChatBase:          "https://gateway.qoder.com.cn",
		OpenAPIBase:       "https://openapi.qoder.com.cn",
		OAuthClientID:     "1c5e33e1-364d-4ce6-b02c-acaa81274a5c",
		OAuthRedirectURI:  "qoder-work-cn://",
		OAuthSendRedirect: true,
		OAuthNonceDashed:  true,
		OAuthUserAgent:    "QoderWork/" + OAuthClientVersion,
		NeedsOpenAPIToken: false,
	}

	Global = &RegionConfig{
		Name:              "global",
		DisplayName:       "国际版 (Global)",
		Website:           "https://qoder.com",
		Origin:            "https://qoder.sh",
		AuthBase:          "https://api1.qoder.sh",
		ChatBase:          "https://api3.qoder.sh",
		FallbackChatBase:  "https://api1.qoder.sh",
		OpenAPIBase:       "https://openapi.qoder.sh",
		OAuthClientID:     "e883ade2-e6e3-4d6d-adf7-f92ceff5fdcb",
		OAuthRedirectURI:  "qoder://aicoding.aicoding-agent/login-success",
		OAuthSendRedirect: false,
		OAuthNonceDashed:  false,
		OAuthUserAgent:    "Qoder/" + OAuthClientVersion,
		NeedsOpenAPIToken: true,
	}
)

func RegionByName(name string) *RegionConfig {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "global", "intl", "international":
		return Global
	default:
		return CN
	}
}

func NormalizeRegion(name string) string {
	if RegionByName(name).Name == "global" {
		return "global"
	}
	return "cn"
}

func UserAgent(region *RegionConfig) string {
	if region != nil && region.Name == Global.Name {
		return userAgentProductGlobal + "/" + CosyVersion
	}
	return userAgentProductCN + "/" + CosyVersion
}

func UserAgentForURL(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil {
		host := strings.ToLower(u.Hostname())
		if host == "qoder.sh" || strings.HasSuffix(host, ".qoder.sh") || host == "qoder.com" || strings.HasSuffix(host, ".qoder.com") {
			return UserAgent(Global)
		}
	}
	return UserAgent(CN)
}

func MachineHostname(uid string) string {
	if uid == "" {
		uid = "anonymous"
	}
	sum := md5.Sum([]byte("hostname:" + uid))
	return "DESKTOP-" + strings.ToUpper(hex.EncodeToString(sum[:])[:7])
}

func DeriveMachineIdentity(seed string) (id, token, typ, code string) {
	idSum := md5.Sum([]byte("machine:" + seed))
	id = hex.EncodeToString(idSum[:])
	tokSum := sha512.Sum512([]byte("machinetoken:" + seed))
	enc := strings.TrimRight(base64.RawURLEncoding.EncodeToString(tokSum[:]), "=")
	if len(enc) > 43 {
		enc = enc[:43]
	}
	token = enc
	typeSum := md5.Sum([]byte("machinetype:" + seed))
	typ = strings.ReplaceAll(hex.EncodeToString(typeSum[:]), "-", "")
	if len(typ) > 18 {
		typ = typ[:18]
	}
	codeSum := md5.Sum([]byte("machinecode:" + seed))
	code = hex.EncodeToString(codeSum[:])
	return
}

func HostMachineOS() string {
	arch := "x86_64"
	if runtime.GOARCH == "arm64" {
		arch = "aarch64"
	}
	return arch + "_" + runtime.GOOS
}

func HostMachineHostname(uid string) string {
	name, err := os.Hostname()
	if err == nil && strings.TrimSpace(name) != "" && len(name) <= 96 {
		return strings.TrimSpace(name)
	}
	return MachineHostname(uid)
}

func applyClientFingerprint(h http.Header, rawURL, uid string, inferSSE bool) {
	h.Set("user-agent", UserAgentForURL(rawURL))
	if inferSSE {
		h.Set("cosy-machineos", CosyMachineOS)
		h.Set("cosy-machinehostname", MachineHostname(uid))
	}
}

var (
	transportMu    sync.Mutex
	transportCache = make(map[string]*http.Transport)
)

func transportForProxy(proxyURL string, headerTimeout time.Duration) *http.Transport {
	proxyURL = strings.TrimSpace(proxyURL)
	key := proxyURL + "|" + headerTimeout.String()
	transportMu.Lock()
	defer transportMu.Unlock()
	if tr, ok := transportCache[key]; ok {
		return tr
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
		DialContext: (&net.Dialer{
			Timeout:   25 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if proxyURL != "" {
		if parsed, err := url.Parse(proxyURL); err == nil && parsed.Host != "" {
			tr.Proxy = http.ProxyURL(parsed)
		}
	}
	transportCache[key] = tr
	return tr
}

func HTTPClient(proxyURL string, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transportForProxy(proxyURL, timeout),
	}
}

func StreamHTTPClient(proxyURL string, headerTimeout time.Duration) *http.Client {
	if headerTimeout <= 0 {
		headerTimeout = DefaultChatHeaderTimeout
	}
	return &http.Client{
		Transport: transportForProxy(proxyURL, headerTimeout),
	}
}
