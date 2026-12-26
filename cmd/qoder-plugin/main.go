package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct { void* ptr; size_t len; } cliproxy_buffer;
typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);
typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;
typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);
typedef struct {
	uint32_t abi_version;
	cliproxy_plugin_call_fn call;
	cliproxy_plugin_free_fn free_buffer;
	cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

static int qoder_call_host(cliproxy_host_api* api, const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response) {
	return api->call(api->host_ctx, method, request, request_len, response);
}
static void qoder_free_host_buffer(cliproxy_host_api* api, void* ptr, size_t len) {
	api->free_buffer(ptr, len);
}

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void cliproxyPluginFree(void*, size_t);
extern void cliproxyPluginShutdown(void);
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qoder"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
	"gopkg.in/yaml.v3"
)

const (
	// pluginID is the host's identity for this plugin: the shared-library file
	// name without extension, the plugins.configs key and the prefix of every
	// browser-navigable resource route.
	pluginID = "cpa-qoder"
	// providerName is the provider key: credential type, model owner and the
	// routing prefix.
	providerName      = "qoder"
	pluginDisplayName = "Qoder"

	resourceBasePath   = "/v0/resource/plugins/" + pluginID
	managementBasePath = "/v0/management"

	usageResourcePath = "/panel"
	loginResourcePath = "/login"

	statusRoute       = "/plugins/qoder/status"
	panelViewRoute    = "/plugins/qoder/view"
	panelCheckinRoute = "/plugins/qoder/checkin"
	connectRoute      = "/plugins/qoder/connect"

	modelCatalogKey = "qoder_model_catalog"
)

const (
	methodQuotaIdentifier = "quota.identifier"
	methodQuotaDescribe   = "quota.describe"
	methodQuotaFetch      = "quota.fetch"
	methodQuotaReset      = "quota.reset"
)

var pluginVersion = "dev"

var (
	hostAPI atomic.Pointer[C.cliproxy_host_api]

	settingsMu     sync.RWMutex
	pluginSettings = defaultPluginSettings()

	loginFlows   = map[string]*loginFlow{}
	loginFlowsMu sync.Mutex

	hostProxyURL atomic.Value
	hostAuthDir  atomic.Value
	loginBaseURL atomic.Value

	execManager = qoder.NewManager()
)

type pluginStatusError struct {
	status  int
	message string
}

func (e pluginStatusError) Error() string   { return e.message }
func (e pluginStatusError) StatusCode() int { return e.status }

type lifecycleRequest struct {
	ConfigYAML []byte `json:"config_yaml"`
}

type envelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *envelopeError  `json:"error,omitempty"`
}

type envelopeError struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	Retryable         bool   `json:"retryable,omitempty"`
	HTTPStatus        int    `json:"http_status,omitempty"`
	RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
}

type hostCallEnvelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type registration struct {
	SchemaVersion uint32                   `json:"schema_version"`
	Metadata      pluginapi.Metadata       `json:"metadata"`
	Capabilities  registrationCapabilities `json:"capabilities"`
}

type registrationCapabilities struct {
	ModelProvider         bool                         `json:"model_provider"`
	AuthProvider          bool                         `json:"auth_provider"`
	Executor              bool                         `json:"executor"`
	ExecutorModelScope    pluginapi.ExecutorModelScope `json:"executor_model_scope"`
	ExecutorInputFormats  []string                     `json:"executor_input_formats,omitempty"`
	ExecutorOutputFormats []string                     `json:"executor_output_formats,omitempty"`
	ManagementAPI         bool                         `json:"management_api"`
	QuotaProvider         bool                         `json:"quota_provider"`
}

type identifierResponse struct {
	Identifier string `json:"identifier"`
}

// authIdentifierResponse follows the multi-portal auth.identifier contract used
// by plugins such as cpa-workbuddy: one plugin exposes several OAuth entries
// (here Qoder国内 / Qoder国际) while every credential still belongs to the one
// credential/model provider "qoder".
type authIdentifierResponse struct {
	Identifier          string                `json:"identifier"`
	Identifiers         []string              `json:"identifiers,omitempty"`
	CredentialProviders []string              `json:"credential_providers,omitempty"`
	Entries             []authIdentifierEntry `json:"entries,omitempty"`
}

type authIdentifierEntry struct {
	Identifier string `json:"identifier"`
	Name       string `json:"name"`
}

type managementRegistrationResponse struct {
	Routes    []pluginapi.ManagementRoute `json:"routes,omitempty"`
	Resources []pluginapi.ResourceRoute   `json:"resources,omitempty"`
}

type executorStreamRequest struct {
	pluginapi.ExecutorRequest
	StreamID       string `json:"stream_id,omitempty"`
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type synchronousStreamResponse struct {
	Headers http.Header                     `json:"headers,omitempty"`
	Chunks  []pluginapi.ExecutorStreamChunk `json:"chunks,omitempty"`
}

func main() {}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) C.int {
	if plugin == nil {
		return 1
	}
	hostAPI.Store(host)
	plugin.abi_version = C.uint32_t(pluginabi.ABIVersion)
	plugin.call = C.cliproxy_plugin_call_fn(C.cliproxyPluginCall)
	plugin.free_buffer = C.cliproxy_plugin_free_fn(C.cliproxyPluginFree)
	plugin.shutdown = C.cliproxy_plugin_shutdown_fn(C.cliproxyPluginShutdown)
	return 0
}

//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) C.int {
	if response != nil {
		response.ptr = nil
		response.len = 0
	}
	if method == nil {
		writeResponse(response, errorEnvelope("invalid_method", "method is required"))
		return 1
	}
	var body []byte
	if request != nil && requestLen > 0 {
		body = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}
	raw, err := callHandler(C.GoString(method), body)
	if err != nil {
		writeResponse(response, errorEnvelopeFromError(err))
		return 1
	}
	writeResponse(response, raw)
	return 0
}

func callHandler(method string, body []byte) (raw []byte, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("qoder: panic handling %s: %v\n%s", method, recovered, debug.Stack())
			raw, err = nil, pluginStatusError{status: http.StatusInternalServerError, message: fmt.Sprintf("qoder: internal error handling %s", method)}
		}
	}()
	return handleMethodFunc(method, body)
}

var handleMethodFunc = handleMethod

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, length C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {
	hostAPI.Store(nil)
	stopScheduler()
}

func handleMethod(method string, request []byte) ([]byte, error) {
	switch method {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		configurePlugin(request)
		return okEnvelope(pluginRegistration())
	case pluginabi.MethodPluginQuiesce, pluginabi.MethodPluginShutdown:
		return okEnvelope(struct{}{})
	case pluginabi.MethodModelStatic:
		return okEnvelope(pluginapi.ModelResponse{Provider: providerName})
	case pluginabi.MethodModelForAuth:
		return handleModelsForAuth(request)
	case pluginabi.MethodAuthIdentifier:
		return okEnvelope(authIdentifierResponse{
			Identifier:          providerName,
			Identifiers:         []string{"qoder", "qoder-ai"},
			CredentialProviders: []string{providerName},
			Entries: []authIdentifierEntry{
				{Identifier: "qoder", Name: "Qoder国内"},
				{Identifier: "qoder-ai", Name: "Qoder国际"},
			},
		})
	case pluginabi.MethodExecutorIdentifier, methodQuotaIdentifier:
		return okEnvelope(identifierResponse{Identifier: providerName})
	case pluginabi.MethodAuthParse:
		return handleParseAuth(request)
	case pluginabi.MethodAuthLoginStart:
		return handleLoginStart(request)
	case pluginabi.MethodAuthLoginPoll:
		return handleLoginPoll(request)
	case pluginabi.MethodAuthRefresh:
		return handleRefreshAuth(request)
	case pluginabi.MethodExecutorExecute:
		return handleExecute(request)
	case pluginabi.MethodExecutorExecuteStream:
		return handleExecuteStream(request)
	case pluginabi.MethodExecutorCountTokens:
		return handleCountTokens(request)
	case pluginabi.MethodManagementRegister:
		return okEnvelope(managementRegistrationResponse{
			Routes: []pluginapi.ManagementRoute{
				{Method: http.MethodGet, Path: statusRoute},
				{Method: http.MethodPost, Path: connectRoute},
				{Method: http.MethodGet, Path: panelViewRoute},
				{Method: http.MethodPost, Path: panelCheckinRoute},
			},
			Resources: []pluginapi.ResourceRoute{
				{Path: usageResourcePath, Menu: "Qoder 控制面板", Description: "Qoder 账号签到、额度用量与模型调度总控制面板。"},
				{Path: loginResourcePath, Description: "添加 Qoder 账号；OAuth 页面会带上登录状态打开它。"},
			},
		})
	case pluginabi.MethodManagementHandle:
		return handleManagement(request)
	case methodQuotaDescribe:
		return handleQuotaDescribe()
	case methodQuotaFetch:
		return handleQuotaFetch(request)
	case methodQuotaReset:
		return handleQuotaReset()
	default:
		return errorEnvelope("unknown_method", "unknown method: "+method), nil
	}
}

func configurePlugin(raw []byte) {
	var req lifecycleRequest
	if json.Unmarshal(raw, &req) != nil || len(req.ConfigYAML) == 0 {
		return
	}
	next := pluginSettings
	var direct pluginSettingsData
	if yaml.Unmarshal(req.ConfigYAML, &direct) == nil && !direct.isZero() {
		next = mergePluginSettings(next, direct)
	} else {
		var full struct {
			Plugins struct {
				Configs map[string]pluginSettingsData `yaml:"configs"`
			} `yaml:"plugins"`
		}
		if yaml.Unmarshal(req.ConfigYAML, &full) == nil {
			for _, key := range []string{pluginID, providerName} {
				if configured, ok := full.Plugins.Configs[key]; ok && !configured.isZero() {
					next = mergePluginSettings(next, configured)
					break
				}
			}
		}
	}
	if _, ok := normalizeLoginBaseURL(next.LoginBaseURL); !ok {
		log.Printf("qoder: ignoring login_base_url %q: it must be an http or https origin such as http://127.0.0.1:8317", next.LoginBaseURL)
	}
	next = next.normalized()
	settingsMu.Lock()
	pluginSettings = next
	settingsMu.Unlock()
	loginBaseURL.Store(next.LoginBaseURL)
	startScheduler()
}

func pluginRegistration() registration {
	return registration{
		SchemaVersion: pluginabi.SchemaVersion,
		Metadata: pluginapi.Metadata{
			Name:             pluginDisplayName,
			Version:          pluginVersion,
			Author:           "qoder-cpa",
			GitHubRepository: "https://github.com/qoder-cpa/qoder-cpa-plugin",
			Logo:             pluginLogoDataURI(),
			ConfigFields:     pluginConfigFields(),
		},
		Capabilities: registrationCapabilities{
			ModelProvider:         true,
			AuthProvider:          true,
			Executor:              true,
			ExecutorModelScope:    pluginapi.ExecutorModelScopeOAuth,
			ExecutorInputFormats:  []string{"openai"},
			ExecutorOutputFormats: []string{"openai"},
			ManagementAPI:         true,
			QuotaProvider:         true,
		},
	}
}

// --- Host callbacks ---

func noteHostConfig(host pluginapi.HostConfigSummary) {
	if strings.TrimSpace(host.AuthDir) != "" {
		hostAuthDir.Store(strings.TrimSpace(host.AuthDir))
		hostProxyURL.Store(strings.TrimSpace(host.ProxyURL))
	}
}

// effectiveProxyURL is the proxy a request for a credential goes through, in
// CPA's own order: the credential's proxy_url, then the global proxy-url. An
// empty result leaves Go's default transport, which reads HTTP(S)_PROXY.
func effectiveProxyURL(credentialProxyURL string) string {
	if proxyURL := strings.TrimSpace(credentialProxyURL); proxyURL != "" {
		return proxyURL
	}
	proxyURL, _ := hostProxyURL.Load().(string)
	return proxyURL
}

func hostCall(method string, request []byte) ([]byte, error) {
	api := hostAPI.Load()
	if api == nil || api.call == nil {
		return nil, errors.New("host API unavailable")
	}
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))
	var cRequest unsafe.Pointer
	if len(request) > 0 {
		cRequest = C.CBytes(request)
		defer C.free(cRequest)
	}
	var response C.cliproxy_buffer
	rc := C.qoder_call_host(api, cMethod, (*C.uint8_t)(cRequest), C.size_t(len(request)), &response)
	var out []byte
	if response.ptr != nil && response.len > 0 {
		out = C.GoBytes(response.ptr, C.int(response.len))
	}
	if response.ptr != nil && api.free_buffer != nil {
		C.qoder_free_host_buffer(api, response.ptr, response.len)
	}
	if rc != 0 {
		return out, fmt.Errorf("host call %s returned %d", method, int(rc))
	}
	return out, nil
}

var hostCallFunc = hostCall

func callHostResult(method string, request []byte, destination any) error {
	raw, err := hostCallFunc(method, request)
	if err != nil {
		return err
	}
	var response hostCallEnvelope
	if err := json.Unmarshal(raw, &response); err != nil {
		return fmt.Errorf("decode host callback %s: %w", method, err)
	}
	if !response.OK {
		if response.Error != nil && response.Error.Message != "" {
			return errors.New(response.Error.Message)
		}
		return fmt.Errorf("host callback %s failed", method)
	}
	if destination == nil || len(response.Result) == 0 {
		return nil
	}
	if err := json.Unmarshal(response.Result, destination); err != nil {
		return fmt.Errorf("decode host callback result %s: %w", method, err)
	}
	return nil
}

type hostStreamMessage struct {
	StreamID    string         `json:"stream_id"`
	Payload     []byte         `json:"payload,omitempty"`
	Error       string         `json:"error,omitempty"`
	ErrorDetail *envelopeError `json:"error_detail,omitempty"`
}

var streamHostCall = hostCall

func streamEmit(streamID string, payload []byte) error {
	body, _ := json.Marshal(hostStreamMessage{StreamID: streamID, Payload: payload})
	raw, err := streamHostCall(pluginabi.MethodHostStreamEmit, body)
	if err != nil {
		return err
	}
	var response hostCallEnvelope
	if err := json.Unmarshal(raw, &response); err == nil && !response.OK {
		if response.Error != nil && response.Error.Message != "" {
			return errors.New(response.Error.Message)
		}
		return errors.New("host rejected stream emit")
	}
	return nil
}

func streamClose(streamID string, err error) {
	message := hostStreamMessage{StreamID: streamID}
	if err != nil {
		message.Error = err.Error()
		message.ErrorDetail = pluginError(err)
	}
	body, _ := json.Marshal(message)
	_, _ = streamHostCall(pluginabi.MethodHostStreamClose, body)
}

// --- Executor bridging ---

func decodeExecutorCredential(req pluginapi.ExecutorRequest) (*qoder.Credential, error) {
	cred, err := decodeCredential(req.StorageJSON)
	if err != nil {
		return nil, pluginStatusError{status: http.StatusUnauthorized, message: "invalid Qoder credential: " + err.Error()}
	}
	applyHostOwnedSettings(cred, req.AuthMetadata, req.AuthAttributes)
	return cred, nil
}

func requestProxyURL(req pluginapi.ExecutorRequest, cred *qoder.Credential) string {
	proxy := ""
	if cred != nil {
		proxy = cred.ProxyURL
	}
	if strings.TrimSpace(proxy) == "" && req.AuthMetadata != nil {
		if v, ok := req.AuthMetadata["proxy_url"].(string); ok {
			proxy = v
		}
	}
	return effectiveProxyURL(proxy)
}

func executorInput(req pluginapi.ExecutorRequest) ([]byte, string) {
	body := req.Payload
	if len(bytes.TrimSpace(body)) == 0 {
		body = req.OriginalRequest
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		var probe struct {
			Model string `json:"model"`
		}
		if json.Unmarshal(body, &probe) == nil {
			model = strings.TrimSpace(probe.Model)
		}
	}
	return body, model
}

// resolveExecutorModel strips the region prefix that the model catalog exposes
// (qoder/ for CN credentials, qoder-ai/ for international credentials) and
// returns the model name qoder.ResolveModel understands. A request carrying the
// other region's prefix is rejected. When the region prefix is disabled in the
// settings, unprefixed names are accepted while prefixed names stay supported.
func resolveExecutorModel(cred *qoder.Credential, rawModel string) (string, error) {
	trimmed := strings.TrimSpace(rawModel)
	region := qoder.NormalizeRegion(cred.Region)
	settings := currentSettings()
	ownPrefix, otherPrefix, regionLabel := "qoder/", "qoder-ai/", "国内"
	ownEnabled := settings.cnModelPrefixEnabled()
	prefixKey := "cn_model_prefix"
	if region == "global" {
		ownPrefix, otherPrefix, regionLabel = "qoder-ai/", "qoder/", "国际"
		ownEnabled = settings.intlModelPrefixEnabled()
		prefixKey = "intl_model_prefix"
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, strings.ToLower(otherPrefix)) {
		return "", pluginStatusError{status: http.StatusBadRequest, message: fmt.Sprintf("模型 %q 属于 Qoder 另一区域的模型，%s账号请使用前缀 %s", trimmed, regionLabel, ownPrefix)}
	}
	if strings.HasPrefix(lower, strings.ToLower(ownPrefix)) {
		rest := strings.TrimSpace(trimmed[len(ownPrefix):])
		if rest == "" {
			return "", pluginStatusError{status: http.StatusBadRequest, message: fmt.Sprintf("模型名缺少前缀 %s 后的具体模型", ownPrefix)}
		}
		return rest, nil
	}
	if !ownEnabled {
		return trimmed, nil
	}
	return "", pluginStatusError{status: http.StatusBadRequest, message: fmt.Sprintf("Qoder %s模型需使用前缀 %s（如 %s<模型名>），或在 config.yaml 关闭 plugins.configs.%s.%s", regionLabel, ownPrefix, ownPrefix, pluginID, prefixKey)}
}

func handleExecute(raw []byte) ([]byte, error) {
	var req pluginapi.ExecutorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	cred, err := decodeExecutorCredential(req)
	if err != nil {
		return nil, err
	}
	body, model := executorInput(req)
	model, err = resolveExecutorModel(cred, model)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	payload, err := qoder.Execute(ctx, execManager, cred, model, body, requestProxyURL(req, cred))
	if err != nil {
		return nil, err
	}
	return okEnvelope(pluginapi.ExecutorResponse{
		Payload: payload,
		Headers: http.Header{"Content-Type": []string{"application/json"}},
	})
}

func handleExecuteStream(raw []byte) ([]byte, error) {
	var req executorStreamRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	cred, err := decodeExecutorCredential(req.ExecutorRequest)
	if err != nil {
		return nil, err
	}
	body, model := executorInput(req.ExecutorRequest)
	model, err = resolveExecutorModel(cred, model)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	chunks, err := qoder.ExecuteStream(ctx, execManager, cred, model, body, requestProxyURL(req.ExecutorRequest, cred))
	if err != nil {
		cancel()
		return nil, err
	}
	coreChunks := make(chan pluginapi.ExecutorStreamChunk)
	go func() {
		defer close(coreChunks)
		for chunk := range chunks {
			select {
			case coreChunks <- pluginapi.ExecutorStreamChunk{Payload: chunk.Payload, Err: chunk.Err}:
			case <-ctx.Done():
				return
			}
		}
	}()
	headers := http.Header{"Content-Type": []string{"text/event-stream"}}
	if req.StreamID == "" {
		return collectStream(coreChunks, cancel, headers)
	}
	go pumpStream(req.StreamID, coreChunks, cancel)
	return okEnvelope(synchronousStreamResponse{Headers: headers})
}

func collectStream(chunks <-chan pluginapi.ExecutorStreamChunk, cancel context.CancelFunc, headers http.Header) ([]byte, error) {
	defer cancel()
	out := make([]pluginapi.ExecutorStreamChunk, 0)
	for chunk := range chunks {
		if chunk.Err != nil {
			drainStream(chunks)
			return nil, chunk.Err
		}
		if len(chunk.Payload) > 0 {
			out = append(out, pluginapi.ExecutorStreamChunk{Payload: chunk.Payload})
		}
	}
	return okEnvelope(synchronousStreamResponse{Headers: headers, Chunks: out})
}

func pumpStream(streamID string, chunks <-chan pluginapi.ExecutorStreamChunk, cancel context.CancelFunc) {
	var streamErr error
	emitting, closeHost := false, true
	defer func() {
		cancel()
		drainStream(chunks)
		if closeHost {
			streamClose(streamID, streamErr)
		}
	}()
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("qoder: panic pumping stream %s: %v\n%s", streamID, recovered, debug.Stack())
			closeHost = !emitting
			streamErr = pluginStatusError{status: http.StatusInternalServerError, message: "qoder: internal error streaming the response"}
		}
	}()
	for chunk := range chunks {
		if chunk.Err != nil {
			streamErr = chunk.Err
			return
		}
		if len(chunk.Payload) == 0 {
			continue
		}
		emitting = true
		err := streamEmit(streamID, chunk.Payload)
		emitting = false
		if err != nil {
			return
		}
	}
}

func drainStream(chunks <-chan pluginapi.ExecutorStreamChunk) {
	for range chunks {
	}
}

func handleCountTokens(raw []byte) ([]byte, error) {
	var req pluginapi.ExecutorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	body := req.OriginalRequest
	if len(bytes.TrimSpace(body)) == 0 {
		body = req.Payload
	}
	count := estimateInputTokens(body)
	payload, _ := json.Marshal(map[string]int64{"input_tokens": count})
	return okEnvelope(pluginapi.ExecutorResponse{Payload: payload})
}

// handleManagement dispatches management and resource routes.
func handleManagement(raw []byte) ([]byte, error) {
	var req pluginapi.ManagementRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	path := strings.TrimSpace(req.Path)
	if path == "" {
		path = strings.TrimSpace(req.Query.Get("path"))
	}
	switch path {
	case managementBasePath + statusRoute:
		return handleStatusAPI()
	case managementBasePath + connectRoute:
		return handleConnectAPI(req)
	case managementBasePath + panelViewRoute:
		return handlePanelViewAPI(req)
	case managementBasePath + panelCheckinRoute:
		return handlePanelCheckinAPI(req)
	case resourceBasePath + usageResourcePath:
		return serveShell(panelShell)
	case resourceBasePath + loginResourcePath:
		return serveShell(loginShell)
	}
	return okEnvelope(pluginapi.ManagementResponse{
		StatusCode: http.StatusNotFound,
		Headers:    http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
		Body:       []byte("Not found"),
	})
}

func handleStatusAPI() ([]byte, error) {
	body, _ := json.Marshal(map[string]any{
		"provider": providerName, "version": pluginVersion, "auth": "oauth+pat",
		"model_catalog": "dynamic", "auto_checkin": settingsAutoCheckin(), "checkin_time": settingsCheckinTime(),
	})
	return jsonManagementResponse(http.StatusOK, body), nil
}

func jsonManagementResponse(status int, body []byte) []byte {
	raw, _ := okEnvelope(pluginapi.ManagementResponse{
		StatusCode: status,
		Headers: http.Header{
			"Cache-Control":          []string{"no-store"},
			"Content-Type":           []string{"application/json; charset=utf-8"},
			"X-Content-Type-Options": []string{"nosniff"},
		},
		Body: body,
	})
	return raw
}

// --- Envelopes and errors ---

func okEnvelope(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope{OK: true, Result: raw})
}

func errorEnvelope(code, message string) []byte {
	raw, _ := json.Marshal(envelope{OK: false, Error: &envelopeError{Code: code, Message: message}})
	return raw
}

func errorEnvelopeFromError(err error) []byte {
	if err == nil {
		err = errors.New("plugin call failed")
	}
	raw, _ := json.Marshal(envelope{OK: false, Error: pluginError(err)})
	return raw
}

func pluginError(err error) *envelopeError {
	status := 0
	var statusError interface{ StatusCode() int }
	if errors.As(err, &statusError) {
		status = statusError.StatusCode()
	}
	retryAfterSeconds := 0
	var retryAfterError interface{ RetryAfter() *time.Duration }
	if errors.As(err, &retryAfterError) {
		if retryAfter := retryAfterError.RetryAfter(); retryAfter != nil && *retryAfter > 0 {
			retryAfterSeconds = int((*retryAfter + time.Second - 1) / time.Second)
		}
	}
	if status == 0 && errors.Is(err, context.DeadlineExceeded) {
		status = http.StatusGatewayTimeout
	}
	return &envelopeError{
		Code:              "plugin_error",
		Message:           err.Error(),
		Retryable:         status == http.StatusTooManyRequests || status >= http.StatusInternalServerError,
		HTTPStatus:        status,
		RetryAfterSeconds: retryAfterSeconds,
	}
}

func writeResponse(response *C.cliproxy_buffer, raw []byte) {
	if response == nil || len(raw) == 0 {
		return
	}
	ptr := C.CBytes(raw)
	if ptr == nil {
		return
	}
	response.ptr = ptr
	response.len = C.size_t(len(raw))
}

// cleanupLoginFlowsLocked drops expired pending sign-in flows.
func cleanupLoginFlowsLocked(now time.Time) {
	for state, flow := range loginFlows {
		if flow == nil {
			delete(loginFlows, state)
			continue
		}
		if now.After(flow.ExpiresAt) {
			delete(loginFlows, state)
		}
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
