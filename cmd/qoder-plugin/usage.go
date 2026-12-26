package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qoder"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

const (
	panelCacheTTL       = 60 * time.Second
	panelRefreshFloor   = 5 * time.Second
	panelQuotaTimeout   = 15 * time.Second
	panelProbeTimeout   = 10 * time.Second
	panelStateVersion   = 1
	autoRetryInterval   = 15 * time.Minute
	schedulerTickPeriod = 45 * time.Second
)

// --- Host account helpers ---

func isQoderEntry(entry pluginapi.HostAuthFileEntry) bool {
	return strings.EqualFold(strings.TrimSpace(entry.Provider), providerName) ||
		strings.EqualFold(strings.TrimSpace(entry.Type), providerName)
}

func listQoderAccounts() ([]pluginapi.HostAuthFileEntry, error) {
	request, _ := json.Marshal(map[string]any{})
	var listed struct {
		Files []pluginapi.HostAuthFileEntry `json:"files"`
	}
	if err := callHostResult(pluginabi.MethodHostAuthList, request, &listed); err != nil {
		return nil, err
	}
	out := make([]pluginapi.HostAuthFileEntry, 0, len(listed.Files))
	for _, entry := range listed.Files {
		if isQoderEntry(entry) {
			out = append(out, entry)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func getHostQoderAuth(authIndex string) (*qoder.Credential, []byte, error) {
	request, _ := json.Marshal(pluginapi.HostAuthGetRequest{AuthIndex: authIndex})
	var response pluginapi.HostAuthGetResponse
	if err := callHostResult(pluginabi.MethodHostAuthGet, request, &response); err != nil {
		return nil, nil, err
	}
	cred, err := decodeCredential(response.JSON)
	if err != nil {
		return nil, response.JSON, err
	}
	return cred, response.JSON, nil
}

func entryFileName(entry pluginapi.HostAuthFileEntry) string {
	name := strings.TrimSpace(entry.Name)
	if name == "" {
		name = strings.TrimSpace(entry.ID)
	}
	if name == "" {
		return entry.AuthIndex
	}
	return filepath.Base(name)
}

func entryLabel(entry pluginapi.HostAuthFileEntry, cred *qoder.Credential) string {
	if cred != nil {
		if label := qoder.DisplayName(cred); strings.TrimSpace(label) != "" && label != "Qoder" {
			return label
		}
	}
	for _, candidate := range []string{entry.Label, entry.Email, entry.Note, entry.Name} {
		if v := strings.TrimSpace(candidate); v != "" {
			return v
		}
	}
	return "Qoder"
}

// --- Cache ---

type panelCacheEntry struct {
	fetchMu  sync.Mutex
	quota    *panelQuota
	quotaErr string
	quotaAt  time.Time
	probe    *qoder.CheckinResult
	probeErr string
	probeAt  time.Time
}

var panelCache = struct {
	sync.Mutex
	entries map[string]*panelCacheEntry
}{entries: make(map[string]*panelCacheEntry)}

func panelCacheKey(entry pluginapi.HostAuthFileEntry, cred *qoder.Credential) string {
	name := entryFileName(entry)
	if cred == nil {
		return name
	}
	secret := cred.PAT + "|" + cred.AccessToken + "|" + cred.RefreshToken
	return name + "|" + cred.UID + "|" + stableHashHex(secret)[:16]
}

func panelCacheEntryFor(key string) *panelCacheEntry {
	panelCache.Lock()
	defer panelCache.Unlock()
	entry, ok := panelCache.entries[key]
	if !ok {
		entry = &panelCacheEntry{}
		panelCache.entries[key] = entry
	}
	return entry
}

func invalidatePanelCache(key string) {
	panelCache.Lock()
	defer panelCache.Unlock()
	if strings.TrimSpace(key) == "" {
		panelCache.entries = make(map[string]*panelCacheEntry)
		return
	}
	for k := range panelCache.entries {
		if k == key || strings.HasPrefix(k, key+"|") {
			delete(panelCache.entries, k)
		}
	}
}

var panelNow = func() time.Time { return time.Now() }

// --- View model ---

type panelQuota struct {
	Plan                 string                   `json:"plan,omitempty"`
	UserTag              string                   `json:"user_tag,omitempty"`
	UserType             string                   `json:"user_type,omitempty"`
	OrgName              string                   `json:"org_name,omitempty"`
	UserQuota            *qauthQuota              `json:"user_quota,omitempty"`
	AddOnQuota           *qauthQuota              `json:"add_on_quota,omitempty"`
	Org                  *qauthOrgResourcePackage `json:"org,omitempty"`
	Used                 float64                  `json:"used"`
	Total                float64                  `json:"total"`
	Remaining            float64                  `json:"remaining"`
	TotalUsagePercentage float64                  `json:"total_usage_percentage"`
	IsQuotaExceeded      bool                     `json:"is_quota_exceeded"`
	ExpiresAtMs          int64                    `json:"expires_at_ms,omitempty"`
	ExpiresAt            string                   `json:"expires_at,omitempty"`
	UpdatedAt            string                   `json:"updated_at,omitempty"`
}

// panelCheckin is one credential's check-in state for the panel.
type panelCheckin struct {
	Status    string `json:"status"` // checked | claimable | none | error | unknown
	OK        bool   `json:"ok"`
	Already   bool   `json:"already"`
	Info      bool   `json:"info,omitempty"`
	Claimed   int    `json:"claimed"`
	Claimable int    `json:"claimable"`
	Message   string `json:"message,omitempty"`
	Date      string `json:"date,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type panelAccount struct {
	AuthIndex      string             `json:"auth_index"`
	FileName       string             `json:"file_name"`
	Label          string             `json:"label"`
	Nickname       string             `json:"nickname,omitempty"`
	Email          string             `json:"email,omitempty"`
	UID            string             `json:"uid,omitempty"`
	Plan           string             `json:"plan,omitempty"`
	UserTag        string             `json:"user_tag,omitempty"`
	UserType       string             `json:"user_type,omitempty"`
	AuthMethod     string             `json:"auth_method"`
	Region         string             `json:"region"`
	Status         string             `json:"status"`
	StatusKey      string             `json:"status_key"`
	StatusMessage  string             `json:"status_message,omitempty"`
	Disabled       bool               `json:"disabled"`
	Unavailable    bool               `json:"unavailable"`
	Note           string             `json:"note,omitempty"`
	Priority       int                `json:"priority,omitempty"`
	Weight         int                `json:"weight,omitempty"`
	TokenExpiresAt string             `json:"token_expires_at,omitempty"`
	TokenExpired   bool               `json:"token_expired,omitempty"`
	Quota          *panelQuota        `json:"quota,omitempty"`
	QuotaError     string             `json:"quota_error,omitempty"`
	Checkin        *panelCheckin      `json:"checkin,omitempty"`
	Models         []qoder.ModelEntry `json:"models,omitempty"`
	UpdatedAt      string             `json:"updated_at,omitempty"`
	LastRefresh    string             `json:"last_refresh,omitempty"`
	NextRetryAfter string             `json:"next_retry_after,omitempty"`
}

type panelTotals struct {
	Accounts     int     `json:"accounts"`
	Online       int     `json:"online"`
	CN           int     `json:"cn"`
	Global       int     `json:"global"`
	Disabled     int     `json:"disabled"`
	Remaining    float64 `json:"remaining"`
	Used         float64 `json:"used"`
	Total        float64 `json:"total"`
	CheckedToday int     `json:"checked_today"`
	Claimable    int     `json:"claimable"`
	QuotaOK      int     `json:"quota_ok"`
	QuotaErrors  int     `json:"quota_errors"`
}

type panelSchedule struct {
	Enabled       bool   `json:"enabled"`
	Time          string `json:"time"`
	NextRun       string `json:"next_run,omitempty"`
	NextRunText   string `json:"next_run_text,omitempty"`
	LastRun       string `json:"last_run,omitempty"`
	LastRunText   string `json:"last_run_text,omitempty"`
	LastAutoDate  string `json:"last_auto_date,omitempty"`
	LastAutoOK    int    `json:"last_auto_ok"`
	LastAutoTotal int    `json:"last_auto_total"`
	AutoRunning   bool   `json:"auto_running"`
}

type panelModel struct {
	ID        string   `json:"id"`
	Key       string   `json:"key"`
	Name      string   `json:"name,omitempty"`
	Credits   string   `json:"credits,omitempty"`
	Regions   []string `json:"regions"`
	CallNames []string `json:"call_names,omitempty"`
	Accounts  int      `json:"accounts"`
}

type panelConfig struct {
	PluginID        string   `json:"plugin_id"`
	PluginVersion   string   `json:"plugin_version"`
	AutoCheckin     bool     `json:"auto_checkin"`
	CheckinTime     string   `json:"checkin_time"`
	CNModelPrefix   bool     `json:"cn_model_prefix"`
	IntlModelPrefix bool     `json:"intl_model_prefix"`
	LoginBaseURL    string   `json:"login_base_url,omitempty"`
	StateFile       string   `json:"state_file,omitempty"`
	CheckinConfig   []string `json:"checkin_config,omitempty"`
}

type panelView struct {
	GeneratedAt string         `json:"generated_at"`
	Totals      panelTotals    `json:"totals"`
	Schedule    panelSchedule  `json:"schedule"`
	Accounts    []panelAccount `json:"accounts"`
	Models      []panelModel   `json:"models"`
	Config      panelConfig    `json:"config"`
	Error       string         `json:"error,omitempty"`
}

// --- Quota view types (aliases keep imports out of the struct definitions) ---

type qauthQuota = qauth.Quota
type qauthOrgResourcePackage = qauth.OrgResourcePackage

func quotaToPanel(info *qoder.QuotaInfo) *panelQuota {
	if info == nil {
		return nil
	}
	out := &panelQuota{
		Plan:                 info.Plan,
		UserTag:              info.UserTag,
		UserType:             info.UserType,
		OrgName:              info.OrgName,
		UserQuota:            info.UserQuota,
		AddOnQuota:           info.AddOnQuota,
		Org:                  info.OrgResourcePackage,
		Used:                 info.Used,
		Total:                info.Total,
		Remaining:            info.Remaining,
		TotalUsagePercentage: info.TotalUsagePercentage,
		IsQuotaExceeded:      info.IsQuotaExceeded,
		ExpiresAtMs:          info.ExpiresAtMs,
		UpdatedAt:            info.UpdatedAt.Format(time.RFC3339),
	}
	if info.ExpiresAtMs > 0 {
		out.ExpiresAt = time.UnixMilli(info.ExpiresAtMs).Format("2006-01-02 15:04")
	}
	return out
}

// --- Loading one account ---

func loadPanelAccount(ctx context.Context, entry pluginapi.HostAuthFileEntry, cred *qoder.Credential, forceQuota, forceProbe bool) panelAccount {
	now := panelNow()
	account := panelAccount{
		AuthIndex: entry.AuthIndex,
		FileName:  entryFileName(entry),
		Label:     entryLabel(entry, cred),
		Disabled:  entry.Disabled || (cred != nil && cred.Disabled),
		Priority:  entry.Priority,
		Note:      entry.Note,
	}
	if !entry.LastRefresh.IsZero() {
		account.LastRefresh = entry.LastRefresh.UTC().Format(time.RFC3339)
	}
	if !entry.NextRetryAfter.IsZero() {
		account.NextRetryAfter = entry.NextRetryAfter.UTC().Format(time.RFC3339)
	}
	if cred == nil {
		return finishAccountStatus(account, entry, nil, nil)
	}
	account.Nickname = cred.Nickname
	account.Email = cred.Email
	account.UID = cred.UID
	account.Plan = cred.Plan
	account.AuthMethod = cred.AuthMethod
	account.Region = cred.Region
	if cred.Note != "" {
		account.Note = cred.Note
	}
	if cred.Priority != 0 {
		account.Priority = cred.Priority
	}
	account.Weight = cred.Weight
	account.Models = qoder.ParseCatalog(cred.ModelCatalog)
	if cred.AuthMethod == "oauth" {
		if exp := qoder.ExpiresAtTime(cred); !exp.IsZero() {
			account.TokenExpiresAt = exp.Format(time.RFC3339)
			account.TokenExpired = now.After(exp.Add(-2 * time.Minute))
		}
	}

	if account.Disabled {
		account.Checkin = checkinFromState(account.FileName)
		return finishAccountStatus(account, entry, nil, nil)
	}

	key := panelCacheKey(entry, cred)
	cache := panelCacheEntryFor(key)
	cache.fetchMu.Lock()
	proxyURL := effectiveProxyURL(cred.ProxyURL)

	// Quota
	needQuota := cache.quotaAt.IsZero() || now.Sub(cache.quotaAt) >= panelCacheTTL
	if forceQuota && now.Sub(cache.quotaAt) >= panelRefreshFloor {
		needQuota = true
	}
	if needQuota {
		qctx, cancel := context.WithTimeout(ctx, panelQuotaTimeout)
		info, err := qoder.FetchQuota(qctx, execManager, cred, proxyURL)
		cancel()
		cache.quotaAt = now
		if err != nil {
			if info != nil && info.Total > 0 {
				cache.quota = quotaToPanel(info)
			} else {
				cache.quota = nil
			}
			cache.quotaErr = err.Error()
		} else {
			cache.quota = quotaToPanel(info)
			cache.quotaErr = ""
		}
	}

	// Check-in probe
	needProbe := cache.probeAt.IsZero() || now.Sub(cache.probeAt) >= panelCacheTTL
	if forceProbe && now.Sub(cache.probeAt) >= panelRefreshFloor {
		needProbe = true
	}
	if needProbe {
		pctx, cancel := context.WithTimeout(ctx, panelProbeTimeout)
		res, err := qoder.CheckinStatus(pctx, execManager, cred, proxyURL)
		cancel()
		cache.probeAt = now
		if err != nil {
			cache.probe = nil
			cache.probeErr = err.Error()
		} else {
			cache.probe = res
			cache.probeErr = ""
		}
	}

	quota := cache.quota
	quotaErr := cache.quotaErr
	probe := cache.probe
	probeErr := cache.probeErr
	probeAt := cache.probeAt
	cache.fetchMu.Unlock()

	account.Quota = quota
	account.QuotaError = quotaErr
	if quota != nil {
		account.UserTag = quota.UserTag
		account.UserType = quota.UserType
		if account.Plan == "" {
			account.Plan = defaultString(quota.Plan, quota.UserType)
		}
	}
	account.Checkin = composeCheckin(account.FileName, probe, probeErr, probeAt)
	account.UpdatedAt = now.Format(time.RFC3339)
	return finishAccountStatus(account, entry, quota, probe)
}

func finishAccountStatus(account panelAccount, entry pluginapi.HostAuthFileEntry, quota *panelQuota, probe *qoder.CheckinResult) panelAccount {
	if account.StatusKey == "" {
		switch {
		case account.Disabled:
			account.StatusKey, account.Status = "disabled", "已禁用"
		case entry.Unavailable:
			account.StatusKey, account.Status = "cooling", "冷却中"
		case account.QuotaError != "" && account.Quota == nil:
			account.StatusKey, account.Status = "error", "异常"
			account.StatusMessage = account.QuotaError
		case quota != nil && (quota.IsQuotaExceeded || (quota.Total > 0 && quota.Remaining <= 0)):
			account.StatusKey, account.Status = "exhausted", "额度不足"
		case account.TokenExpired && account.Checkin == nil:
			account.StatusKey, account.Status = "error", "已过期"
		default:
			account.StatusKey, account.Status = "active", "正常"
		}
	}
	if account.StatusMessage == "" {
		account.StatusMessage = strings.TrimSpace(entry.StatusMessage)
	}
	if account.StatusMessage == "" && account.QuotaError != "" {
		account.StatusMessage = account.QuotaError
	}
	return account
}

func composeCheckin(fileName string, probe *qoder.CheckinResult, probeErr string, probeAt time.Time) *panelCheckin {
	today := panelNow().Format("2006-01-02")
	state := accountStateFor(fileName)
	fromState := func(st *panelAccountState) *panelCheckin {
		if st == nil || st.Date != today {
			return nil
		}
		status := st.Status
		if status == "" {
			switch {
			case st.Already || st.OK:
				status = "checked"
			case st.Info:
				status = "none"
			default:
				status = "error"
			}
		}
		return &panelCheckin{
			Status: status, OK: st.OK, Already: st.Already, Info: st.Info,
			Claimed: st.Claimed, Claimable: st.Claimable, Message: st.Message,
			Date: st.Date, UpdatedAt: st.UpdatedAt,
		}
	}
	if stateOut := fromState(state); stateOut != nil && (stateOut.Status == "checked" || stateOut.Status == "error") {
		return stateOut
	}
	if probe != nil {
		out := &panelCheckin{
			OK: probe.OK, Already: probe.Already, Info: probe.Info,
			Claimed: probe.Claimed, Claimable: probe.Claimable, Message: probe.Message,
			Date: today,
		}
		if !probeAt.IsZero() {
			out.UpdatedAt = probeAt.Format(time.RFC3339)
		}
		switch {
		case probe.Claimable > 0:
			out.Status = "claimable"
		case probe.Claimed > 0 || probe.Already || probe.OK:
			out.Status = "checked"
		default:
			out.Status = "none"
		}
		return out
	}
	if stateOut := fromState(state); stateOut != nil {
		return stateOut
	}
	if probeErr != "" {
		return &panelCheckin{Status: "error", Message: probeErr, Date: today}
	}
	return &panelCheckin{Status: "unknown", Date: today}
}

// checkinFromState returns today's recorded check-in for a credential, if any.
func checkinFromState(fileName string) *panelCheckin {
	st := accountStateFor(fileName)
	today := panelNow().Format("2006-01-02")
	if st == nil || st.Date != today {
		return &panelCheckin{Status: "unknown", Date: today}
	}
	status := st.Status
	if status == "" {
		switch {
		case st.Already || st.OK:
			status = "checked"
		case st.Info:
			status = "none"
		default:
			status = "error"
		}
	}
	return &panelCheckin{
		Status: status, OK: st.OK, Already: st.Already, Info: st.Info,
		Claimed: st.Claimed, Claimable: st.Claimable, Message: st.Message,
		Date: st.Date, UpdatedAt: st.UpdatedAt,
	}
}

// --- Persistent state ---

type panelAccountState struct {
	Date      string `json:"date,omitempty"`
	Status    string `json:"status,omitempty"`
	OK        bool   `json:"ok,omitempty"`
	Already   bool   `json:"already,omitempty"`
	Info      bool   `json:"info,omitempty"`
	Claimed   int    `json:"claimed,omitempty"`
	Claimable int    `json:"claimable,omitempty"`
	Message   string `json:"message,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
	Auto      bool   `json:"auto,omitempty"`
}

type panelStateFile struct {
	Version         int                           `json:"version"`
	LastAutoDate    string                        `json:"last_auto_date,omitempty"`
	LastAutoAt      string                        `json:"last_auto_at,omitempty"`
	LastAutoAttempt string                        `json:"last_auto_attempt,omitempty"`
	LastAutoOK      int                           `json:"last_auto_ok,omitempty"`
	LastAutoTotal   int                           `json:"last_auto_total,omitempty"`
	Accounts        map[string]*panelAccountState `json:"accounts,omitempty"`
}

var (
	panelStateMu sync.Mutex
	autoRunning  atomic.Bool
)

func authDirectory() string {
	if v, ok := hostAuthDir.Load().(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cli-proxy-api")
	}
	return "."
}

func panelStatePath() string {
	return filepath.Join(authDirectory(), ".qoder-panel-state.json")
}

func loadPanelState() *panelStateFile {
	panelStateMu.Lock()
	defer panelStateMu.Unlock()
	return loadPanelStateLocked()
}

func loadPanelStateLocked() *panelStateFile {
	state := &panelStateFile{Version: panelStateVersion, Accounts: make(map[string]*panelAccountState)}
	raw, err := os.ReadFile(panelStatePath())
	if err != nil {
		return state
	}
	var parsed panelStateFile
	if json.Unmarshal(raw, &parsed) != nil {
		return state
	}
	if parsed.Accounts == nil {
		parsed.Accounts = make(map[string]*panelAccountState)
	}
	parsed.Version = panelStateVersion
	return &parsed
}

func savePanelStateLocked(state *panelStateFile) {
	if state == nil {
		return
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return
	}
	dir := authDirectory()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("qoder: cannot create state dir %s: %v", dir, err)
		return
	}
	path := panelStatePath()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		log.Printf("qoder: cannot write state file %s: %v", tmp, err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		log.Printf("qoder: cannot replace state file %s: %v", path, err)
	}
}

func accountStateFor(fileName string) *panelAccountState {
	state := loadPanelState()
	if st, ok := state.Accounts[fileName]; ok && st != nil {
		copied := *st
		return &copied
	}
	return nil
}

func recordAccountCheckin(fileName string, res *qoder.CheckinResult, err error, auto bool) {
	panelStateMu.Lock()
	defer panelStateMu.Unlock()
	state := loadPanelStateLocked()
	if state.Accounts == nil {
		state.Accounts = make(map[string]*panelAccountState)
	}
	now := panelNow()
	entry := &panelAccountState{
		Date:      now.Format("2006-01-02"),
		UpdatedAt: now.Format(time.RFC3339),
		Auto:      auto,
	}
	switch {
	case err != nil:
		entry.Status = "error"
		entry.Message = err.Error()
	case res != nil:
		entry.OK = res.OK
		entry.Already = res.Already
		entry.Info = res.Info
		entry.Claimed = res.Claimed
		entry.Claimable = res.Claimable
		entry.Message = res.Message
		switch {
		case res.OK || res.Already:
			entry.Status = "checked"
		case res.Claimable > 0:
			entry.Status = "claimable"
		case res.Info:
			entry.Status = "none"
		default:
			entry.Status = "error"
		}
	default:
		entry.Status = "error"
	}
	state.Accounts[fileName] = entry
	savePanelStateLocked(state)
}

// --- View building ---

func buildPanelView(ctx context.Context, refresh string, probe bool) panelView {
	view := panelView{GeneratedAt: panelNow().Format(time.RFC3339)}
	listed, err := listQoderAccounts()
	if err != nil {
		view.Error = "无法读取凭证列表: " + err.Error()
	}
	results := make([]panelAccount, len(listed))
	sem := make(chan struct{}, 4)
	var group sync.WaitGroup
	for i := range listed {
		i := i
		entry := listed[i]
		group.Add(1)
		go func() {
			defer group.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			defer func() {
				if recovered := recover(); recovered != nil {
					log.Printf("qoder: panic reading account %s: %v\n%s", entry.Name, recovered, debug.Stack())
					results[i] = panelAccount{
						AuthIndex: entry.AuthIndex, FileName: entryFileName(entry), Label: entryLabel(entry, nil),
						Status: "异常", StatusKey: "error", StatusMessage: "读取账号数据时出现内部错误", Disabled: entry.Disabled,
					}
				}
			}()
			cred, _, credErr := getHostQoderAuth(entry.AuthIndex)
			refreshName := strings.TrimSpace(refresh)
			matched := refreshName == "all" || refreshName == entry.AuthIndex || refreshName == entry.Name || refreshName == entryFileName(entry)
			forceQuota := matched
			forceProbe := matched
			if credErr != nil {
				account := panelAccount{
					AuthIndex: entry.AuthIndex, FileName: entryFileName(entry), Label: entryLabel(entry, nil),
					Disabled: entry.Disabled, Status: "异常", StatusKey: "error", StatusMessage: credErr.Error(),
				}
				if account.Disabled {
					account.Status, account.StatusKey = "已禁用", "disabled"
				}
				account.Checkin = composeCheckin(account.FileName, nil, "", time.Time{})
				results[i] = account
				return
			}
			results[i] = loadPanelAccount(ctx, entry, cred, forceQuota, forceProbe)
		}()
	}
	group.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		first, second := needsAttention(results[i]), needsAttention(results[j])
		if first != second {
			return first
		}
		return strings.ToLower(results[i].Label) < strings.ToLower(results[j].Label)
	})

	totals := panelTotals{Accounts: len(results)}
	state := loadPanelState()
	modelAgg := make(map[string]*panelModel)
	for _, account := range results {
		if account.Region == "global" {
			totals.Global++
		} else {
			totals.CN++
		}
		if account.Disabled {
			totals.Disabled++
		} else if account.StatusKey == "active" || account.StatusKey == "exhausted" {
			totals.Online++
		}
		if account.Quota != nil {
			totals.QuotaOK++
			totals.Remaining += account.Quota.Remaining
			totals.Used += account.Quota.Used
			totals.Total += account.Quota.Total
		}
		if account.QuotaError != "" {
			totals.QuotaErrors++
		}
		if account.Checkin != nil {
			if account.Checkin.Status == "checked" {
				totals.CheckedToday++
			}
			if account.Checkin.Status == "claimable" {
				totals.Claimable++
			}
		}
		modelIDs := qoder.ModelIDs(account.Models)
		for mi, model := range account.Models {
			agg := modelAgg[model.Key]
			if agg == nil {
				agg = &panelModel{ID: modelIDs[mi], Key: model.Key, Name: model.Name, Credits: model.Credits, Regions: []string{}}
				modelAgg[model.Key] = agg
			}
			if agg.ID == "" {
				agg.ID = modelIDs[mi]
			}
			if agg.Name == "" {
				agg.Name = model.Name
			}
			if agg.Credits == "" {
				agg.Credits = model.Credits
			}
			agg.Accounts++
			hasRegion := false
			for _, r := range agg.Regions {
				if r == account.Region {
					hasRegion = true
					break
				}
			}
			if !hasRegion {
				agg.Regions = append(agg.Regions, account.Region)
			}
		}
	}
	totals.CheckedToday = clampCount(totals.CheckedToday, totals.Accounts-totals.Disabled)
	settingsMu.RLock()
	settings := pluginSettings
	settingsMu.RUnlock()
	cnPrefix, intlPrefix := "", ""
	if settings.cnModelPrefixEnabled() {
		cnPrefix = "qoder/"
	}
	if settings.intlModelPrefixEnabled() {
		intlPrefix = "qoder-ai/"
	}
	models := make([]panelModel, 0, len(modelAgg))
	for _, agg := range modelAgg {
		sort.Strings(agg.Regions)
		for _, region := range agg.Regions {
			prefix := cnPrefix
			if region == "global" {
				prefix = intlPrefix
			}
			agg.CallNames = append(agg.CallNames, prefix+agg.ID)
		}
		models = append(models, *agg)
	}
	sort.SliceStable(models, func(i, j int) bool {
		if models[i].Accounts != models[j].Accounts {
			return models[i].Accounts > models[j].Accounts
		}
		return strings.ToLower(models[i].Key) < strings.ToLower(models[j].Key)
	})

	view.Totals = totals
	view.Accounts = results
	view.Models = models
	view.Schedule = buildPanelSchedule(state)
	view.Config = panelConfig{
		PluginID:        pluginID,
		PluginVersion:   pluginVersion,
		AutoCheckin:     settings.autoCheckinEnabled(),
		CheckinTime:     settings.CheckinTime,
		CNModelPrefix:   settings.cnModelPrefixEnabled(),
		IntlModelPrefix: settings.intlModelPrefixEnabled(),
		LoginBaseURL:    settings.LoginBaseURL,
		StateFile:       panelStatePath(),
		CheckinConfig: []string{
			"plugins:",
			"  configs:",
			"    " + pluginID + ":",
			fmt.Sprintf("      auto_checkin: %t", settings.autoCheckinEnabled()),
			fmt.Sprintf("      checkin_time: \"%s\"", settings.CheckinTime),
			fmt.Sprintf("      cn_model_prefix: %t", settings.cnModelPrefixEnabled()),
			fmt.Sprintf("      intl_model_prefix: %t", settings.intlModelPrefixEnabled()),
		},
	}
	return view
}

func needsAttention(account panelAccount) bool {
	return account.StatusKey == "error" || account.QuotaError != ""
}

func clampCount(value, max int) int {
	if value < 0 {
		return 0
	}
	if max >= 0 && value > max {
		return max
	}
	return value
}

func buildPanelSchedule(state *panelStateFile) panelSchedule {
	settingsMu.RLock()
	settings := pluginSettings
	settingsMu.RUnlock()
	schedule := panelSchedule{
		Enabled:       settings.autoCheckinEnabled(),
		Time:          settings.CheckinTime,
		LastAutoDate:  state.LastAutoDate,
		LastAutoOK:    state.LastAutoOK,
		LastAutoTotal: state.LastAutoTotal,
		AutoRunning:   autoRunning.Load(),
	}
	if state.LastAutoAt != "" {
		schedule.LastRun = state.LastAutoAt
		if parsed, ok := qoder.ParseFlexibleTime(state.LastAutoAt); ok {
			schedule.LastRunText = parsed.Local().Format("01-02 15:04")
		}
	}
	if schedule.Enabled {
		if hour, minute, ok := parseCheckinClock(schedule.Time); ok {
			now := panelNow()
			next := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, now.Location())
			if !next.After(now) {
				next = next.Add(24 * time.Hour)
			}
			schedule.NextRun = next.Format(time.RFC3339)
			schedule.NextRunText = next.Format("01-02 15:04")
		}
	}
	return schedule
}

func parseCheckinClock(value string) (int, int, bool) {
	value = strings.TrimSpace(value)
	if len(value) != 5 || value[2] != ':' {
		return 0, 0, false
	}
	var hour, minute int
	if _, err := fmt.Sscanf(value, "%d:%d", &hour, &minute); err != nil {
		return 0, 0, false
	}
	if hour < 0 || hour > 23 || minute < 0 || minute > 59 {
		return 0, 0, false
	}
	return hour, minute, true
}

// --- Panel APIs ---

func handlePanelViewAPI(req pluginapi.ManagementRequest) ([]byte, error) {
	if req.Method != "" && !strings.EqualFold(req.Method, http.MethodGet) {
		return connectError(http.StatusMethodNotAllowed, "method not allowed")
	}
	refresh := strings.TrimSpace(req.Query.Get("refresh"))
	probe := req.Query.Get("probe") != "0"
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	view := buildPanelView(ctx, refresh, probe)
	body, err := json.Marshal(view)
	if err != nil {
		return nil, err
	}
	return jsonManagementResponse(http.StatusOK, body), nil
}

type checkinAPIRequest struct {
	AuthIndex string `json:"auth_index"`
	FileName  string `json:"file_name"`
	All       bool   `json:"all"`
}

type checkinAPIResult struct {
	AuthIndex string `json:"auth_index"`
	FileName  string `json:"file_name"`
	Label     string `json:"label"`
	OK        bool   `json:"ok"`
	Already   bool   `json:"already"`
	Info      bool   `json:"info,omitempty"`
	Claimed   int    `json:"claimed"`
	Claimable int    `json:"claimable"`
	Earned    int    `json:"earned"`
	Message   string `json:"message"`
	Error     string `json:"error,omitempty"`
}

func handlePanelCheckinAPI(req pluginapi.ManagementRequest) ([]byte, error) {
	if !strings.EqualFold(req.Method, http.MethodPost) {
		return connectError(http.StatusMethodNotAllowed, "method not allowed")
	}
	var input checkinAPIRequest
	if err := json.Unmarshal(req.Body, &input); err != nil {
		return connectError(http.StatusBadRequest, "invalid check-in request")
	}
	listed, err := listQoderAccounts()
	if err != nil {
		return connectError(http.StatusBadGateway, "无法读取凭证列表: "+err.Error())
	}
	targets := make([]pluginapi.HostAuthFileEntry, 0, len(listed))
	for _, entry := range listed {
		if entry.Disabled {
			continue
		}
		if input.All ||
			(input.AuthIndex != "" && entry.AuthIndex == input.AuthIndex) ||
			(input.FileName != "" && (entry.Name == input.FileName || entryFileName(entry) == input.FileName || entry.AuthIndex == input.FileName)) {
			targets = append(targets, entry)
		}
	}
	if len(targets) == 0 && !input.All {
		return connectError(http.StatusNotFound, "未找到要签到的账号")
	}
	results := make([]checkinAPIResult, len(targets))
	sem := make(chan struct{}, 4)
	var group sync.WaitGroup
	for i := range targets {
		i := i
		entry := targets[i]
		group.Add(1)
		go func() {
			defer group.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			fileName := entryFileName(entry)
			result := checkinAPIResult{AuthIndex: entry.AuthIndex, FileName: fileName, Label: entryLabel(entry, nil)}
			defer func() {
				if recovered := recover(); recovered != nil {
					log.Printf("qoder: panic checking in %s: %v\n%s", fileName, recovered, debug.Stack())
					result.Error = "internal error"
					result.Message = "内部错误"
					results[i] = result
				}
			}()
			cred, _, credErr := getHostQoderAuth(entry.AuthIndex)
			if credErr != nil {
				result.Error = credErr.Error()
				result.Message = "读取凭证失败: " + credErr.Error()
				recordAccountCheckin(fileName, nil, credErr, false)
				results[i] = result
				return
			}
			result.Label = entryLabel(entry, cred)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			res, checkinErr := qoder.Checkin(ctx, execManager, cred, effectiveProxyURL(cred.ProxyURL))
			recordAccountCheckin(fileName, res, checkinErr, false)
			invalidatePanelCache(fileName)
			if checkinErr != nil {
				result.Error = checkinErr.Error()
				result.Message = "签到失败: " + checkinErr.Error()
			} else if res != nil {
				result.OK = res.OK
				result.Already = res.Already
				result.Info = res.Info
				result.Claimed = res.Claimed
				result.Claimable = res.Claimable
				result.Earned = res.Earned
				result.Message = res.Message
			}
			results[i] = result
		}()
	}
	group.Wait()
	body, _ := json.Marshal(map[string]any{"results": results})
	return jsonManagementResponse(http.StatusOK, body), nil
}

// --- Automatic check-in scheduler ---

var (
	schedulerMu      sync.Mutex
	schedulerStop    chan struct{}
	schedulerRunning bool
)

func startScheduler() {
	schedulerMu.Lock()
	defer schedulerMu.Unlock()
	if schedulerRunning {
		return
	}
	schedulerRunning = true
	stop := make(chan struct{})
	schedulerStop = stop
	go schedulerLoop(stop)
}

func stopScheduler() {
	schedulerMu.Lock()
	defer schedulerMu.Unlock()
	if schedulerRunning && schedulerStop != nil {
		close(schedulerStop)
	}
	schedulerRunning = false
	schedulerStop = nil
}

func schedulerLoop(stop <-chan struct{}) {
	initial := time.NewTimer(12 * time.Second)
	defer initial.Stop()
	select {
	case <-stop:
		return
	case <-initial.C:
		maybeRunAutoCheckin(stop)
	}
	ticker := time.NewTicker(schedulerTickPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			maybeRunAutoCheckin(stop)
		}
	}
}

func maybeRunAutoCheckin(stop <-chan struct{}) {
	if !settingsAutoCheckin() {
		return
	}
	now := panelNow()
	hour, minute, ok := parseCheckinClock(settingsCheckinTime())
	if !ok {
		return
	}
	scheduled := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, now.Location())
	if now.Before(scheduled) {
		return
	}
	today := now.Format("2006-01-02")
	state := loadPanelState()
	if state.LastAutoDate == today {
		return
	}
	if state.LastAutoAttempt != "" {
		if lastAttempt, ok := qoder.ParseFlexibleTime(state.LastAutoAttempt); ok && now.Sub(lastAttempt) < autoRetryInterval {
			return
		}
	}
	if !autoRunning.CompareAndSwap(false, true) {
		return
	}
	defer autoRunning.Store(false)
	runAutoCheckin(stop, today)
}

func runAutoCheckin(stop <-chan struct{}, today string) {
	listed, err := listQoderAccounts()
	if err != nil {
		log.Printf("qoder: auto check-in skipped: cannot list credentials: %v", err)
		return
	}
	targets := make([]pluginapi.HostAuthFileEntry, 0, len(listed))
	for _, entry := range listed {
		if entry.Disabled {
			continue
		}
		targets = append(targets, entry)
	}
	now := panelNow()
	if len(targets) == 0 {
		panelStateMu.Lock()
		state := loadPanelStateLocked()
		state.LastAutoDate = today
		state.LastAutoAt = now.Format(time.RFC3339)
		state.LastAutoAttempt = now.Format(time.RFC3339)
		state.LastAutoOK = 0
		state.LastAutoTotal = 0
		savePanelStateLocked(state)
		panelStateMu.Unlock()
		return
	}
	results := make([]*qoder.CheckinResult, len(targets))
	errs := make([]error, len(targets))
	sem := make(chan struct{}, 3)
	var group sync.WaitGroup
	for i := range targets {
		i := i
		entry := targets[i]
		group.Add(1)
		go func() {
			defer group.Done()
			select {
			case <-stop:
				return
			case sem <- struct{}{}:
			}
			defer func() { <-sem }()
			defer func() {
				if recovered := recover(); recovered != nil {
					log.Printf("qoder: panic during auto check-in for %s: %v\n%s", entry.Name, recovered, debug.Stack())
					errs[i] = errors.New("internal error")
				}
			}()
			cred, _, credErr := getHostQoderAuth(entry.AuthIndex)
			if credErr != nil {
				errs[i] = credErr
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			res, checkinErr := qoder.Checkin(ctx, execManager, cred, effectiveProxyURL(cred.ProxyURL))
			results[i] = res
			errs[i] = checkinErr
		}()
	}
	group.Wait()

	okCount, total := 0, 0
	for i, entry := range targets {
		if results[i] == nil && errs[i] == nil {
			continue // cancelled
		}
		total++
		fileName := entryFileName(entry)
		recordAccountCheckin(fileName, results[i], errs[i], true)
		invalidatePanelCache(fileName)
		if errs[i] == nil && results[i] != nil && (results[i].OK || results[i].Already) {
			okCount++
		}
	}
	panelStateMu.Lock()
	state := loadPanelStateLocked()
	state.LastAutoAt = panelNow().Format(time.RFC3339)
	state.LastAutoAttempt = panelNow().Format(time.RFC3339)
	state.LastAutoOK = okCount
	state.LastAutoTotal = total
	if okCount > 0 || total == 0 {
		state.LastAutoDate = today
	}
	savePanelStateLocked(state)
	panelStateMu.Unlock()
}
