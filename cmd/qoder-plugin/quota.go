package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CPA's quota provider contract: the method names and wire shapes mirror the
// host's types; the SDK this plugin builds against predates them.
type quotaDescribeResponse struct {
	SupportedProviders []string `json:"supported_providers,omitempty"`
	DisplayName        string   `json:"display_name,omitempty"`
	SupportsReset      bool     `json:"supports_reset,omitempty"`
}

type quotaFetchRequest struct {
	AuthIndex string `json:"auth_index"`
}

type quotaSubscription struct {
	Plan     string `json:"plan,omitempty"`
	TierName string `json:"tierName,omitempty"`
	TierID   string `json:"tierId,omitempty"`
}

type quotaMetric struct {
	Key    string  `json:"key"`
	Label  string  `json:"label"`
	Value  float64 `json:"value"`
	Unit   string  `json:"unit,omitempty"`
	Format string  `json:"format,omitempty"`
}

type quotaBucket struct {
	Window            string  `json:"window,omitempty"`
	RemainingFraction float64 `json:"remainingFraction"`
	ResetTime         string  `json:"resetTime,omitempty"`
	Description       string  `json:"description,omitempty"`
}

type quotaGroup struct {
	DisplayName string        `json:"displayName,omitempty"`
	Buckets     []quotaBucket `json:"buckets,omitempty"`
}

type quotaFetchResponse struct {
	Subscription *quotaSubscription `json:"subscription,omitempty"`
	Summary      []quotaMetric      `json:"summary,omitempty"`
	Groups       []quotaGroup       `json:"groups,omitempty"`
}

type quotaResetResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
}

func handleQuotaDescribe() ([]byte, error) {
	return okEnvelope(quotaDescribeResponse{SupportedProviders: []string{providerName}, DisplayName: pluginDisplayName})
}

func handleQuotaFetch(raw []byte) ([]byte, error) {
	var req quotaFetchRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	authIndex := strings.TrimSpace(req.AuthIndex)
	if authIndex == "" {
		return errorEnvelope("invalid_request", "auth_index is required"), nil
	}
	account, err := loadQuotaAccount(context.Background(), authIndex, true)
	if err != nil {
		return errorEnvelope("quota_unavailable", err.Error()), nil
	}
	return okEnvelope(quotaFromAccount(account))
}

func loadQuotaAccount(ctx context.Context, authIndex string, force bool) (panelAccount, error) {
	listed, err := listQoderAccounts()
	if err != nil {
		return panelAccount{}, err
	}
	for _, entry := range listed {
		if entry.AuthIndex == authIndex || entry.Name == authIndex || entry.ID == authIndex {
			cred, _, credErr := getHostQoderAuth(entry.AuthIndex)
			if credErr != nil {
				return panelAccount{}, credErr
			}
			account := loadPanelAccount(ctx, entry, cred, force, false)
			if account.QuotaError != "" {
				return account, errors.New(account.QuotaError)
			}
			return account, nil
		}
	}
	return panelAccount{}, fmt.Errorf("Qoder credential %q was not found", authIndex)
}

func quotaFromAccount(account panelAccount) quotaFetchResponse {
	var response quotaFetchResponse
	plan := defaultString(account.UserTag, defaultString(account.Plan, account.UserType))
	if plan != "" || account.Plan != "" {
		response.Subscription = &quotaSubscription{Plan: plan, TierName: account.UserTag, TierID: account.Plan}
	}
	quota := account.Quota
	if quota == nil {
		return response
	}
	group := quotaGroup{DisplayName: defaultString(plan, "Qoder")}
	if quota.Total > 0 {
		reset := ""
		if quota.ExpiresAtMs > 0 {
			reset = time.UnixMilli(quota.ExpiresAtMs).UTC().Format(time.RFC3339)
		}
		group.Buckets = append(group.Buckets, quotaBucket{
			Window:            "Plan",
			RemainingFraction: clampUnit(quota.Remaining / quota.Total),
			ResetTime:         reset,
			Description:       trimNumber(quota.Used) + " / " + trimNumber(quota.Total),
		})
	}
	if len(group.Buckets) > 0 {
		response.Groups = append(response.Groups, group)
	}
	response.Summary = append(response.Summary,
		quotaMetric{Key: "remaining", Label: "剩余额度", Value: quota.Remaining, Unit: "credits", Format: "number"},
		quotaMetric{Key: "used", Label: "已用额度", Value: quota.Used, Unit: "credits", Format: "number"},
		quotaMetric{Key: "total", Label: "总额度", Value: quota.Total, Unit: "credits", Format: "number"},
	)
	return response
}

func clampUnit(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func trimNumber(v float64) string {
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", v), "0"), ".")
}

func handleQuotaReset() ([]byte, error) {
	return okEnvelope(quotaResetResponse{Message: "Qoder quota cannot be reset"})
}
