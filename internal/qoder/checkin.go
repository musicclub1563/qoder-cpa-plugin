package qoder

import (
	"context"
	"fmt"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
)

// CheckinResult is the outcome of a daily check-in or check-in probe.
type CheckinResult struct {
	OK        bool   `json:"ok"`
	Already   bool   `json:"already"`
	Info      bool   `json:"info,omitempty"`
	Message   string `json:"message"`
	Claimed   int    `json:"claimed"`
	Claimable int    `json:"claimable"`
	Earned    int    `json:"earned"`
}

// Checkin performs the daily points claim: list campaigns, then claim every
// CLAIMABLE benefit campaign.
func Checkin(ctx context.Context, mgr *Manager, cred *Credential, proxyURL string) (*CheckinResult, error) {
	if mgr == nil {
		mgr = DefaultManager
	}
	b := mgr.BridgeFor(cred, proxyURL)
	if b == nil {
		return nil, fmt.Errorf("Qoder credential is empty")
	}
	if err := b.EnsureFresh(ctx); err != nil {
		return nil, err
	}
	bearer, err := checkinBearer(ctx, b)
	if err != nil {
		return nil, err
	}
	raw, err := qauth.FetchCampaigns(ctx, b.region, bearer, b.Machine(), b.proxyURL)
	if err != nil {
		return nil, err
	}
	items := qauth.CampaignsFrom(raw)
	claimed, claimable := qauth.CampaignCounts(items)
	result := &CheckinResult{Claimed: claimed, Claimable: claimable}
	if claimable == 0 {
		if claimed > 0 {
			result.OK = true
			result.Already = true
			result.Message = "今日已签到"
			return result, nil
		}
		result.Info = true
		result.Message = "暂无可领取的签到活动"
		return result, nil
	}
	okCount := 0
	for _, c := range items {
		if c["actionType"] != "CLAIM_BENEFIT" || c["claimStatus"] != "CLAIMABLE" {
			continue
		}
		if qauth.ClaimCampaign(ctx, b.region, bearer, b.Machine(), qauth.CampaignID(c), b.proxyURL) == nil {
			okCount++
		}
	}
	if okCount > 0 {
		result.OK = true
		result.Earned = okCount
		result.Claimed = claimed + okCount
		result.Claimable = claimable - okCount
		result.Message = fmt.Sprintf("签到成功（领取 %d 项积分活动）", okCount)
		return result, nil
	}
	result.Message = "领取未确认（可能异步入账，稍后刷新额度查看）"
	return result, nil
}

// CheckinStatus reads campaign state without claiming anything.
func CheckinStatus(ctx context.Context, mgr *Manager, cred *Credential, proxyURL string) (*CheckinResult, error) {
	if mgr == nil {
		mgr = DefaultManager
	}
	b := mgr.BridgeFor(cred, proxyURL)
	if b == nil {
		return nil, fmt.Errorf("Qoder credential is empty")
	}
	if err := b.EnsureFresh(ctx); err != nil {
		return nil, err
	}
	bearer, err := checkinBearer(ctx, b)
	if err != nil {
		return nil, err
	}
	raw, err := qauth.FetchCampaigns(ctx, b.region, bearer, b.Machine(), b.proxyURL)
	if err != nil {
		return nil, err
	}
	items := qauth.CampaignsFrom(raw)
	claimed, claimable := qauth.CampaignCounts(items)
	result := &CheckinResult{Claimed: claimed, Claimable: claimable}
	switch {
	case claimable > 0:
		result.Message = fmt.Sprintf("可领取 %d 项签到积分", claimable)
	case claimed > 0:
		result.OK = true
		result.Already = true
		result.Message = "今日已签到"
	default:
		result.Info = true
		result.Message = "暂无可领取的签到活动"
	}
	return result, nil
}

// checkinBearer prefers the region's OpenAPI bearer (needed by global), then
// falls back to the COSY security token.
func checkinBearer(ctx context.Context, b *Bridge) (string, error) {
	bearer, err := b.QuotaBearer(ctx)
	if err == nil && bearer != "" {
		return bearer, nil
	}
	if token := b.SecurityToken(); token != "" {
		return token, nil
	}
	if err != nil {
		return "", err
	}
	return "", fmt.Errorf("Qoder check-in token is unavailable")
}
