package qoder

import (
	"context"
	"fmt"
	"time"

	"github.com/qoder-cpa/qoder-cpa-plugin/internal/qauth"
)

// QuotaInfo is the normalized allowance view for one credential.
type QuotaInfo struct {
	Plan                 string
	UserType             string
	UserTag              string
	OrgName              string
	UserQuota            *qauth.Quota
	AddOnQuota           *qauth.Quota
	OrgResourcePackage   *qauth.OrgResourcePackage
	Used                 float64
	Total                float64
	Remaining            float64
	TotalUsagePercentage float64
	IsQuotaExceeded      bool
	ExpiresAtMs          int64
	UpdatedAt            time.Time
}

// FetchQuota queries the account subscription state and authoritative usage.
func FetchQuota(ctx context.Context, mgr *Manager, cred *Credential, proxyURL string) (*QuotaInfo, error) {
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
	info := &QuotaInfo{UpdatedAt: time.Now()}

	uid := b.uid
	if raw, err := qauth.FetchUserStatus(ctx, uid, b.machineID, b.machineToken, b.machineType, b.region, b.proxyURL); err == nil {
		if st, ok := qauth.ParseAccountStatus(raw); ok {
			info.UserType = st.UserType
			info.Plan = st.Plan
			info.UserTag = st.UserTag
			info.OrgName = st.OrgName
			if info.UserTag == "" {
				info.UserTag = st.UserType
			}
		}
	}

	bearer, err := b.QuotaBearer(ctx)
	if err != nil {
		return info, fmt.Errorf("Qoder quota token: %w", err)
	}
	usage, err := qauth.FetchQuotaUsage(ctx, bearer, b.region, b.proxyURL)
	if err != nil {
		return info, err
	}
	info.UserQuota = usage.UserQuota
	info.AddOnQuota = usage.AddOnQuota
	info.OrgResourcePackage = usage.OrgResourcePackage
	info.TotalUsagePercentage = usage.TotalUsagePercentage
	info.IsQuotaExceeded = usage.IsQuotaExceeded
	info.ExpiresAtMs = usage.ExpiresAtMs
	if info.UserType == "" {
		info.UserType = usage.UserType
	}
	if info.Plan == "" {
		info.Plan = usage.UsageType
	}

	var used, total, remaining float64
	for _, quota := range []*qauth.Quota{usage.UserQuota, usage.AddOnQuota} {
		if quota != nil {
			used += quota.Used
			total += quota.Total
			remaining += quota.Remaining
		}
	}
	if usage.OrgResourcePackage != nil && usage.OrgResourcePackage.Available {
		used += usage.OrgResourcePackage.Used
		total += usage.OrgResourcePackage.Cap
		remaining += usage.OrgResourcePackage.Remaining
	}
	info.Used = used
	info.Total = total
	info.Remaining = remaining
	return info, nil
}
