package qauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const campaignsPath = "/sash/api/v1/me/campaigns"

// CampaignMachine carries the device identity headers Qoder's growth API checks.
type CampaignMachine struct {
	UID          string
	MachineID    string
	MachineToken string
	MachineType  string
	MachineCode  string
}

func campaignRequest(ctx context.Context, region *RegionConfig, bearer string, machine CampaignMachine, method, path, proxyURL string) (map[string]any, error) {
	if region == nil {
		region = CN
	}
	if strings.TrimSpace(bearer) == "" {
		return nil, fmt.Errorf("Qoder check-in requires a bearer token")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, region.OpenAPIBase+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Qoder")
	req.Header.Set("Cosy-ClientType", "10")
	req.Header.Set("Cosy-Version", "0.3.4")
	if machine.MachineID != "" {
		req.Header.Set("Cosy-MachineId", machine.MachineID)
	}
	if machine.MachineToken != "" {
		req.Header.Set("Cosy-MachineToken", machine.MachineToken)
	}
	if machine.MachineType != "" {
		req.Header.Set("Cosy-MachineType", machine.MachineType)
	}
	if machine.MachineCode != "" {
		req.Header.Set("Cosy-MachineCode", machine.MachineCode)
	}
	req.Header.Set("Cosy-MachineOS", HostMachineOS())
	if host := HostMachineHostname(machine.UID); host != "" {
		req.Header.Set("Cosy-MachineHostname", host)
	}
	origin := region.Origin
	if origin == "" {
		origin = "https://qoder.com.cn"
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", region.OpenAPIBase+"/growth-page/activity-iframe")

	resp, err := HTTPClient(proxyURL, 15*time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("Qoder check-in endpoint HTTP %d: %s", resp.StatusCode, TruncateErrorBody(body))
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return map[string]any{}, nil
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return nil, fmt.Errorf("decode Qoder check-in response: %w", err)
	}
	return parsed, nil
}

// FetchCampaigns lists the account's growth campaigns.
func FetchCampaigns(ctx context.Context, region *RegionConfig, bearer string, machine CampaignMachine, proxyURL string) (map[string]any, error) {
	return campaignRequest(ctx, region, bearer, machine, http.MethodGet, campaignsPath, proxyURL)
}

// ClaimCampaign claims one claimable campaign benefit.
func ClaimCampaign(ctx context.Context, region *RegionConfig, bearer string, machine CampaignMachine, campaignID, proxyURL string) error {
	campaignID = strings.TrimSpace(campaignID)
	if campaignID == "" {
		return fmt.Errorf("campaign id is empty")
	}
	_, err := campaignRequest(ctx, region, bearer, machine, http.MethodPost, campaignsPath+"/"+campaignID+"/claim", proxyURL)
	return err
}

// CampaignsFrom extracts the campaign object list from the various response
// wrappers Qoder uses ({"campaigns":[...]}, {"data":{"campaignList":[...]}},
// {"data":[...]}).
func CampaignsFrom(raw map[string]any) []map[string]any {
	if raw == nil {
		return nil
	}
	var out []map[string]any
	for _, key := range []string{"campaigns", "campaignList"} {
		if v, ok := raw[key].([]any); ok {
			out = append(out, toMaps(v)...)
		}
	}
	if data, ok := raw["data"].(map[string]any); ok {
		out = append(out, CampaignsFrom(data)...)
	} else if v, ok := raw["data"].([]any); ok {
		out = append(out, toMaps(v)...)
	}
	return out
}

func toMaps(v []any) []map[string]any {
	var out []map[string]any
	for _, item := range v {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// CampaignCounts counts claimed and claimable benefit campaigns.
func CampaignCounts(items []map[string]any) (claimed, claimable int) {
	for _, c := range items {
		if c["actionType"] != "CLAIM_BENEFIT" {
			continue
		}
		switch c["claimStatus"] {
		case "CLAIMED":
			claimed++
		case "CLAIMABLE":
			claimable++
		}
	}
	return
}

// CampaignID returns the identifier used by the claim endpoint.
func CampaignID(c map[string]any) string {
	if id, _ := c["campaignId"].(string); strings.TrimSpace(id) != "" {
		return strings.TrimSpace(id)
	}
	id, _ := c["id"].(string)
	return strings.TrimSpace(id)
}
