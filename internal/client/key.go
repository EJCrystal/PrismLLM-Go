package client

import (
	"net/netip"
	"slices"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
)

type Key struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	KeyPrefix     string `json:"keyPrefix"`
	Enabled       bool   `json:"enabled"`
	ExpiresAt     *int64 `json:"expiresAt"`
	CreatedAt     int64  `json:"createdAt"`
	RotatedAt     *int64 `json:"rotatedAt"`
	RevokedAt     *int64 `json:"revokedAt"`
	ConfigVersion int64  `json:"configVersion"`
	channel.Limits
	AccessPolicy accessPolicy `json:"accessPolicy"`
	IPPolicy     ipPolicy     `json:"ipPolicy"`
	QuotaUsage   usage        `json:"quotaUsage"`
}

type usage struct {
	DailyTokens           int64  `json:"dailyTokens"`
	DailyUSDCost          string `json:"dailyUsdCost"`
	DailyRequests         int64  `json:"dailyRequests"`
	ConcurrentRequests    int    `json:"concurrentRequests"`
	CurrentMinuteRequests int    `json:"currentMinuteRequests"`
}

type accessPolicy struct {
	Channels    idScope  `json:"channels"`
	Models      idScope  `json:"models"`
	ChannelKeys keyScope `json:"channelKeys"`
}

type idScope struct {
	Mode string   `json:"mode"`
	IDs  []string `json:"ids"`
}

type keyScope struct {
	Mode string  `json:"mode"`
	Keys []grant `json:"keys"`
}

type grant struct {
	ChannelID      string `json:"channelId"`
	KeyID          string `json:"keyId"`
	CredentialType string `json:"credentialType"`
}

type ipPolicy struct {
	Allowlist []string `json:"allowlist"`
	Denylist  []string `json:"denylist"`
}

func allowsTarget(mode string, found bool) bool {
	return mode == "unrestricted" || mode == "allowlist" && found || mode == "denylist" && !found
}

func (s idScope) allows(id string) bool { return allowsTarget(s.Mode, slices.Contains(s.IDs, id)) }

func (k Key) AllowsModel(model string) bool { return k.AccessPolicy.Models.allows(model) }

func (k Key) AllowsRoute(channelID, keyID string) bool {
	scope := k.AccessPolicy.ChannelKeys
	return k.AccessPolicy.Channels.allows(channelID) && allowsTarget(scope.Mode, slices.Contains(scope.Keys, grant{channelID, keyID, "static"}))
}

func networkPrefix(raw string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(raw); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	return netip.ParsePrefix(raw)
}

func (k Key) AllowsIP(ip string) bool {
	p := k.IPPolicy
	if len(p.Allowlist)+len(p.Denylist) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	matches := func(rule string) bool {
		network, err := networkPrefix(rule)
		return err == nil && network.Contains(addr.Unmap())
	}
	return !slices.ContainsFunc(p.Denylist, matches) && (len(p.Allowlist) == 0 || slices.ContainsFunc(p.Allowlist, matches))
}
