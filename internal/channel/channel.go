// Package channel loads and validates upstream channels, keys and model assignments.
package channel

import (
	"encoding/json"
	"slices"
	"time"
)

type Channel struct {
	ID                        string            `json:"id"`
	Name                      string            `json:"name"`
	BaseURL                   string            `json:"baseUrl"`
	AuthType                  string            `json:"authType"`
	ProtocolAuthTypes         map[string]string `json:"protocolAuthTypes"`
	ProtocolBaseURLs          map[string]string `json:"protocolBaseUrls"`
	Protocols                 []string          `json:"protocols"`
	Enabled                   bool              `json:"enabled"`
	CredentialSet             bool              `json:"credentialSet"`
	CreatedAt                 int64             `json:"createdAt"`
	UpdatedAt                 int64             `json:"updatedAt"`
	Models                    []string          `json:"models"`
	ModelMappings             []Model           `json:"modelMappings"`
	ModelMappingRevision      int64             `json:"modelMappingRevision"`
	Keys                      []Key             `json:"keys"`
	EgressProxies             []EgressProxy     `json:"egressProxies"`
	RequestOverrides          map[string]any    `json:"requestOverrides"`
	RequestPassthrough        bool              `json:"requestPassthrough"`
	RequestPassthroughHeaders []string          `json:"requestPassthroughHeaders"`
	ResponsesWebSocket        bool              `json:"responsesWebSocket"`
	Quota                     Quota             `json:"quota"`
	KeyDisablePolicySet       bool              `json:"keyDisablePolicySet"`
	KeyDisableMode            string            `json:"keyDisableMode"`
	KeyDisablePolicy          json.RawMessage   `json:"-"`
	KeyDisablePolicyRevision  int64             `json:"-"`
}

type Model struct {
	UpstreamModel    string   `json:"upstreamModel"`
	CanonicalModelID string   `json:"canonicalModelId,omitempty"`
	MappingSource    string   `json:"mappingSource,omitempty"`
	Protocols        []string `json:"protocols"`
}

func (m Model) PublicID() string {
	if m.CanonicalModelID != "" {
		return m.CanonicalModelID
	}
	return m.UpstreamModel
}

type Key struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	EgressProxyID     string     `json:"egressProxyId,omitempty"`
	State             string     `json:"state"`
	CredentialSet     bool       `json:"credentialSet"`
	Models            []string   `json:"models"`
	RateLimit         Limits     `json:"rateLimit"`
	DailyUsage        DailyUsage `json:"dailyUsage"`
	StateVersion      int64      `json:"stateVersion"`
	ConfigVersion     int64      `json:"configVersion"`
	AutoDisableUntil  *int64     `json:"autoDisableUntil"`
	ProbeUntil        *int64     `json:"probeUntil"`
	AutoDisableReason string     `json:"autoDisableReason,omitempty"`
	Quota             *Quota     `json:"quota"`
	AutoSyncModels    bool       `json:"autoSyncModels"`
	ModelsSyncedAt    *int64     `json:"modelsSyncedAt"`
	Ciphertext, Nonce string     `json:"-"`
}

type DailyUsage struct {
	Requests int64  `json:"requests"`
	Tokens   int64  `json:"tokens"`
	USDCost  string `json:"usdCost"`
}

func (k Key) Routable(now int64) bool {
	return Routable(k.State, k.AutoDisableUntil, k.ProbeUntil, now)
}

// RecoveryAt returns the earliest time a temporary key can be probed, or zero
// when the key has no scheduled recovery.
func (k Key) RecoveryAt() int64 {
	if k.State != "AUTO_TEMPORARY" || k.AutoDisableUntil == nil {
		return 0
	}
	if k.ProbeUntil != nil {
		return max(*k.AutoDisableUntil, *k.ProbeUntil)
	}
	return *k.AutoDisableUntil
}

// Routable checks whether a key can serve traffic or take a recovery probe.
func Routable(state string, autoDisableUntil, probeUntil *int64, now int64) bool {
	return state == "ACTIVE" || state == "AUTO_TEMPORARY" && autoDisableUntil != nil &&
		*autoDisableUntil <= now && (probeUntil == nil || *probeUntil <= now)
}

func (c Channel) Key(id string) (Key, bool) {
	for _, k := range c.Keys {
		if k.ID == id {
			return k, true
		}
	}
	return Key{}, false
}

func (c Channel) Mapping(model string) (Model, bool) {
	for _, m := range c.ModelMappings {
		if m.UpstreamModel == model {
			return m, true
		}
	}
	return Model{}, false
}

// ModelKey selects a routable key for an optional model and explicit key ID.
func (c Channel) ModelKey(keyID, model string) (Key, error) {
	for _, key := range c.Keys {
		if keyID != "" && key.ID != keyID {
			continue
		}
		if !key.Routable(time.Now().UnixMilli()) {
			if keyID != "" {
				return Key{}, Issue{400, "channel_key_unavailable", "该密钥已停用"}
			}
			continue
		}
		if model == "" || slices.Contains(key.Models, model) {
			return key, nil
		}
		if keyID != "" {
			return Key{}, Issue{400, "model_not_authorized", "该密钥未授权指定模型"}
		}
	}
	if keyID != "" {
		return Key{}, Issue{404, "channel_key_not_found", "渠道密钥不存在"}
	}
	return Key{}, Issue{400, "no_available_channel_key", "缺少可用的渠道密钥"}
}

type Quota struct {
	ProviderID        string         `json:"providerId"`
	Config            map[string]any `json:"config"`
	CredentialSource  string         `json:"credentialSource"`
	CredentialSet     bool           `json:"credentialSet"`
	Ciphertext, Nonce string         `json:"-"`
}

func (q *Quota) ApplyDefaults() {
	if q.Config == nil {
		q.Config = map[string]any{}
	}
	if q.CredentialSource == "" {
		q.CredentialSource = "CHANNEL_KEY"
	}
	q.CredentialSet = q.Ciphertext != ""
}

type EgressProxy struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	URL         string          `json:"url"`
	Username    *string         `json:"username"`
	PasswordSet bool            `json:"passwordSet"`
	Revision    int64           `json:"revision"`
	Bindings    json.RawMessage `json:"bindings"`
}
