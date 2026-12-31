package routing

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

type routeEdit struct {
	ModelID             string
	ExpectedRevision    *int64
	PinnedChannelID     json.RawMessage
	PreferredChannelIDs json.RawMessage
	PreferredTargets    json.RawMessage
	ChannelID           string
	CredentialID        string
	CredentialType      string
	Weight              int
	Disabled            bool
}

func validRouteID(id string, maxLen int) bool {
	return id != "" && len(utf16.Encode([]rune(id))) <= maxLen && strings.IndexFunc(id, unicode.IsControl) == -1
}

func (in routeEdit) targets() ([]routeTarget, bool, bool) {
	legacy := in.PinnedChannelID != nil || in.PreferredChannelIDs != nil
	if legacy == (in.PreferredTargets != nil) {
		return nil, legacy, false
	}
	targets := []routeTarget{}
	if legacy {
		var pinned *string
		var channels []string
		if in.PinnedChannelID != nil && json.Unmarshal(in.PinnedChannelID, &pinned) != nil ||
			in.PreferredChannelIDs != nil && json.Unmarshal(in.PreferredChannelIDs, &channels) != nil {
			return nil, legacy, false
		}
		if channels == nil && pinned != nil {
			channels = []string{*pinned}
		}
		for _, id := range channels {
			targets = append(targets, routeTarget{ChannelID: strings.TrimSpace(id)})
		}
	} else {
		var requested []struct {
			ChannelID    string
			CredentialID *string
		}
		if json.Unmarshal(in.PreferredTargets, &requested) != nil || requested == nil {
			return nil, legacy, false
		}
		for _, item := range requested {
			target := routeTarget{ChannelID: strings.TrimSpace(item.ChannelID)}
			if item.CredentialID != nil {
				target.CredentialID = strings.TrimSpace(*item.CredentialID)
				if !validRouteID(target.CredentialID, 36) {
					return nil, legacy, false
				}
			}
			targets = append(targets, target)
		}
	}
	if len(targets) > maxRouteTargets {
		return nil, legacy, false
	}
	for i, target := range targets {
		if !validRouteID(target.ChannelID, 36) || slices.ContainsFunc(targets[:i], func(earlier routeTarget) bool {
			return earlier.matches(target.ChannelID, target.CredentialID)
		}) {
			return nil, legacy, false
		}
	}
	return targets, legacy, true
}

func (rt *Router) editRoute(w http.ResponseWriter, r *http.Request) {
	policy := strings.HasSuffix(r.URL.Path, "/credential-policy")
	input := routeEdit{CredentialType: "static", Weight: 100}
	var payload json.RawMessage
	if !httpapi.Decode(w, r, &payload) {
		return
	}
	if err := decodeRouteEdit(payload, &input, policy); err != nil {
		if policy {
			httpapi.Fail(w, 400, "invalid_model_route_policy", "模型密钥策略无效")
		} else {
			httpapi.Fail(w, 400, "invalid_model_route_pin", "请提交有效的首选顺序，清除时提交空列表")
		}
		return
	}
	model := strings.TrimSpace(input.ModelID)
	if !validRouteID(model, 200) {
		httpapi.Fail(w, 400, "invalid_model_route_model", "对外模型 ID 无效")
		return
	}
	if input.ExpectedRevision == nil || *input.ExpectedRevision < 0 {
		httpapi.Fail(w, 400, "invalid_model_route_revision", "路由版本无效")
		return
	}
	var targets []routeTarget
	var identity routeTarget
	var legacy bool
	if policy {
		identity = routeTarget{strings.TrimSpace(input.ChannelID), strings.TrimSpace(input.CredentialID)}
		if input.CredentialType != "static" || input.Weight < 1 || input.Weight > 100 ||
			!validRouteID(identity.ChannelID, 36) || !validRouteID(identity.CredentialID, 36) {
			httpapi.Fail(w, 400, "invalid_model_route_policy", "凭据或权重无效")
			return
		}
	} else {
		var ok bool
		if targets, legacy, ok = input.targets(); !ok {
			httpapi.Fail(w, 400, "invalid_model_route_pin", "请提交最多三个有效且不重复的首选目标")
			return
		}
	}

	ctx := r.Context()
	tx, err := rt.db.BeginTx(ctx, nil)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer tx.Rollback()
	locked := targets
	if policy {
		locked = []routeTarget{identity}
	}
	if err = lockRouteTargets(ctx, tx, locked); err != nil {
		httpapi.DBError(w, err)
		return
	}
	now := time.Now().UnixMilli()
	if _, err = tx.ExecContext(ctx, `insert into model_route_pins(model_id,updated_at) values($1,$2)
		on conflict do nothing`, model, now); err != nil {
		httpapi.DBError(w, err)
		return
	}
	var revision int64
	if err = tx.QueryRowContext(ctx, `select revision from model_route_pins where model_id=$1 for update`, model).Scan(&revision); err != nil {
		httpapi.DBError(w, err)
		return
	}
	if revision != *input.ExpectedRevision {
		httpapi.Fail(w, 409, "model_route_pin_revision_changed", "路由已变化，请刷新后再保存")
		return
	}
	routes, err := loadCatalog(ctx, tx)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	route := routes[model]
	if policy {
		if route == nil || !slices.ContainsFunc(route.Pool, func(c Candidate) bool {
			return identity.matches(c.Channel.ID, c.Key.ID)
		}) {
			httpapi.Fail(w, 400, "invalid_model_route_policy", "此密钥不属于模型候选池")
			return
		}
		err = updateRoutePolicy(ctx, tx, route, identity, Policy{input.Weight, input.Disabled}, now)
	} else {
		if route == nil || !route.Mapped && len(route.preferred) == 0 {
			httpapi.Fail(w, 404, "model_route_not_found", "对外模型不存在")
			return
		}
		if legacy && slices.ContainsFunc(route.preferred, func(target routeTarget) bool { return target.CredentialID != "" }) {
			httpapi.Fail(w, 409, "model_route_targets_required", "该模型已指定首选密钥，请使用 preferredTargets 更新顺序")
			return
		}
		for _, target := range targets {
			if !slices.ContainsFunc(route.Pool, func(c Candidate) bool {
				return target.matches(c.Channel.ID, c.Key.ID) && c.Selectable() == ""
			}) {
				httpapi.Fail(w, 400, "invalid_model_route_pin", "所选渠道或密钥当前无法参与该模型的路由")
				return
			}
		}
		err = updateRouteTargets(ctx, tx, route, targets, now)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	route.revision++
	detail := route.view(true, false)
	if policy {
		admin.Audit(r, "model_route.credential_policy.update", "model", model, fields{"modelId": model,
			"revision": route.revision, "channelId": identity.ChannelID, "credentialId": identity.CredentialID,
			"credentialType": input.CredentialType, "weight": input.Weight, "disabled": input.Disabled})
	} else {
		admin.Audit(r, "model_route.pin.update", "model", model, fields{"modelId": model, "revision": route.revision,
			"pinnedChannelId": detail["pinnedChannelId"], "preferredChannelIds": detail["preferredChannelIds"], "preferredTargets": targets})
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, 200, detail)
}

func decodeRouteEdit(payload []byte, input *routeEdit, policy bool) error {
	if len(payload) == 0 || payload[0] != '{' {
		return errors.New("expected route object")
	}
	// Use separate request shapes so a policy update cannot replace the preferred targets.
	if policy {
		var request struct {
			ModelID          string
			ExpectedRevision *int64
			ChannelID        string
			CredentialID     string
			CredentialType   string
			Weight           int
			Disabled         bool
		}
		request.CredentialType, request.Weight = input.CredentialType, input.Weight
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			return err
		}
		input.ModelID, input.ExpectedRevision = request.ModelID, request.ExpectedRevision
		input.ChannelID, input.CredentialID, input.CredentialType = request.ChannelID, request.CredentialID, request.CredentialType
		input.Weight, input.Disabled = request.Weight, request.Disabled
		return nil
	}
	var request struct {
		ModelID             string
		ExpectedRevision    *int64
		PinnedChannelID     json.RawMessage
		PreferredChannelIDs json.RawMessage
		PreferredTargets    json.RawMessage
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return err
	}
	input.ModelID, input.ExpectedRevision = request.ModelID, request.ExpectedRevision
	input.PinnedChannelID, input.PreferredChannelIDs, input.PreferredTargets = request.PinnedChannelID, request.PreferredChannelIDs, request.PreferredTargets
	return nil
}

func lockRouteTargets(ctx context.Context, tx *sql.Tx, targets []routeTarget) error {
	if len(targets) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `select id from channels where id=any($1::text[]) order by id for update`, preferredChannelIDs(targets)); err != nil {
		return err
	}
	keys := []string{}
	for _, t := range targets {
		if t.CredentialID != "" {
			keys = append(keys, t.CredentialID)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `select id from channel_keys where id=any($1::text[]) order by id for update`, keys)
	return err
}

func updateRouteTargets(ctx context.Context, tx *sql.Tx, route *Route, targets []routeTarget, now int64) error {
	ids := preferredChannelIDs(targets)
	var first *string
	if len(ids) > 0 {
		first = &ids[0]
	}
	encodedIDs, _ := json.Marshal(ids)
	encodedTargets, _ := json.Marshal(targets)
	if _, err := tx.ExecContext(ctx, `update model_route_pins set pinned_channel_id=$2,preferred_channel_ids=$3,
		preferred_targets=$4,revision=revision+1,updated_at=$5 where model_id=$1`,
		route.model, first, string(encodedIDs), string(encodedTargets), now); err != nil {
		return err
	}
	route.preferred = targets
	for i, c := range route.Pool {
		route.Pool[i].rank = route.preferredRank(c.Channel.ID, c.Key.ID)
	}
	return nil
}

func updateRoutePolicy(ctx context.Context, tx *sql.Tx, route *Route, identity routeTarget, policy Policy, now int64) error {
	key := keyRef(identity.ChannelID, identity.CredentialID)
	if policy.Weight == 100 && !policy.Disabled {
		if _, err := tx.ExecContext(ctx, `delete from model_route_credential_policies
			where model_id=$1 and channel_id=$2 and credential_id=$3`, route.model, identity.ChannelID, identity.CredentialID); err != nil {
			return err
		}
		delete(route.policy, key)
	} else {
		if _, err := tx.ExecContext(ctx, `insert into model_route_credential_policies(model_id,channel_id,credential_id,weight,disabled)
			values($1,$2,$3,$4,$5) on conflict(model_id,channel_id,credential_id) do update set weight=excluded.weight,disabled=excluded.disabled`,
			route.model, identity.ChannelID, identity.CredentialID, policy.Weight, policy.Disabled); err != nil {
			return err
		}
		route.policy[key] = policy
	}
	for i, c := range route.Pool {
		if identity.matches(c.Channel.ID, c.Key.ID) {
			route.Pool[i].Policy = policy
		}
	}
	_, err := tx.ExecContext(ctx, `update model_route_pins set revision=revision+1,updated_at=$2 where model_id=$1`, route.model, now)
	return err
}
