package gateway

import (
	"context"
	"log"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/robfig/cron/v3"
)

func (s *Server) refreshKeyModels(w http.ResponseWriter, r *http.Request) {
	c, err := channel.Load(r.Context(), s.db, r.PathValue("id"))
	if httpapi.ChannelReadError(w, err) {
		return
	}
	key, ok := c.Key(r.PathValue("keyId"))
	if !ok {
		httpapi.Fail(w, 404, "channel_key_not_found", "该渠道下的密钥不存在")
		return
	}
	if channel.WriteError(w, s.syncKeyModels(r.Context(), c, key)) {
		return
	}
	s.respondChannel(w, r, c.ID, 200)
}

func (s *Server) runModelSync(ctx context.Context) {
	for ctx.Err() == nil {
		now := time.Now()
		next := now.Truncate(time.Minute).Add(time.Minute)
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		var expression string
		err := s.db.QueryRowContext(ctx, "SELECT cron_expression FROM upstream_model_sync_settings WHERE id=1").Scan(&expression)
		if err != nil {
			continue
		}
		schedule, err := cron.ParseStandard(expression)
		if err != nil || !schedule.Next(next.Add(-time.Minute)).Equal(next) {
			continue
		}
		channels, err := channel.LoadAll(ctx, s.db)
		if err != nil {
			continue
		}
		workers := make(chan struct{}, 4)
		var pending sync.WaitGroup
		for _, c := range channels {
			if !c.Enabled {
				continue
			}
			for _, k := range c.Keys {
				if !k.AutoSyncModels || k.State != "ACTIVE" {
					continue
				}
				workers <- struct{}{}
				pending.Go(func() {
					defer func() { <-workers }()
					if err := s.syncKeyModels(ctx, c, k); err == nil {
						s.admin.ProvidersChanged()
					} else if ctx.Err() == nil {
						log.Printf("model synchronization failed for channel key %s (%T)", k.ID, err)
					}
				})
			}
		}
		pending.Wait()
	}
}

func (s *Server) syncKeyModels(parent context.Context, source channel.Channel, key channel.Key) error {
	if !source.Enabled || !key.AutoSyncModels || key.State != "ACTIVE" {
		return channel.Issue{Status: 400, Code: "model_sync_unavailable", Message: "请先启用渠道、密钥和定时同步"}
	}
	if _, busy := s.syncingModels.LoadOrStore(key.ID, true); busy {
		return channel.Issue{Status: 409, Code: "model_sync_in_progress", Message: "此凭据正在同步模型，请稍后再试"}
	}
	defer s.syncingModels.Delete(key.ID)
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	secret, err := s.credential(key)
	if err != nil {
		return err
	}
	var proxyRevision int64
	if key.EgressProxyID != "" {
		err = s.db.QueryRowContext(ctx, "SELECT revision FROM channel_egress_proxies WHERE id=$1", key.EgressProxyID).Scan(&proxyRevision)
		if err != nil {
			return err
		}
	}
	models, err := s.fetchModels(ctx, source, secret, key.EgressProxyID, modelProtocols(source), true)
	if err != nil {
		return err
	}
	if len(models) == 0 {
		return channel.Issue{Status: 502, Code: "model_catalog_unavailable", Message: "上游没有返回可用模型"}
	}
	fresh := make([]string, len(models))
	for i, m := range models {
		fresh[i] = m.ID
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	c, err := channel.Lock(ctx, tx, source.ID)
	if err != nil {
		return err
	}
	// Lock the shared proxy until commit, including when its ID stayed the same.
	if key.EgressProxyID != "" {
		var unchanged bool
		err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM channel_egress_proxies WHERE id=$1 AND revision=$2 FOR SHARE)", key.EgressProxyID, proxyRevision).Scan(&unchanged)
		if err != nil {
			return err
		}
		if !unchanged {
			return channel.Issue{Status: 409, Code: "model_sync_source_changed", Message: "同步期间出口代理已变化，请刷新后重试"}
		}
	}
	current, ok := c.Key(key.ID)
	if !ok || !c.Enabled || c.BaseURL != source.BaseURL || c.AuthType != source.AuthType || !slices.Equal(c.Protocols, source.Protocols) ||
		!maps.Equal(c.ProtocolAuthTypes, source.ProtocolAuthTypes) || !maps.Equal(c.ProtocolBaseURLs, source.ProtocolBaseURLs) ||
		!reflect.DeepEqual(c.RequestOverrides, source.RequestOverrides) || !reflect.DeepEqual(current, key) {
		return channel.Issue{Status: 409, Code: "model_sync_source_changed", Message: "同步期间配置或目录已变化，请刷新后重试"}
	}
	now := time.Now().UnixMilli()
	if !slices.Equal(fresh, key.Models) {
		if err = pruneDormantProtocols(ctx, tx, c); err != nil {
			return err
		}
		if err = replaceKeyModels(ctx, tx, key.ID, fresh); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO channel_models(channel_id,upstream_model,created_at)
            SELECT $1,unnest($2::varchar[]),$3 ON CONFLICT(channel_id,upstream_model) DO UPDATE SET catalog_active=true`,
			c.ID, fresh, now); err != nil {
			return err
		}
		// Retain custom mappings for temporarily missing models. Other keys
		// can still authorize the same model, so prune only orphaned grants.
		if _, err = tx.ExecContext(ctx, `UPDATE channel_models m SET catalog_active=false
            WHERE m.channel_id=$1 AND m.upstream_model=ANY($2::varchar[]) AND NOT EXISTS(
                SELECT 1 FROM channel_key_models km JOIN channel_keys k ON k.id=km.key_id
                WHERE k.channel_id=m.channel_id AND km.upstream_model=m.upstream_model)`, c.ID, key.Models); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM channel_models WHERE channel_id=$1 AND NOT catalog_active
            AND canonical_model_id IS NULL AND mapping_source IS NULL AND protocols IS NULL`, c.ID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE channels SET model_mapping_revision=model_mapping_revision+1,updated_at=$2 WHERE id=$1", c.ID, now); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE channel_keys SET models_synced_at=$2 WHERE id=$1", key.ID, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) syncSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		var req struct{ CronExpression string }
		if !httpapi.Decode(w, r, &req) {
			return
		}
		expr := strings.TrimSpace(req.CronExpression)
		schedule, err := cron.ParseStandard(expr)
		if len(expr) > 100 || len(strings.Fields(expr)) != 5 || err != nil || schedule.Next(time.Now()).IsZero() {
			httpapi.Fail(w, 400, "invalid_model_sync_cron", "请填写有可执行时间的五段 cron 表达式")
			return
		}
		_, err = s.db.ExecContext(r.Context(), "update upstream_model_sync_settings set cron_expression=$1,updated_at=$2 where id=1", expr, time.Now().UnixMilli())
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		admin.Audit(r, "upstream_model_sync_settings.update", "", "", nil)
	}
	var expr string
	var updated int64
	err := s.db.QueryRowContext(r.Context(), "select cron_expression,updated_at from upstream_model_sync_settings where id=1").Scan(&expr, &updated)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	zone := time.Local.String()
	if zone == "Local" {
		zone, _ = time.Now().Zone()
	}
	httpapi.JSON(w, 200, fields{"cronExpression": expr, "timeZone": zone, "updatedAt": updated})
}
