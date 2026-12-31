package requestlog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type priceRates struct {
	Input  string  `json:"inputPricePerMillion"`
	Output string  `json:"outputPricePerMillion"`
	Cached *string `json:"cachedInputPricePerMillion"`
	Write  *string `json:"cachedInputWritePricePerMillion"`
}

type priceTier struct {
	UpTo *int64 `json:"upToTokens"`
	priceRates
}

// Price captures the pricing rules selected for a request.
type Price struct {
	ID            string      `json:"id"`
	ChannelID     string      `json:"channelId,omitempty"`
	ChannelName   string      `json:"channelName,omitempty"`
	UpstreamModel string      `json:"upstreamModel,omitempty"`
	Models        []string    `json:"upstreamModels,omitempty"`
	ModelID       string      `json:"modelId,omitempty"`
	Currency      string      `json:"currency"`
	Mode          string      `json:"pricingMode"`
	PerRequest    *string     `json:"perRequestPrice"`
	Tiers         []priceTier `json:"priceTiers"`
	priceRates
	CreatedAt int64 `json:"createdAt"`
	UpdatedAt int64 `json:"updatedAt"`
}

var priceNumber = regexp.MustCompile(`^(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]{1,3})?$`)

// ValidPriceNumber checks the unsigned decimal syntax shared by pricing and provider quotas.
func ValidPriceNumber(raw string) bool {
	return priceNumber.MatchString(raw)
}

func parseRate(v *string) bool {
	raw := strings.TrimSpace(*v)
	if len(raw) > 100 || !ValidPriceNumber(raw) {
		return false
	}
	price, ok := new(big.Rat).SetString(raw)
	if !ok {
		return false
	}
	*v = price.FloatString(8)
	return len(*v) <= 19
}

func optionalRate(v **string) bool {
	if *v == nil || strings.TrimSpace(**v) == "" {
		*v = nil
		return true
	}
	return parseRate(*v)
}

func (r *priceRates) valid() bool {
	return parseRate(&r.Input) && parseRate(&r.Output) && optionalRate(&r.Cached) && optionalRate(&r.Write)
}

func (p *Price) validate() error {
	p.Currency = strings.ToUpper(strings.TrimSpace(p.Currency))
	if p.Currency != "USD" {
		return errors.New("计费币种仅支持 USD")
	}
	if p.Mode == "" {
		p.Mode = "token"
	}
	if p.Mode != "token" {
		if p.Input == "" {
			p.Input = "0"
		}
		if p.Output == "" {
			p.Output = "0"
		}
	}
	if !p.priceRates.valid() || !optionalRate(&p.PerRequest) {
		return errors.New("单价须为非负数且小于 10000000000")
	}
	switch p.Mode {
	case "token", "per_request":
		p.Tiers = []priceTier{}
		if p.Mode == "per_request" && p.PerRequest == nil {
			return errors.New("请填写按次费用")
		}
	case "tiered", "volume":
		if len(p.Tiers) == 0 || len(p.Tiers) > 20 {
			return errors.New("阶梯计费需要 1..20 个价格档位")
		}
		var previous int64
		for i := range p.Tiers {
			tier := &p.Tiers[i]
			if !tier.valid() {
				return errors.New("阶梯单价无效")
			}
			if (tier.UpTo == nil) != (i == len(p.Tiers)-1) {
				return errors.New("仅最后一个价格档位不设上限")
			}
			if tier.UpTo != nil {
				if *tier.UpTo <= previous || *tier.UpTo > 100_000_000_000 {
					return errors.New("阶梯上限必须严格递增且不超过 1000 亿")
				}
				previous = *tier.UpTo
			}
		}
	default:
		return errors.New("计费方式无效")
	}
	return nil
}

func (r priceRates) rate(category int) string {
	switch category {
	case 1:
		if r.Cached != nil {
			return *r.Cached
		}
	case 2:
		if r.Write != nil {
			return *r.Write
		}
	case 3:
		return r.Output
	}
	return r.Input
}

// Charge prices each token category independently and rounds the complete
// request to the ledger's scale. It returns an empty string for unpriced usage.
func (p Price) Charge(l Entry) string {
	return p.charge(l.Usage, l.usageFields(), l.StatusCode >= 200 && l.StatusCode < 300 && l.ErrorCode == "")
}

func (p Price) charge(u protocol.Usage, fields protocol.UsageFields, succeeded bool) string {
	if p.Currency != "USD" {
		return ""
	}
	if p.Mode == "per_request" {
		if p.PerRequest == nil {
			return ""
		}
		if !succeeded {
			return "0.00000000"
		}
		return *p.PerRequest
	}
	const required = protocol.UsageInput | protocol.UsageOutput
	if fields&required != required {
		return ""
	}
	input := max(int64(0), u.Input)
	read := min(input, max(0, u.Cached))
	write := min(input-read, max(0, u.CacheWrite))
	tiers := p.Tiers
	if p.Mode == "token" {
		tiers = []priceTier{{priceRates: p.priceRates}}
	}
	total := new(big.Rat)
	for category, tokens := range []int64{input - read - write, read, write, u.Output} {
		var lower int64
		for _, tier := range tiers {
			if lower >= tokens {
				break
			}
			upper := tokens
			if tier.UpTo != nil && *tier.UpTo < tokens {
				if p.Mode == "volume" {
					continue
				}
				upper = *tier.UpTo
			}
			rate, ok := new(big.Rat).SetString(tier.rate(category))
			if !ok {
				return ""
			}
			total.Add(total, rate.Mul(rate, big.NewRat(upper-lower, 1)))
			lower = upper
		}
	}
	return total.Quo(total, big.NewRat(1_000_000, 1)).FloatString(8)
}

const rateColumns = `p.id,p.currency,p.pricing_mode,p.per_request_price::text,p.input_price_per_million::text,
    p.output_price_per_million::text,p.cached_input_price_per_million::text,p.cached_input_write_price_per_million::text,
    p.price_tiers_json,p.created_at,p.updated_at`
const channelPrices = `select ` + rateColumns + `,p.channel_id,c.name,p.upstream_model,'' as model_id
    from model_prices p join channels c on p.channel_id=c.id`
const defaultPrices = `select ` + rateColumns + `,'','','',p.model_id from model_default_prices p`

func readPrice(row store.Scanner) (*Price, error) {
	var p Price
	var tiers string
	err := row.Scan(&p.ID, &p.Currency, &p.Mode, &p.PerRequest, &p.Input, &p.Output, &p.Cached, &p.Write, &tiers,
		&p.CreatedAt, &p.UpdatedAt, &p.ChannelID, &p.ChannelName, &p.UpstreamModel, &p.ModelID)
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal([]byte(tiers), &p.Tiers); err != nil {
		return nil, err
	}
	if err = p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// ResolvePrice selects a channel price first, then a matching default.
func (s *Service) ResolvePrice(ctx context.Context, channelID, upstreamModel, alias string) (*Price, error) {
	p, err := readPrice(s.db.QueryRowContext(ctx, `(`+channelPrices+` where p.channel_id=$1 and p.upstream_model=$2)
        union all (`+defaultPrices+` where p.model_id in ($3,$2) order by (p.model_id=$3) desc) limit 1`,
		channelID, strings.TrimSpace(upstreamModel), strings.TrimSpace(alias)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

func (s *Service) prices(w http.ResponseWriter, r *http.Request) {
	defaults := strings.Contains(r.URL.Path, "/model-default-prices")
	table, query, prefix := "model_prices", channelPrices, "model_price"
	if defaults {
		table, query, prefix = "model_default_prices", defaultPrices, "model_default_price"
	}
	ctx := r.Context()
	id := r.PathValue("id")
	switch r.Method {
	case "GET":
		rows, err := s.db.QueryContext(ctx, query+" order by p.created_at desc,p.id")
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		defer rows.Close()
		prices := []*Price{}
		for rows.Next() {
			p, err := readPrice(rows)
			if err != nil {
				httpapi.DBError(w, err)
				return
			}
			prices = append(prices, p)
		}
		if err = rows.Err(); err != nil {
			httpapi.DBError(w, err)
			return
		}
		httpapi.JSON(w, 200, prices)
		return
	case "DELETE":
		result, err := s.db.ExecContext(ctx, "delete from "+table+" where id=$1", id)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		if n, _ := result.RowsAffected(); n == 0 {
			httpapi.Fail(w, 404, prefix+"_not_found", "单价不存在")
			return
		}
		admin.Audit(r, prefix+".delete", prefix, id, nil)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var p Price
	if !httpapi.Decode(w, r, &p) {
		return
	}
	if err := p.validate(); err != nil {
		httpapi.Fail(w, 400, "invalid_model_price", err.Error())
		return
	}
	batch := strings.HasSuffix(r.URL.Path, "/batch")
	names := []string{p.UpstreamModel}
	if defaults {
		names = []string{p.ModelID}
	}
	if batch {
		names = p.Models
	}
	if len(names) > 200 {
		httpapi.Fail(w, 400, "invalid_model_price", "一次最多套用 200 个上游模型")
		return
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer tx.Rollback()
	p.ChannelID = strings.TrimSpace(p.ChannelID)
	if !defaults {
		var present bool
		err = tx.QueryRowContext(ctx, `select exists(select 1 from channels where id=$1)`, p.ChannelID).Scan(&present)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		if !present {
			httpapi.Fail(w, 400, "invalid_model_price", "渠道不存在")
			return
		}
	}
	prices := []*Price{}
	seen := map[string]bool{}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		if utf8.RuneCountInString(name) > 200 {
			httpapi.Fail(w, 400, "invalid_model_price", "模型名长度不能超过 200")
			return
		}
		seen[name] = true
		saved, err := p.save(ctx, tx, id, table, query, name, batch)
		if errors.Is(err, sql.ErrNoRows) {
			httpapi.Fail(w, 404, prefix+"_not_found", "单价不存在")
			return
		}
		var pgErr interface{ SQLState() string }
		if errors.As(err, &pgErr) && pgErr.SQLState() == "23505" {
			httpapi.Fail(w, 409, prefix+"_exists", "模型单价已存在")
			return
		}
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		prices = append(prices, saved)
	}
	if len(prices) == 0 {
		httpapi.Fail(w, 400, "invalid_model_price", "至少选择一个模型")
		return
	}
	if err = tx.Commit(); err != nil {
		httpapi.DBError(w, err)
		return
	}
	admin.Audit(r, prefix+".save", prefix, prices[0].ID, map[string]int{"count": len(prices)})
	if batch {
		httpapi.JSON(w, 200, prices)
		return
	}
	code := 200
	if id == "" {
		code = 201
	}
	httpapi.JSON(w, code, prices[0])
}

func (p Price) save(ctx context.Context, tx *sql.Tx, id, table, query, name string, batch bool) (*Price, error) {
	tiers, err := json.Marshal(p.Tiers)
	if err != nil {
		return nil, err
	}
	args := []any{p.Currency, p.Input, p.Output, p.Cached, p.Write, p.Mode, p.PerRequest, string(tiers), time.Now().UnixMilli(), name}
	columns := `currency,input_price_per_million,output_price_per_million,cached_input_price_per_million,
        cached_input_write_price_per_million,pricing_mode,per_request_price,price_tiers_json,updated_at,`
	values := "$1,$2,$3,$4,$5,$6,$7,$8,$9,$10"
	if table == "model_prices" {
		columns += "upstream_model,channel_id"
		values += ",$11"
		args = append(args, p.ChannelID)
	} else {
		columns += "model_id"
	}
	var stmt string
	if id == "" {
		stmt = "insert into " + table + " (" + columns + ",created_at,id) values (" + values + ",$9,gen_random_uuid()::text)"
		if batch {
			stmt += " on conflict(channel_id,upstream_model) do update set (" + columns + ")=(" + values + ")"
		}
	} else {
		placeholder := "$11"
		if table == "model_prices" {
			placeholder = "$12"
		}
		stmt = "update " + table + " set (" + columns + ")=(" + values + ") where id=" + placeholder
		args = append(args, id)
	}
	if err = tx.QueryRowContext(ctx, stmt+" returning id", args...).Scan(&id); err != nil {
		return nil, err
	}
	return readPrice(tx.QueryRowContext(ctx, query+" where p.id=$1", id))
}
