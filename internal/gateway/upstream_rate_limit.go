package gateway

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxRateLimitHint = 7 * 24 * time.Hour

var rateLimitDuration = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?(?:ms|s|m|h)$`)

func rateLimitRetryDelay(body fields) time.Duration {
	now := time.Now()
	nested, _ := body["error"].(fields)
	detail, _ := body["detail"].(fields)
	for _, object := range []fields{body, nested, detail} {
		for _, key := range []string{"resets_in_seconds", "retry_after_seconds", "retry_after"} {
			if seconds := rateLimitInteger(object[key]); seconds > 0 && seconds <= int64(maxRateLimitHint/time.Second) {
				return time.Duration(seconds) * time.Second
			}
		}
		if millis := rateLimitInteger(object["retry_after_ms"]); millis > 0 && millis <= maxRateLimitHint.Milliseconds() {
			return time.Duration(millis) * time.Millisecond
		}
		for _, key := range []string{"resets_at", "reset_at"} {
			if delay := rateLimitEpoch(object[key], now); delay >= time.Millisecond && delay <= maxRateLimitHint {
				return delay.Truncate(time.Millisecond)
			}
		}
	}
	details, _ := nested["details"].([]any)
	for _, item := range details {
		entry, _ := item.(fields)
		raw, _ := entry["retryDelay"].(string)
		raw = strings.TrimSpace(raw)
		if !rateLimitDuration.MatchString(raw) {
			continue
		}
		if delay, err := time.ParseDuration(raw); err == nil && delay >= time.Millisecond && delay <= maxRateLimitHint {
			return delay.Truncate(time.Millisecond)
		}
	}
	return 0
}

func rateLimitInteger(value any) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(fmt.Sprint(value)), 10, 64)
	return n
}

func rateLimitEpoch(value any, now time.Time) time.Duration {
	if epoch := rateLimitInteger(value); epoch > 0 {
		if epoch > 10_000_000_000 {
			return time.UnixMilli(epoch).Sub(now)
		}
		return time.Unix(epoch, 0).Sub(now)
	}
	if raw, ok := value.(string); ok {
		if epoch, err := time.Parse(time.RFC3339, strings.TrimSpace(raw)); err == nil {
			return epoch.Sub(now)
		}
	}
	return 0
}
