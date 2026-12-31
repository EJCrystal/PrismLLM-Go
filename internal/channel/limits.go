package channel

import (
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
)

type Limits struct {
	Active                bool    `json:"enabled"`
	RequestsPerMinute     *int    `json:"requestsPerMinute"`
	MaxConcurrentRequests *int    `json:"maxConcurrentRequests"`
	DailyRequestLimit     *int64  `json:"dailyRequestLimit"`
	DailyTokenLimit       *int64  `json:"dailyTokenLimit"`
	DailyUSDLimit         *string `json:"dailyUsdLimit"`
	DailyResetTimezone    string  `json:"dailyResetTimezone"`
	DailyResetTime        string  `json:"dailyResetTime"`
	ResetRevision         int64   `json:"-"`
}

func (l Limits) NextRevision(old Limits) int64 {
	if l.DailyResetTimezone != old.DailyResetTimezone || l.DailyResetTime != old.DailyResetTime {
		return old.ResetRevision + 1
	}
	return old.ResetRevision
}

var dailyAmount = regexp.MustCompile(`^[0-9]{1,10}([.][0-9]{1,8})?$`)

func (l *Limits) Validate(channel bool) error {
	if l.DailyResetTimezone == "" {
		l.DailyResetTimezone = "UTC"
	}
	if l.DailyResetTime == "" {
		l.DailyResetTime = "00:00"
	}
	if _, _, err := config.DailyWindow(time.Now(), l.DailyResetTimezone, l.DailyResetTime); err != nil || len(l.DailyResetTimezone) > 64 || len(l.DailyResetTime) != 5 {
		return errors.New("每日重置时区或时间无效")
	}
	if l.DailyUSDLimit != nil {
		v := strings.TrimSpace(*l.DailyUSDLimit)
		if v == "" {
			l.DailyUSDLimit = nil
		} else if dailyAmount.MatchString(v) {
			l.DailyUSDLimit = &v
		} else {
			return errors.New("每日费用必须为非负数，最多 10 位整数和 8 位小数")
		}
	}
	if l.DailyRequestLimit != nil && *l.DailyRequestLimit < 0 || l.DailyTokenLimit != nil && *l.DailyTokenLimit < 0 {
		return errors.New("每日上限必须是非负整数")
	}
	if v := l.MaxConcurrentRequests; v != nil && (*v <= 0 || channel && *v > 100000) {
		return errors.New("最大并发请求数无效")
	}
	if v := l.RequestsPerMinute; v != nil && (*v < 0 || channel && (*v == 0 || *v > 1000000)) {
		return errors.New("每分钟请求数无效")
	}
	if channel && l.Active && l.RequestsPerMinute == nil && l.MaxConcurrentRequests == nil && l.DailyRequestLimit == nil && l.DailyTokenLimit == nil && l.DailyUSDLimit == nil {
		return errors.New("启用时至少需要配置一项限额")
	}
	return nil
}
