package config

import (
	"errors"
	"strings"
	"time"
)

// DailyWindow returns the ledger period and the next reset time.
func DailyWindow(now time.Time, timezone, clock string) (int64, time.Time, error) {
	period, _, next, err := DailyWindowBounds(now, timezone, clock)
	return period, next, err
}

// DailyWindowBounds returns the epoch day of the local reset date and both
// boundaries of the current window. Resolve gaps forward and repeated times
// to the first occurrence, matching java.time.
func DailyWindowBounds(now time.Time, timezone, clock string) (int64, time.Time, time.Time, error) {
	timezone, clock = strings.TrimSpace(timezone), strings.TrimSpace(clock)
	if timezone == "" {
		timezone = "UTC"
	}
	if clock == "" {
		clock = "00:00"
	}
	zone, err := time.LoadLocation(timezone)
	if err != nil || len(timezone) > 64 || timezone == "Local" {
		return 0, time.Time{}, time.Time{}, errors.New("每日重置时区无效")
	}
	t, err := time.Parse("15:04", clock)
	if err != nil || len(clock) != 5 {
		return 0, time.Time{}, time.Time{}, errors.New("每日重置时间必须是 HH:mm 格式")
	}
	y, m, d := now.In(zone).Date()
	date := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	boundary := func(day time.Time) time.Time {
		wall := day.Add(time.Duration(t.Hour()*60+t.Minute()) * time.Minute)
		_, before := wall.Add(-36 * time.Hour).In(zone).Zone()
		candidate := wall.Add(-time.Duration(before) * time.Second)
		_, current := candidate.In(zone).Zone()
		if current != before {
			other := wall.Add(-time.Duration(current) * time.Second)
			_, actual := other.In(zone).Zone()
			if actual == current {
				return other
			}
		}
		return candidate
	}
	for boundary(date).After(now) {
		date = date.AddDate(0, 0, -1)
	}
	next := date.AddDate(0, 0, 1)
	for !boundary(next).After(now) {
		next = next.AddDate(0, 0, 1)
	}
	return date.Unix() / 86400, boundary(date), boundary(next), nil
}
