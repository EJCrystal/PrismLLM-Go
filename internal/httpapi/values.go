package httpapi

import (
	"strings"
	"unicode/utf8"
)

func ValidName(name string) bool {
	return strings.TrimSpace(name) != "" && utf8.RuneCountInString(name) <= 100
}

func Distinct(values []string) []string {
	result := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if !seen[v] {
			result = append(result, v)
			seen[v] = true
		}
	}
	return result
}

func Clip(text string, limit int) string {
	text = strings.ReplaceAll(text, "\x00", "")
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	return string([]rune(text)[:limit])
}
