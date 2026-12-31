package httpapi

import (
	"net/http"
	"strings"
)

// ConnectionHeaders returns the header names declared hop by hop by the sender.
func ConnectionHeaders(h http.Header) map[string]bool {
	out := map[string]bool{}
	for _, line := range h.Values("Connection") {
		for _, v := range strings.Split(line, ",") {
			out[strings.ToLower(strings.TrimSpace(v))] = true
		}
	}
	return out
}
