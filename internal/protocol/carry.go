package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"time"
)

// Converter scopes opaque reasoning continuations to the issuing channel.
// Its zero value performs stateless conversions.
type Converter struct{ channel string }

func ForChannel(channelID string) Converter { return Converter{channel: channelID} }

const (
	reasoningMarker = "__rk16__"
	signatureMarker = "__gs16__"
	maxEntries      = 2048
	maxPayloadBytes = 1 << 20
	maxCacheBytes   = 64 << 20
	idleExpiry      = 90 * 24 * time.Hour
)

type continuation struct {
	data    string
	touched time.Time
}

var carry = struct {
	sync.Mutex
	entries map[string]continuation
	bytes   int
}{entries: make(map[string]continuation)}

func (c Converter) attach(id, marker, payload string) string {
	if c.channel == "" || id == "" || payload == "" || len(payload) > maxPayloadBytes {
		return id
	}
	hash := sha256.Sum256([]byte(c.channel + marker + payload))
	suffix := marker + hex.EncodeToString(hash[:8])
	key := c.channel + suffix
	carry.Lock()
	defer carry.Unlock()
	if hit, ok := carry.entries[key]; ok {
		carry.bytes -= len(hit.data)
		delete(carry.entries, key)
	}
	for len(carry.entries) >= maxEntries || carry.bytes+len(payload) > maxCacheBytes {
		var oldest string
		for k, item := range carry.entries {
			if oldest == "" || item.touched.Before(carry.entries[oldest].touched) {
				oldest = k
			}
		}
		carry.bytes -= len(carry.entries[oldest].data)
		delete(carry.entries, oldest)
	}
	carry.entries[key] = continuation{payload, time.Now()}
	carry.bytes += len(payload)
	return id + suffix
}

func (c Converter) split(id, marker string) (string, string) {
	i := len(id) - len(marker) - 16
	if i < 1 || !strings.HasPrefix(id[i:], marker) {
		return id, ""
	}
	key := c.channel + id[i:]
	id = id[:i]
	carry.Lock()
	defer carry.Unlock()
	item, ok := carry.entries[key]
	if !ok {
		return id, ""
	}
	if time.Since(item.touched) >= idleExpiry {
		delete(carry.entries, key)
		carry.bytes -= len(item.data)
		return id, ""
	}
	item.touched = time.Now()
	carry.entries[key] = item
	return id, item.data
}

func (c Converter) recoverCalls(turn *turn, to string) {
	for i := range turn.parts {
		p := &turn.parts[i]
		if p.kind != "call" && p.kind != "result" {
			continue
		}
		var data string
		p.id, data = c.split(p.id, reasoningMarker)
		if to == Responses && p.kind == "call" && data != "" {
			var items []object
			if json.Unmarshal([]byte(data), &items) == nil {
				turn.reasoning = append(turn.reasoning, items...)
			}
		}
		p.id, data = c.split(p.id, signatureMarker)
		if to == Gemini && p.kind == "call" && data != "" {
			p.signature = data
		}
	}
}
