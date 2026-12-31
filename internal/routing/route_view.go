package routing

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strconv"
)

func (r *Route) preferredChannels(ids []string) []fields {
	result := make([]fields, 0, len(ids))
	for _, id := range ids {
		ch := r.channels[id]
		var reason any
		switch {
		case !ch.Enabled:
			reason = "channel_disabled"
		case !r.mappedChannels[id]:
			reason = "model_unmapped"
		case len(ch.Keys) == 0:
			reason = "credential_missing"
		case !slices.ContainsFunc(r.Pool, func(c Candidate) bool { return c.Channel.ID == id }):
			reason = "model_unsupported"
		}
		result = append(result, fields{"channelId": id, "channelName": ch.Name, "enabled": ch.Enabled,
			"totalKeys": len(ch.Keys), "reason": reason})
	}
	return result
}

// effectiveRevision fingerprints the resolved configuration independently of its edit revision.
func (r *Route) effectiveRevision() any {
	if !r.resolved {
		return nil
	}
	type entry struct {
		candidate Candidate
		models    []string
	}
	var entries []*entry
	seen := map[string]*entry{}
	for _, c := range r.Pool {
		if !c.Channel.Enabled {
			continue
		}
		key := c.KeyRef()
		item := seen[key]
		if item == nil {
			item = &entry{candidate: c}
			seen[key] = item
			entries = append(entries, item)
		}
		item.models = append(item.models, c.Upstream)
	}
	slices.SortFunc(entries, func(a, b *entry) int {
		left, right := a.candidate, b.candidate
		return cmp.Or(cmp.Compare(left.rank, right.rank), cmp.Compare(left.Channel.Name, right.Channel.Name),
			cmp.Compare(left.Channel.ID, right.Channel.ID), cmp.Compare(left.Key.Name, right.Key.Name), cmp.Compare(left.Key.ID, right.Key.ID))
	})
	digest := sha256.New()
	writePart := func(text string) {
		digest.Write([]byte(text))
		digest.Write([]byte{0})
	}
	writePart(r.model)
	writePart(strconv.Itoa(len(r.preferred)))
	for _, t := range r.preferred {
		writePart(t.ChannelID)
		writePart(t.CredentialID)
	}
	for _, item := range entries {
		c := item.candidate
		writePart(c.Channel.ID)
		writePart("static")
		writePart(c.Key.ID)
		slices.Sort(item.models)
		for _, model := range slices.Compact(item.models) {
			writePart(model)
		}
	}
	slices.SortFunc(entries, func(a, b *entry) int {
		return cmp.Or(cmp.Compare(a.candidate.Channel.ID, b.candidate.Channel.ID), cmp.Compare(a.candidate.Key.ID, b.candidate.Key.ID))
	})
	for _, item := range entries {
		c := item.candidate
		if override, ok := r.policy[c.KeyRef()]; ok {
			writePart(c.Channel.ID)
			writePart("static")
			writePart(c.Key.ID)
			writePart(strconv.Itoa(override.Weight))
			writePart(strconv.FormatBool(override.Disabled))
		}
	}
	return int64(binary.BigEndian.Uint64(digest.Sum(nil)))
}
