package gateway

import (
	"net/http"
	"testing"
)

func TestChannelEnabledAndEditShareRevision(t *testing.T) {
	_, g := testAdminHandlers(t)
	input := fields{"name": "initial", "baseUrl": "https://example.test/v1", "credential": "upstream-key",
		"protocols": []string{"chat_completions"}, "models": []string{"model"}, "enabled": true}
	created := g.create("channels", input)
	path := "channels/" + created["id"].(string)
	revision := created["modelMappingRevision"].(float64)
	input["name"] = "renamed"
	input["expectedModelMappingRevision"] = revision
	edited := g.adminObject(http.MethodPut, path, input, http.StatusOK)
	if edited["modelMappingRevision"] != revision+1 {
		t.Fatalf("channel edit did not advance revision once: %v", edited["modelMappingRevision"])
	}
	toggle := fields{"enabled": false, "expectedModelMappingRevision": revision}
	g.adminObject(http.MethodPut, path+"/enabled", toggle, http.StatusConflict)
	toggle["expectedModelMappingRevision"] = revision + 1
	disabled := g.adminObject(http.MethodPut, path+"/enabled", toggle, http.StatusOK)
	if disabled["enabled"] != false || disabled["name"] != "renamed" || disabled["modelMappingRevision"] != revision+2 {
		t.Fatalf("enable change overwrote channel settings or failed to advance revision: %v", disabled)
	}
	toggle["expectedModelMappingRevision"] = revision + 2
	unchanged := g.adminObject(http.MethodPut, path+"/enabled", toggle, http.StatusOK)
	if unchanged["modelMappingRevision"] != revision+2 {
		t.Fatal("repeating the same enable setting invalidated the channel revision")
	}
	input["expectedModelMappingRevision"] = revision + 2
	input["keys"] = []any{}
	delete(input, "credential")
	g.adminObject(http.MethodPut, path, input, http.StatusBadRequest)
	delete(input, "keys")
	input["models"] = []string{}
	g.adminObject(http.MethodPut, path, input, http.StatusBadRequest)
}
