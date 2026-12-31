package gateway

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestChannelQuotaSettingsAdvanceRevisionOnce(t *testing.T) {
	_, gateway := testAdminHandlers(t)
	created := gateway.create("channels", fields{
		"name": "quota", "baseUrl": "https://example.test/v1", "credential": "upstream-token",
		"protocols": []string{"chat_completions"}, "models": []string{"model"},
	})
	path := "channels/" + created["id"].(string)
	keyID := created["keys"].([]any)[0].(map[string]any)["id"].(string)
	keySettings := path + "/keys/" + keyID + "/quota-settings"
	channelSettings := path + "/quota-settings"
	revision := created["modelMappingRevision"].(float64)
	save := func(path string, settings fields, advances bool) fields {
		t.Helper()
		if advances {
			revision++
		}
		response := gateway.adminObject(http.MethodPut, path, settings, http.StatusOK)
		if response["modelMappingRevision"] != revision {
			t.Fatalf("revision = %v, want %v", response["modelMappingRevision"], revision)
		}
		return response
	}
	settings := fields{"providerId": "new-api"}
	save(keySettings, settings, true)
	save(keySettings, settings, false)
	save(channelSettings, settings, true)
	save(channelSettings, settings, false)

	settings["credentialSource"] = "DEDICATED"
	settings["credential"] = "dedicated-token"
	settings["config"] = fields{"authMode": "system", "userId": 101}
	save(keySettings, settings, true)
	delete(settings, "credential")
	save(keySettings, settings, false)
	settings["config"] = fields{"authMode": "system", "userId": 202}
	preserved := save(keySettings, settings, true)
	quota := preserved["keys"].([]any)[0].(map[string]any)["quota"].(map[string]any)
	if quota["credentialSet"] != true {
		t.Fatalf("quota credential lost when editing settings: %v", quota)
	}
	settings["clearCredential"] = true
	cleared := save(keySettings, settings, true)
	quota = cleared["keys"].([]any)[0].(map[string]any)["quota"].(map[string]any)
	if quota["credentialSet"] != false {
		t.Fatalf("quota credential was not cleared: %v", quota)
	}
	save(keySettings, settings, false)
}

func TestQuotaQueryFallbackCacheAndBusyResult(t *testing.T) {
	server, gateway := testAdminHandlers(t)
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/v1/usage" {
			http.NotFound(w, r)
			return
		}
		switch r.Header.Get("Authorization") {
		case "Bearer reject-token":
			w.WriteHeader(http.StatusUnauthorized)
		case "Bearer accept-token":
			fmt.Fprint(w, "{\"balance\":\"1.25\",\"planName\":\"contains reject-token and accept-token\"}")
		case "Bearer rotated-token":
			fmt.Fprint(w, "{\"balance\":2.5}")
		case "Bearer disabled-token":
			fmt.Fprint(w, "{\"balance\":3.75}")
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer upstream.Close()

	input := fields{
		"name": "quota", "baseUrl": upstream.URL + "/v1", "quota": fields{"providerId": "sub2api"},
		"protocols": []string{"chat_completions"}, "models": []string{"model"},
		"keys": []fields{
			{"name": "C third", "credential": "unused-token", "models": []string{"model"}},
			{"name": "B second", "credential": "accept-token", "models": []string{"model"}},
			{"name": "A first", "credential": "reject-token", "models": []string{"model"}},
			{"name": "0 disabled", "credential": "disabled-token", "state": "MANUAL_DISABLED", "models": []string{"model"},
				"quota": fields{"providerId": "sub2api"}},
		},
	}
	created := gateway.create("channels", input)
	path := "channels/" + created["id"].(string)
	keys := make(map[string]map[string]any)
	for _, value := range created["keys"].([]any) {
		key := value.(map[string]any)
		keys[key["name"].(string)] = key
	}
	keyPath := path + "/keys/" + keys["0 disabled"]["id"].(string) + "/quota"
	server.channelQuotas.Lock()
	server.channelQuotas.active = 4
	server.channelQuotas.Unlock()
	busy := gateway.adminObject(http.MethodPost, keyPath, nil, http.StatusOK)
	server.channelQuotas.Lock()
	server.channelQuotas.active = 0
	server.channelQuotas.Unlock()
	if busy["status"] != "ERROR" || busy["scope"] != "KEY" || busy["targetKeyId"] != keys["0 disabled"]["id"] ||
		!strings.Contains(busy["message"].(string), "繁忙") || len(busy["attemptedKeys"].([]any)) != 0 {
		t.Fatalf("busy snapshot lost key attribution: %v", busy)
	}
	disabled := gateway.adminObject(http.MethodPost, keyPath, nil, http.StatusOK)
	if disabled["status"] != "AVAILABLE" || disabled["remaining"] != "3.75" || calls.Load() != 1 {
		t.Fatalf("selected disabled key was not queried after busy result: %v, calls %d", disabled, calls.Load())
	}
	quota := gateway.adminObject(http.MethodPost, path+"/quota", nil, http.StatusOK)
	attempts := quota["attemptedKeys"].([]any)
	if quota["status"] != "AVAILABLE" || quota["remaining"] != "1.25" || len(attempts) != 2 ||
		attempts[0].(map[string]any)["id"] != keys["A first"]["id"] || attempts[1].(map[string]any)["id"] != keys["B second"]["id"] ||
		quota["planName"] != "contains [REDACTED] and [REDACTED]" || calls.Load() != 3 {
		t.Fatalf("incorrect authenticated fallback: %v, calls %d", quota, calls.Load())
	}
	cached := gateway.adminObject(http.MethodPost, path+"/quota", nil, http.StatusOK)
	if cached["cached"] != true || calls.Load() != 3 {
		t.Fatalf("quota response was not cached: %v, calls %d", cached, calls.Load())
	}

	for _, key := range input["keys"].([]fields) {
		name := key["name"].(string)
		key["id"] = keys[name]["id"]
		delete(key, "credential")
		if name == "B second" {
			key["credential"] = "rotated-token"
		}
	}
	gateway.adminObject(http.MethodPut, path, input, http.StatusOK)
	rotated := gateway.adminObject(http.MethodPost, path+"/quota", nil, http.StatusOK)
	if rotated["cached"] != false || rotated["remaining"] != "2.5" || calls.Load() != 5 {
		t.Fatalf("credential rotation reused stale quota: %v, calls %d", rotated, calls.Load())
	}
}
