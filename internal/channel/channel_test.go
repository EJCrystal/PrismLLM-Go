package channel

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestChannelJSONHidesCredentials(t *testing.T) {
	const ciphertext, nonce = "private-ciphertext", "private-nonce"
	c := Channel{
		Quota: Quota{ProviderID: "quota-service", CredentialSet: true, Ciphertext: ciphertext, Nonce: nonce},
		Keys: []Key{{
			ID: "key-1", CredentialSet: true, Ciphertext: ciphertext, Nonce: nonce,
			Quota: &Quota{ProviderID: "key-quota-service", CredentialSet: true, Ciphertext: ciphertext, Nonce: nonce},
		}},
	}
	encoded, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(ciphertext)) || bytes.Contains(encoded, []byte(nonce)) {
		t.Fatal("channel JSON contains credential data")
	}
	var decoded Channel
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Quota.ProviderID != c.Quota.ProviderID || !decoded.Quota.CredentialSet {
		t.Fatal("channel quota metadata was lost")
	}
	key, ok := decoded.Key("key-1")
	if !ok || !key.CredentialSet || key.Quota == nil || key.Quota.ProviderID != c.Keys[0].Quota.ProviderID || !key.Quota.CredentialSet {
		t.Fatal("key or key quota metadata was lost")
	}
	const input = `{"quota":{"ciphertext":"provided","nonce":"provided"},"keys":[{"ciphertext":"provided","nonce":"provided","quota":{"ciphertext":"provided","nonce":"provided"}}]}`
	var supplied Channel
	if err := json.Unmarshal([]byte(input), &supplied); err != nil {
		t.Fatal(err)
	}
	if supplied.Quota.Ciphertext != "" || supplied.Quota.Nonce != "" {
		t.Fatal("channel quota accepted credential data through JSON")
	}
	if len(supplied.Keys) != 1 || supplied.Keys[0].Quota == nil {
		t.Fatal("key or key quota was not decoded")
	}
	key = supplied.Keys[0]
	if key.Ciphertext != "" || key.Nonce != "" || key.Quota.Ciphertext != "" || key.Quota.Nonce != "" {
		t.Fatal("key or key quota accepted credential data through JSON")
	}
}
