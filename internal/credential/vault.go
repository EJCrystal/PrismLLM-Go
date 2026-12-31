// Package credential encrypts stored secrets and hashes lookup keys.
package credential

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

type Vault struct {
	aead cipher.AEAD
}

func New(key []byte) (*Vault, error) {
	if len(key) != 32 {
		return nil, errors.New("GATEWAY_MASTER_KEY must be a base64 encoded 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead}, nil
}

func Hash(value string) string {
	h := sha256.Sum256([]byte(value))
	return hex.EncodeToString(h[:])
}

func (v *Vault) Seal(plain, aad string) (string, string, error) {
	nonce := make([]byte, v.aead.NonceSize())
	rand.Read(nonce)
	data := v.aead.Seal(nil, nonce, []byte(plain), []byte(aad))
	return base64.StdEncoding.EncodeToString(data), base64.StdEncoding.EncodeToString(nonce), nil
}

func (v *Vault) Open(encoded, nonce, aad string) (string, error) {
	n, err := base64.StdEncoding.DecodeString(nonce)
	if err != nil || len(n) != v.aead.NonceSize() {
		return "", errors.New("invalid credential nonce")
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	plain, err := v.aead.Open(nil, n, data, []byte(aad))
	return string(plain), err
}
