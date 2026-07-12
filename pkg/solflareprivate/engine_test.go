package solflareprivate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

func testDerive(password string, params KDFParams) ([]byte, error) {
	return DeriveKey(password, params)
}

func buildFixture(t *testing.T, pass string, raw []byte) []byte {
	t.Helper()
	params := KDFParams{DKLen: 32, C: 64, Salt: hex.EncodeToString([]byte("solflare-salt-01"))}
	iv := []byte("0123456789abcdef")
	ks, err := SealKeystore(raw, pass, params, iv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	blob, err := json.Marshal(ks)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return blob
