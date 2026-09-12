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
}

func TestRecoverFindsPasswordAndExportsRawKey(t *testing.T) {
	raw := bytes.Repeat([]byte{0x1f}, 32)
	blob := buildFixture(t, "vault-unlock-77", raw)
	ks, err := ParseKeystore(blob)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	candidates := []string{"alpha", "beta", "vault-unlock-77", "gamma"}
	res, err := Recover(ks, candidates, RecoveryOptions{DeriveKey: testDerive})
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if res.Password != "vault-unlock-77" {
		t.Fatalf("password = %q", res.Password)
	}
	if res.Attempts != 3 {
		t.Fatalf("attempts = %d, want 3", res.Attempts)
	}
	if !bytes.Equal(res.RawKey, raw) {
		t.Fatalf("raw key mismatch: %x", res.RawKey)
	}
}

func TestRecoverReturnsNoMatchForWrongDictionary(t *testing.T) {
	raw := []byte("raw-key-material-for-test")
	blob := buildFixture(t, "vault-unlock-77", raw)
	ks, err := ParseKeystore(blob)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	_, err = Recover(ks, []string{"alpha", "beta"}, RecoveryOptions{DeriveKey: testDerive})
	if !errors.Is(err, ErrNoMatch) {
		t.Fatalf("expected ErrNoMatch, got %v", err)
	}
}

func TestParseKeystoreRejectsShortIV(t *testing.T) {
	raw := []byte("raw-key-material-for-test")
	blob := buildFixture(t, "vault-unlock-77", raw)
	var ks Keystore
	if err := json.Unmarshal(blob, &ks); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	ks.CipherParams.IV = hex.EncodeToString([]byte("short"))
	broken, err := json.Marshal(ks)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := ParseKeystore(broken); !errors.Is(err, ErrMalformed) {
		t.Fatalf("expected ErrMalformed, got %v", err)
	}
}
