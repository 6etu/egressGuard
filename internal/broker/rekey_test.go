package broker

import (
	"crypto/rand"
	"testing"
)

func TestVaultRekey(t *testing.T) {
	oldKey := make([]byte, 32)
	newKey := make([]byte, 32)
	if _, err := rand.Read(oldKey); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(newKey); err != nil {
		t.Fatal(err)
	}
	v := &Vault{Version: 1, Secrets: map[string]string{}}
	if err := v.Put(oldKey, "id", "secret-value"); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := v.Rekey(oldKey, newKey); err != nil {
		t.Fatalf("rekey: %v", err)
	}
	if got, err := v.Get(newKey, "id"); err != nil || got != "secret-value" {
		t.Fatalf("get with new key = %q, %v", got, err)
	}
	if _, err := v.Get(oldKey, "id"); err == nil {
		t.Fatal("old key still decrypts after rekey")
	}
}

func TestVaultRekeyAllOrNothing(t *testing.T) {
	oldKey := make([]byte, 32)
	newKey := make([]byte, 32)
	_, _ = rand.Read(oldKey)
	_, _ = rand.Read(newKey)
	v := &Vault{Version: 1, Secrets: map[string]string{}}
	if err := v.Put(oldKey, "good", "value"); err != nil {
		t.Fatal(err)
	}
	// Corrupt one entry so decryption fails mid-rekey.
	v.Secrets["bad"] = "not-valid-base64-@@@"
	if err := v.Rekey(oldKey, newKey); err == nil {
		t.Fatal("expected rekey to fail on a corrupt entry")
	}
	// The good entry must still decrypt with the old key (vault unchanged).
	if got, err := v.Get(oldKey, "good"); err != nil || got != "value" {
		t.Fatalf("vault changed despite a failed rekey: %q, %v", got, err)
	}
}