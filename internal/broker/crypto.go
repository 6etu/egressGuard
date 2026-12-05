// Package broker implements credential brokering: the sandbox only ever holds
// a write-only placeholder, and the real secret is substituted by the proxy at
// the moment the request leaves, for one exact binding (agent + host + path +
// method). A placeholder seen anywhere else is denied, never forwarded.
package broker

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const keyLen = 32

// LoadOrCreateKey reads the 32-byte master key, generating and sealing it
// (0600) on first boot. The key never enters the sandbox.
func LoadOrCreateKey(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("broker: master_key_file is empty")
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		if len(raw) != keyLen {
			return nil, fmt.Errorf("broker: master key must be %d bytes, got %d", keyLen, len(raw))
		}
		return raw, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("broker: read master key: %w", err)
	}
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("broker: generate master key: %w", err)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, fmt.Errorf("broker: write master key: %w", err)
	}
	return key, nil
}

// WriteKey writes the master key atomically with 0600 permissions.
func WriteKey(path string, key []byte) error {
	if len(key) != keyLen {
		return fmt.Errorf("broker: master key must be %d bytes, got %d", keyLen, len(key))
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, key, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// seal encrypts with AES-256-GCM and returns base64(nonce||ciphertext).
func seal(key, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := gcm.Seal(nil, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(append(nonce, out...)), nil
}

// open reverses seal.
func open(key []byte, encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("broker: decode secret: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("broker: ciphertext too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("broker: decrypt secret: %w", err)
	}
	return pt, nil
}