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

// LoadKey reads an existing 32-byte master key from path. It never creates
// one: live reloads (vault set/delete/rekey) must fail rather than silently
// minting a new key that cannot decrypt the vault.
func LoadKey(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("broker: master_key_file is empty")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("broker: read master key: %w", err)
	}
	if len(raw) != keyLen {
		return nil, fmt.Errorf("broker: master key must be %d bytes, got %d", keyLen, len(raw))
	}
	// A pre-existing key file wider than 0600 is tightened (or refused
	// when it cannot be): secrets must never sit world/group readable.
	if fi, serr := os.Stat(path); serr == nil && fi.Mode().Perm()&0o077 != 0 {
		if cerr := os.Chmod(path, 0o600); cerr != nil {
			return nil, fmt.Errorf("broker: master key %s has mode %04o, refusing to use it un-tightened: %w", path, fi.Mode().Perm(), cerr)
		}
	}
	return raw, nil
}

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
		// A pre-existing key file wider than 0600 is tightened (or refused
		// when it cannot be): secrets must never sit world/group readable.
		if fi, serr := os.Stat(path); serr == nil && fi.Mode().Perm()&0o077 != 0 {
			if cerr := os.Chmod(path, 0o600); cerr != nil {
				return nil, fmt.Errorf("broker: master key %s has mode %04o, refusing to use it un-tightened: %w", path, fi.Mode().Perm(), cerr)
			}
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
	if err := WriteKey(path, key); err != nil {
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
	return writeFileAtomicBroker(path, key, 0o600)
}

// writeFileAtomicBroker writes via a private temp file (O_CREATE|O_EXCL),
// fsyncs file and directory, then renames. A predictable ".tmp" name is never
// used: a pre-planted symlink in a writable dir must not redirect the write.
func writeFileAtomicBroker(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, ".egressguard-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// seal encrypts with AES-256-GCM and returns base64(nonce||ciphertext).
// aad binds the ciphertext to its context (the secret id): a ciphertext
// copied under another id fails authentication instead of resolving to the
// wrong secret.
func seal(key, plaintext, aad []byte) (string, error) {
	if len(key) != keyLen {
		return "", fmt.Errorf("broker: master key must be %d bytes, got %d", keyLen, len(key))
	}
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
	out := gcm.Seal(nil, nonce, plaintext, aad)
	return base64.StdEncoding.EncodeToString(append(nonce, out...)), nil
}

// open reverses seal.
func open(key []byte, encoded string, aad []byte) ([]byte, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("broker: master key must be %d bytes, got %d", keyLen, len(key))
	}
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
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("broker: decrypt secret: %w", err)
	}
	return pt, nil
}

func secretAAD(id string) []byte {
	aad := make([]byte, 0, len(vaultAADPrefix)+len(id))
	aad = append(aad, vaultAADPrefix...)
	aad = append(aad, id...)
	return aad
}

const vaultAADPrefix = "egressguard-vault-v1\x00"
