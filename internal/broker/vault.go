package broker

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Vault is the encrypted secret store. File format:
//
//	{"version":1,"secrets":{"<id>":"base64(nonce||ciphertext)"}}
type Vault struct {
	Version int                 `json:"version"`
	Secrets map[string]string   `json:"secrets"`
}

// LoadVault reads the vault, returning an empty vault when the file is absent.
func LoadVault(path string) (*Vault, error) {
	v := &Vault{Version: 1, Secrets: map[string]string{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return v, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return nil, fmt.Errorf("broker: parse vault %s: %w", path, err)
	}
	if v.Secrets == nil {
		v.Secrets = map[string]string{}
	}
	return v, nil
}

// Save writes the vault atomically with 0600 permissions.
func (v *Vault) Save(path string) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Put encrypts and stores a secret under id.
func (v *Vault) Put(key []byte, id, secret string) error {
	if id == "" {
		return errors.New("broker: empty secret id")
	}
	enc, err := seal(key, []byte(secret))
	if err != nil {
		return err
	}
	v.Secrets[id] = enc
	return nil
}

// Get decrypts the secret stored under id.
func (v *Vault) Get(key []byte, id string) (string, error) {
	enc, ok := v.Secrets[id]
	if !ok {
		return "", fmt.Errorf("broker: unknown secret id %q", id)
	}
	pt, err := open(key, enc)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// Rekey re-encrypts every secret from oldKey to newKey. It is all-or-nothing:
// if any secret fails to decrypt, the vault is left unchanged (no half-encrypted
// vault is ever written).
func (v *Vault) Rekey(oldKey, newKey []byte) error {
	ns := make(map[string]string, len(v.Secrets))
	for id, enc := range v.Secrets {
		pt, err := open(oldKey, enc)
		if err != nil {
			return fmt.Errorf("broker: rekey secret %q: %w", id, err)
		}
		enc2, err := seal(newKey, pt)
		if err != nil {
			return fmt.Errorf("broker: rekey secret %q: %w", id, err)
		}
		ns[id] = enc2
	}
	v.Secrets = ns
	return nil
}

// Backup copies path to path+".bak" (0600), overwriting any previous backup.
// A missing source is not an error (nothing to back up yet).
func Backup(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return os.WriteFile(path+".bak", raw, 0o600)
}

// Restore replaces path with its backup (path+".bak"). No-op if no backup exists.
func Restore(path string) error {
	bak := path + ".bak"
	raw, err := os.ReadFile(bak)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	_ = os.Remove(bak)
	return nil
}

// IDs returns the stored secret ids (never the values).
func (v *Vault) IDs() []string {
	out := make([]string, 0, len(v.Secrets))
	for id := range v.Secrets {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}