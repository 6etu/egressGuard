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
	Version int               `json:"version"`
	Secrets map[string]string `json:"secrets"`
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
	if v.Version != 0 && v.Version != 1 {
		return nil, fmt.Errorf("broker: vault %s has unsupported version %d", path, v.Version)
	}
	v.Version = 1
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
	return writeFileAtomicBroker(path, raw, 0o600)
}

// Put encrypts and stores a secret under id.
func (v *Vault) Put(key []byte, id, secret string) error {
	if id == "" {
		return errors.New("broker: empty secret id")
	}
	enc, err := seal(key, []byte(secret), secretAAD(id))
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
	pt, err := open(key, enc, secretAAD(id))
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
		pt, err := open(oldKey, enc, secretAAD(id))
		if err != nil {
			return fmt.Errorf("broker: rekey secret %q: %w", id, err)
		}
		enc2, err := seal(newKey, pt, secretAAD(id))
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
	return writeFileAtomicBroker(path+".bak", raw, 0o600)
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
	if err := writeFileAtomicBroker(path, raw, 0o600); err != nil {
		return err
	}
	_ = os.Remove(bak)
	return nil
}

// Delete removes a secret. Deleting an unknown id is an error so an operator
// typo cannot silently look like a successful revocation.
func (v *Vault) Delete(id string) error {
	if id == "" {
		return errors.New("broker: empty secret id")
	}
	if _, ok := v.Secrets[id]; !ok {
		return fmt.Errorf("broker: unknown secret id %q", id)
	}
	delete(v.Secrets, id)
	return nil
}

// RemoveBackup deletes path+".bak" if present. Callers invoke it only after
// a rekey has been verified end to end: leaving the old master key on disk
// would void the rotation.
func RemoveBackup(path string) error {
	if err := os.Remove(path + ".bak"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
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
