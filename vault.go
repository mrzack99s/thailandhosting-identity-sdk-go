package identity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Vault uses one vault of the account's Project: its secrets and its keys. Give
// the account a role on the vault first (Vault → Access in the Console). It is
// safe for concurrent use.
type Vault struct {
	cred *Credential
	base string
}

// Vault returns a client for a vault, by its name or ID. It does not call anything.
func (c *Credential) Vault(name string) *Vault {
	api := strings.TrimSuffix(c.apiURL, "/identity")
	return &Vault{cred: c, base: api + "/vaults/" + url.PathEscape(name)}
}

// call sends a request as the account. A nil in sends no body.
func (v *Vault) call(ctx context.Context, method, path string, in, out any) error {
	t, err := v.cred.Token(ctx, "")
	if err != nil {
		return err
	}
	var body *bytes.Reader = bytes.NewReader(nil)
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.base+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+t.Value)
	return v.cred.doJSON(req, out)
}

// Secret is one version of a secret.
type Secret struct {
	Name      string     `json:"name"`
	Version   int        `json:"version"`
	Value     string     `json:"value"`
	ExpiresAt *time.Time `json:"expiresAt"`
}

// SecretInfo describes a secret, without its value.
type SecretInfo struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	LastVersion int       `json:"lastVersion"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// GetSecret returns a secret's newest version that is enabled and has not
// expired. Keep the value a while instead of asking on every use: calls are limited.
func (v *Vault) GetSecret(ctx context.Context, name string) (Secret, error) {
	return v.GetSecretVersion(ctx, name, 0)
}

// GetSecretVersion returns one version of a secret; 0 is GetSecret.
func (v *Vault) GetSecretVersion(ctx context.Context, name string, version int) (Secret, error) {
	path := "/secrets/" + url.PathEscape(name)
	if version > 0 {
		path += "?version=" + strconv.Itoa(version)
	}
	var out Secret
	err := v.call(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// ListSecrets returns the vault's secrets, without values.
func (v *Vault) ListSecrets(ctx context.Context) ([]SecretInfo, error) {
	var out struct {
		Secrets []SecretInfo `json:"secrets"`
	}
	err := v.call(ctx, http.MethodGet, "/secrets", nil, &out)
	return out.Secrets, err
}

// SetSecret adds a version with this value, making the secret when it is new, and
// returns the version's number. It needs a role that writes secrets. A zero
// expires means the version does not expire.
func (v *Vault) SetSecret(ctx context.Context, name, value string, expires time.Time) (int, error) {
	in := map[string]any{"value": value}
	if !expires.IsZero() {
		in["expiresAt"] = expires
	}
	var out struct {
		Version int `json:"version"`
	}
	err := v.call(ctx, http.MethodPost, "/secrets/"+url.PathEscape(name)+"/versions", in, &out)
	return out.Version, err
}

// KeyVersion is one generation of a key.
type KeyVersion struct {
	Version     int        `json:"version"`
	Enabled     bool       `json:"enabled"`
	PublicKey   string     `json:"publicKey"`
	DestroyAt   *time.Time `json:"destroyAt"`
	DestroyedAt *time.Time `json:"destroyedAt"`
	CreatedAt   time.Time  `json:"createdAt"`
}

// Key describes a key. Its private material never leaves the service.
type Key struct {
	Name           string       `json:"name"`
	Description    string       `json:"description"`
	Type           string       `json:"type"`
	Purpose        string       `json:"purpose"`
	Enabled        bool         `json:"enabled"`
	RotationDays   int          `json:"rotationDays"`
	NextRotationAt *time.Time   `json:"nextRotationAt"`
	Versions       []KeyVersion `json:"versions"`
}

// GetKey describes a key, with the public keys of its versions.
func (v *Vault) GetKey(ctx context.Context, name string) (Key, error) {
	var out Key
	err := v.call(ctx, http.MethodGet, "/keys/"+url.PathEscape(name), nil, &out)
	return out, err
}

// RotateKey makes a key's next version and returns its number. It needs a role
// that manages keys.
func (v *Vault) RotateKey(ctx context.Context, name string) (int, error) {
	var out struct {
		Version int `json:"version"`
	}
	err := v.call(ctx, http.MethodPost, "/keys/"+url.PathEscape(name)+"/rotate", nil, &out)
	return out.Version, err
}

func encodeBytes(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// keyCall posts to one of a key's operations.
func (v *Vault) keyCall(ctx context.Context, key, op string, in, out any) error {
	return v.call(ctx, http.MethodPost, "/keys/"+url.PathEscape(key)+"/"+op, in, out)
}

// Encrypt encrypts up to 64 KiB with a key's newest version. The ciphertext names
// its version, so it still decrypts after a rotation. Pass the same aad to Decrypt,
// or nil. Encrypt anything larger with a data key (GenerateDataKey).
func (v *Vault) Encrypt(ctx context.Context, key string, plaintext, aad []byte) (string, error) {
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	err := v.keyCall(ctx, key, "encrypt", map[string]string{"plaintext": encodeBytes(plaintext), "aad": encodeBytes(aad)}, &out)
	return out.Ciphertext, err
}

// Decrypt opens what Encrypt, Rewrap or GenerateDataKey returned.
func (v *Vault) Decrypt(ctx context.Context, key, ciphertext string, aad []byte) ([]byte, error) {
	var out struct {
		Plaintext string `json:"plaintext"`
	}
	if err := v.keyCall(ctx, key, "decrypt", map[string]string{"ciphertext": ciphertext, "aad": encodeBytes(aad)}, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Plaintext)
}

// Rewrap moves a ciphertext to the key's newest version without the plaintext
// reaching you.
func (v *Vault) Rewrap(ctx context.Context, key, ciphertext string, aad []byte) (string, error) {
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	err := v.keyCall(ctx, key, "rewrap", map[string]string{"ciphertext": ciphertext, "aad": encodeBytes(aad)}, &out)
	return out.Ciphertext, err
}

// DataKey is a random key to encrypt with yourself. Use Plaintext, forget it, and
// store Ciphertext beside the data; Decrypt gives Plaintext back.
type DataKey struct {
	Plaintext  []byte
	Ciphertext string
}

// GenerateDataKey makes a data key of 16, 24 or 32 bytes; 0 means 32.
func (v *Vault) GenerateDataKey(ctx context.Context, key string, size int, aad []byte) (DataKey, error) {
	var out struct {
		Plaintext  string `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
	}
	in := map[string]any{"aad": encodeBytes(aad)}
	if size != 0 {
		in["bytes"] = size
	}
	if err := v.keyCall(ctx, key, "data-key", in, &out); err != nil {
		return DataKey{}, err
	}
	plain, err := base64.StdEncoding.DecodeString(out.Plaintext)
	return DataKey{Plaintext: plain, Ciphertext: out.Ciphertext}, err
}

// Signature is a signature and the key version that made it, which Verify needs.
type Signature struct {
	Signature []byte
	Version   int
}

func (v *Vault) sign(ctx context.Context, key string, in map[string]string) (Signature, error) {
	var out struct {
		Signature string `json:"signature"`
		Version   int    `json:"version"`
	}
	if err := v.keyCall(ctx, key, "sign", in, &out); err != nil {
		return Signature{}, err
	}
	sig, err := base64.StdEncoding.DecodeString(out.Signature)
	return Signature{Signature: sig, Version: out.Version}, err
}

// Sign signs up to 64 KiB with a key's newest version.
func (v *Vault) Sign(ctx context.Context, key string, message []byte) (Signature, error) {
	if len(message) == 0 {
		return Signature{}, errors.New("identity: nothing to sign")
	}
	return v.sign(ctx, key, map[string]string{"message": encodeBytes(message)})
}

// SignDigest signs a digest you made: SHA-384 for an ecp384 key, else SHA-256.
func (v *Vault) SignDigest(ctx context.Context, key string, digest []byte) (Signature, error) {
	if len(digest) == 0 {
		return Signature{}, errors.New("identity: nothing to sign")
	}
	return v.sign(ctx, key, map[string]string{"digest": encodeBytes(digest)})
}

// Verify checks a signature of a message. To check without calling, use the public
// key from GetKey.
func (v *Vault) Verify(ctx context.Context, key string, message []byte, sig Signature) (bool, error) {
	if len(message) == 0 || sig.Version < 1 {
		return false, fmt.Errorf("identity: verify needs a message and the signature's version")
	}
	var out struct {
		Valid bool `json:"valid"`
	}
	err := v.keyCall(ctx, key, "verify", map[string]any{"message": encodeBytes(message), "signature": encodeBytes(sig.Signature), "version": sig.Version}, &out)
	return out.Valid, err
}
