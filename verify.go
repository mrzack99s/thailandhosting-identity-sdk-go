package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	verifierKeysTTL     = time.Hour
	verifierRefetchWait = 30 * time.Second
	verifierClockSkew   = 60 * time.Second
)

// Claims are what a checked token says.
type Claims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  string `json:"aud"`
	IssuedAt  int64  `json:"iat"`
	NotBefore int64  `json:"nbf"`
	Expires   int64  `json:"exp"`
	ID        string `json:"jti"`
	// ClientID is the calling service account.
	ClientID  string `json:"client_id"`
	ProjectID string `json:"project_id"`
	// ServiceID is the service the token was issued to, when one asked.
	ServiceID string `json:"service_id,omitempty"`
}

// Verifier checks tokens other programs send you, for example inside a
// Container reached directly over the Project's network. It is safe for
// concurrent use.
type Verifier struct {
	audience, issuer, keysURL string
	http                      *http.Client
	now                       func() time.Time

	mu      sync.Mutex
	keys    map[string]*ecdsa.PublicKey
	fetched time.Time
}

// NewVerifier checks tokens made for audience, the name your callers ask for
// (such as your Container's address). A token for anyone else is refused, so a
// token sent to another service cannot be replayed at yours.
func NewVerifier(audience string, o *Options) (*Verifier, error) {
	if audience == "" {
		return nil, errors.New("identity: a verifier needs an audience")
	}
	var opts Options
	if o != nil {
		opts = *o
	}
	base := strings.TrimRight(opts.APIURL, "/")
	if base == "" {
		base = DefaultAPIURL
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &Verifier{audience: audience, issuer: base, keysURL: base + "/keys", http: client, now: time.Now, keys: map[string]*ecdsa.PublicKey{}}, nil
}

// ErrInvalidToken is returned for any token that does not check out.
var ErrInvalidToken = errors.New("identity: invalid token")

// Verify checks a token's signature, issuer, audience and times.
func (v *Verifier) Verify(ctx context.Context, token string) (Claims, error) {
	var claims Claims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, ErrInvalidToken
	}
	rawHeader, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	rawBody, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) != 64 {
		return claims, ErrInvalidToken
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(rawHeader, &header) != nil || header.Alg != "ES256" {
		return claims, ErrInvalidToken
	}
	key, err := v.key(ctx, header.Kid)
	if err != nil {
		return claims, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return claims, ErrInvalidToken
	}
	if json.Unmarshal(rawBody, &claims) != nil {
		return Claims{}, ErrInvalidToken
	}
	now := v.now()
	if claims.Issuer != v.issuer || claims.Audience != v.audience ||
		!now.Before(time.Unix(claims.Expires, 0).Add(verifierClockSkew)) || now.Add(verifierClockSkew).Before(time.Unix(claims.NotBefore, 0)) {
		return Claims{}, ErrInvalidToken
	}
	return claims, nil
}

// key finds a signing key, fetching the published ones when they are old or
// the token names a new key, though not often for a key that does not exist.
func (v *Verifier) key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	k, known := v.keys[kid]
	if known && now.Sub(v.fetched) < verifierKeysTTL {
		return k, nil
	}
	if !known && now.Sub(v.fetched) < verifierRefetchWait {
		return nil, ErrInvalidToken
	}
	keys, err := v.fetch(ctx)
	if err != nil {
		if known {
			return k, nil // the keys we have still check out
		}
		return nil, err
	}
	v.keys, v.fetched = keys, now
	if k, known = keys[kid]; !known {
		return nil, ErrInvalidToken
	}
	return k, nil
}

func (v *Verifier) fetch(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.keysURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &Error{Status: resp.StatusCode, Code: "keys_unavailable"}
	}
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, err
	}
	out := map[string]*ecdsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" {
			continue
		}
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil {
			continue
		}
		out[k.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	}
	return out, nil
}
