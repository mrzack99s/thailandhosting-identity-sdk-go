package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// signed makes a token as the service does.
func signed(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": kid, "typ": "JWT"})
	c, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64(sig)
}

func TestClientSecretCachesAndRefreshes(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/token" || r.FormValue("client_id") != "sa-1" || r.FormValue("client_secret") != "ths_x" || r.FormValue("grant_type") != "client_credentials" {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client", "error_description": "no"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-" + r.FormValue("audience"), "expires_on": time.Now().Add(time.Hour).Unix()})
	}))
	defer srv.Close()
	c, err := NewClientSecret("sa-1", "ths_x", &Options{APIURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for range 3 {
		if tok, err := c.Token(ctx, ""); err != nil || tok.Value != "tok-" {
			t.Fatalf("token %+v %v", tok, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want the token kept", calls.Load())
	}
	if tok, _ := c.Token(ctx, "https://x.example"); tok.Value != "tok-https://x.example" {
		t.Fatalf("audience token %q", tok.Value)
	}
	c.now = func() time.Time { return time.Now().Add(56 * time.Minute) }
	if _, err := c.Token(ctx, ""); err != nil || calls.Load() != 3 {
		t.Fatalf("near expiry: calls %d err %v", calls.Load(), err)
	}

	bad, _ := NewClientSecret("sa-1", "wrong", &Options{APIURL: srv.URL})
	_, err = bad.Token(ctx, "")
	var e *Error
	if !errors.As(err, &e) || e.Code != "invalid_client" {
		t.Fatalf("refused: %v", err)
	}
	if _, err := NewClientSecret("", "x", nil); err == nil {
		t.Fatal("missing client ID accepted")
	}
}

func TestManagedAsksTheMachine(t *testing.T) {
	var fails atomic.Int32
	fails.Store(1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" {
			w.WriteHeader(400)
			return
		}
		if fails.Add(-1) >= 0 {
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"access_token": "m", "expires_in": 3600})
	}))
	defer srv.Close()
	tok, err := NewManaged(&Options{ManagedEndpoint: srv.URL}).Token(context.Background(), "")
	if err != nil || tok.Value != "m" {
		t.Fatalf("%+v %v", tok, err)
	}

	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		json.NewEncoder(w).Encode(map[string]string{"error": "no_identity"})
	}))
	defer refused.Close()
	start := time.Now()
	_, err = NewManaged(&Options{ManagedEndpoint: refused.URL}).Token(context.Background(), "")
	var e *Error
	if !errors.As(err, &e) || e.Status != 403 || time.Since(start) > 400*time.Millisecond {
		t.Fatalf("a refusal is final: %v", err)
	}
}

func TestDefaultReadsEnvironment(t *testing.T) {
	t.Setenv("TH_CLIENT_ID", "")
	t.Setenv("TH_CLIENT_SECRET", "")
	if _, err := Default(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TH_CLIENT_ID", "sa-1")
	if _, err := Default(); err == nil {
		t.Fatal("a client ID without a secret should say so, not fall back")
	}
}

func TestDatabaseCredentialsAndTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
		case "/database-credentials":
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			if r.Header.Get("Authorization") != "Bearer tok" || in["database"] != "orders" {
				w.WriteHeader(403)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"username": "sa_1", "password": "p", "private": map[string]any{"host": "orders.internal", "port": 5432}})
		case "/app":
			w.Write([]byte(r.Header.Get("Authorization")))
		}
	}))
	defer srv.Close()
	c, _ := NewClientSecret("a", "b", &Options{APIURL: srv.URL})
	db, err := c.DatabaseCredentials(context.Background(), "orders")
	if err != nil || db.Username != "sa_1" || db.Private.Host != "orders.internal" {
		t.Fatalf("%+v %v", db, err)
	}
	client := &http.Client{Transport: &Transport{Credential: c, Audience: srv.URL}}
	res, err := client.Get(srv.URL + "/app")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	buf := make([]byte, 32)
	n, _ := res.Body.Read(buf)
	if string(buf[:n]) != "Bearer tok" {
		t.Fatalf("header %q", buf[:n])
	}
}

func TestVerifier(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	xb, yb := key.X.FillBytes(make([]byte, 32)), key.Y.FillBytes(make([]byte, 32))
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": "k1", "x": b64(xb), "y": b64(yb)}}})
	}))
	defer srv.Close()
	v, err := NewVerifier("https://me.example", &Options{APIURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	claims := func(aud string, exp time.Duration) map[string]any {
		return map[string]any{"iss": srv.URL, "aud": aud, "sub": "s", "client_id": "sa-1", "project_id": "p", "exp": time.Now().Add(exp).Unix(), "nbf": time.Now().Add(-time.Minute).Unix()}
	}
	got, err := v.Verify(ctx, signed(t, key, "k1", claims("https://me.example", time.Hour)))
	if err != nil || got.ClientID != "sa-1" {
		t.Fatalf("%+v %v", got, err)
	}
	for name, token := range map[string]string{
		"other audience": signed(t, key, "k1", claims("https://you.example", time.Hour)),
		"expired":        signed(t, key, "k1", claims("https://me.example", -time.Hour)),
		"wrong key":      signed(t, other, "k1", claims("https://me.example", time.Hour)),
		"garbage":        "a.b.c",
	} {
		if _, err := v.Verify(ctx, token); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	before := fetches.Load()
	for range 5 {
		if _, err := v.Verify(ctx, signed(t, key, "unknown", claims("https://me.example", time.Hour))); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("unknown key: %v", err)
		}
	}
	if fetches.Load() != before {
		t.Fatal("unknown keys must not fetch every time")
	}
	h, _ := json.Marshal(map[string]string{"alg": "none", "kid": "k1"})
	if _, err := v.Verify(ctx, b64(h)+".e30."+strings.Repeat("A", 86)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("alg none: %v", err)
	}
}
