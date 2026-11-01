package identity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// vaultServer answers as the API does, for the requests each test expects.
func vaultServer(t *testing.T, handle func(w http.ResponseWriter, r *http.Request, body map[string]any)) (*Credential, func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/identity/token" {
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_on": time.Now().Add(time.Hour).Unix()})
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("%s: authorization %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		body := map[string]any{}
		json.NewDecoder(r.Body).Decode(&body)
		handle(w, r, body)
	}))
	cred, err := NewClientSecret("sa-1", "ths_x", &Options{APIURL: srv.URL + "/identity"})
	if err != nil {
		t.Fatal(err)
	}
	return cred, srv.Close
}

func TestVaultSecrets(t *testing.T) {
	cred, done := vaultServer(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET /vaults/app/secrets/db":
			json.NewEncoder(w).Encode(map[string]any{"name": "db", "version": 3, "value": "s3cret"})
		case "GET /vaults/app/secrets/db?version=2":
			json.NewEncoder(w).Encode(map[string]any{"name": "db", "version": 2, "value": "old"})
		case "GET /vaults/app/secrets":
			json.NewEncoder(w).Encode(map[string]any{"secrets": []map[string]any{{"name": "db", "lastVersion": 3}}})
		case "POST /vaults/app/secrets/db/versions":
			if body["value"] != "new" || body["expiresAt"] == nil {
				t.Errorf("set: %v", body)
			}
			json.NewEncoder(w).Encode(map[string]any{"name": "db", "version": 4})
		case "GET /vaults/app/secrets/none":
			w.WriteHeader(404)
			json.NewEncoder(w).Encode(map[string]any{"title": "Not Found", "status": 404, "code": "secret_not_found", "detail": "no"})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.RequestURI())
		}
	})
	defer done()
	ctx := context.Background()
	v := cred.Vault("app")
	s, err := v.GetSecret(ctx, "db")
	if err != nil || s.Value != "s3cret" || s.Version != 3 {
		t.Fatalf("get: %+v %v", s, err)
	}
	if s, err = v.GetSecretVersion(ctx, "db", 2); err != nil || s.Value != "old" {
		t.Fatalf("version: %+v %v", s, err)
	}
	list, err := v.ListSecrets(ctx)
	if err != nil || len(list) != 1 || list[0].LastVersion != 3 {
		t.Fatalf("list: %+v %v", list, err)
	}
	if n, err := v.SetSecret(ctx, "db", "new", time.Now().Add(time.Hour)); err != nil || n != 4 {
		t.Fatalf("set: %d %v", n, err)
	}
	_, err = v.GetSecret(ctx, "none")
	var e *Error
	if !errors.As(err, &e) || e.Status != 404 || e.Code != "secret_not_found" {
		t.Fatalf("refused: %v", err)
	}
}

func TestVaultKeys(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString
	cred, done := vaultServer(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		switch r.URL.Path {
		case "/vaults/app/keys/k/encrypt":
			if body["plaintext"] != enc([]byte("hi")) || body["aad"] != enc([]byte("ctx")) {
				t.Errorf("encrypt: %v", body)
			}
			json.NewEncoder(w).Encode(map[string]any{"ciphertext": "thv1:1:AA", "version": 1})
		case "/vaults/app/keys/k/decrypt":
			if body["ciphertext"] != "thv1:1:AA" {
				t.Errorf("decrypt: %v", body)
			}
			json.NewEncoder(w).Encode(map[string]any{"plaintext": enc([]byte("hi"))})
		case "/vaults/app/keys/k/rewrap":
			json.NewEncoder(w).Encode(map[string]any{"ciphertext": "thv1:2:BB", "version": 2})
		case "/vaults/app/keys/k/data-key":
			if body["bytes"] != nil {
				t.Errorf("data key: %v", body)
			}
			json.NewEncoder(w).Encode(map[string]any{"plaintext": enc(bytes.Repeat([]byte{7}, 32)), "ciphertext": "thv1:2:CC", "version": 2})
		case "/vaults/app/keys/k/rotate":
			json.NewEncoder(w).Encode(map[string]any{"name": "k", "version": 3})
		case "/vaults/app/keys/s/sign":
			json.NewEncoder(w).Encode(map[string]any{"signature": enc([]byte("sig")), "version": 5})
		case "/vaults/app/keys/s/verify":
			if body["signature"] != enc([]byte("sig")) || body["version"] != float64(5) {
				t.Errorf("verify: %v", body)
			}
			json.NewEncoder(w).Encode(map[string]any{"valid": true})
		case "/vaults/app/keys/s":
			json.NewEncoder(w).Encode(map[string]any{"name": "s", "type": "ecp256", "purpose": "sign", "versions": []map[string]any{{"version": 5, "publicKey": "PEM"}}})
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
	})
	defer done()
	ctx := context.Background()
	v := cred.Vault("app")
	text, err := v.Encrypt(ctx, "k", []byte("hi"), []byte("ctx"))
	if err != nil || !strings.HasPrefix(text, "thv1:") {
		t.Fatalf("encrypt: %q %v", text, err)
	}
	plain, err := v.Decrypt(ctx, "k", text, []byte("ctx"))
	if err != nil || string(plain) != "hi" {
		t.Fatalf("decrypt: %q %v", plain, err)
	}
	if text, err = v.Rewrap(ctx, "k", text, nil); err != nil || text != "thv1:2:BB" {
		t.Fatalf("rewrap: %q %v", text, err)
	}
	dk, err := v.GenerateDataKey(ctx, "k", 0, nil)
	if err != nil || len(dk.Plaintext) != 32 || dk.Ciphertext != "thv1:2:CC" {
		t.Fatalf("data key: %+v %v", dk, err)
	}
	if n, err := v.RotateKey(ctx, "k"); err != nil || n != 3 {
		t.Fatalf("rotate: %d %v", n, err)
	}
	sig, err := v.Sign(ctx, "s", []byte("msg"))
	if err != nil || sig.Version != 5 {
		t.Fatalf("sign: %+v %v", sig, err)
	}
	if ok, err := v.Verify(ctx, "s", []byte("msg"), sig); err != nil || !ok {
		t.Fatalf("verify: %v %v", ok, err)
	}
	key, err := v.GetKey(ctx, "s")
	if err != nil || key.Versions[0].PublicKey != "PEM" {
		t.Fatalf("key: %+v %v", key, err)
	}
	if _, err := v.Sign(ctx, "s", nil); err == nil {
		t.Fatal("signed nothing")
	}
}
