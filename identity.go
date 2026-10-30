// Package identity gets tokens for ThailandHosting service accounts and checks
// tokens other services send you.
//
// A service account comes in two kinds. One with a client ID and secret works
// from anywhere (NewClientSecret). One embedded in a service has no secret and
// works only from inside a Container or Function using it (NewManaged). Default
// picks between them from the environment, so the same code runs in both.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultAPIURL is the identity API.
	DefaultAPIURL = "https://api.thailandhosting.com/v1/identity"
	// DefaultManagedEndpoint is where a workload asks the machine it runs on.
	DefaultManagedEndpoint = "http://169.254.169.254/identity/oauth2/token"

	// refreshBefore is how long before it expires a token is replaced.
	refreshBefore = 5 * time.Minute
)

// Token is an access token and when it stops working.
type Token struct {
	Value     string
	ExpiresAt time.Time
}

// Error is an answer the identity service refused or could not give.
type Error struct {
	Status int
	Code   string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("identity: %s: %s (%d)", e.Code, e.Detail, e.Status)
	}
	return fmt.Sprintf("identity: %s (%d)", e.Code, e.Status)
}

// Options adjust a credential; the zero value is right for production.
type Options struct {
	// APIURL replaces DefaultAPIURL.
	APIURL string
	// ManagedEndpoint replaces DefaultManagedEndpoint.
	ManagedEndpoint string
	// HTTPClient replaces the default client.
	HTTPClient *http.Client
}

// Credential gets tokens for one service account and keeps them until they
// are about to expire. It is safe for concurrent use.
type Credential struct {
	fetch  func(ctx context.Context, audience string) (Token, error)
	apiURL string
	http   *http.Client
	now    func() time.Time

	mu     sync.Mutex
	tokens map[string]*cachedToken
}

type cachedToken struct {
	mu    sync.Mutex
	token Token
}

func newCredential(o Options) *Credential {
	c := &Credential{apiURL: strings.TrimRight(o.APIURL, "/"), http: o.HTTPClient, now: time.Now, tokens: map[string]*cachedToken{}}
	if c.apiURL == "" {
		c.apiURL = DefaultAPIURL
	}
	if c.http == nil {
		c.http = &http.Client{Timeout: 30 * time.Second}
	}
	return c
}

// NewClientSecret is a service account with a client ID and secret.
func NewClientSecret(clientID, clientSecret string, o *Options) (*Credential, error) {
	if clientID == "" || clientSecret == "" {
		return nil, errors.New("identity: a client ID and a client secret are required")
	}
	var opts Options
	if o != nil {
		opts = *o
	}
	c := newCredential(opts)
	c.fetch = func(ctx context.Context, audience string) (Token, error) {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {clientSecret}}
		if audience != "" {
			form.Set("audience", audience)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiURL+"/token", strings.NewReader(form.Encode()))
		if err != nil {
			return Token{}, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return c.doToken(req)
	}
	return c, nil
}

// NewManaged is the service account of the Container or Function this code
// runs in. It needs no secret, and asking from anywhere else fails.
func NewManaged(o *Options) *Credential {
	var opts Options
	if o != nil {
		opts = *o
	}
	endpoint := opts.ManagedEndpoint
	if endpoint == "" {
		endpoint = DefaultManagedEndpoint
	}
	c := newCredential(opts)
	c.fetch = func(ctx context.Context, audience string) (Token, error) {
		u := endpoint
		if audience != "" {
			u += "?audience=" + url.QueryEscape(audience)
		}
		var last error
		// A workload may ask while its network is still coming up.
		for attempt := 0; attempt < 4; attempt++ {
			if attempt > 0 {
				select {
				case <-ctx.Done():
					return Token{}, ctx.Err()
				case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
				}
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return Token{}, err
			}
			req.Header.Set("Metadata", "true")
			t, err := c.doToken(req)
			if err == nil {
				return t, nil
			}
			var refused *Error
			if errors.As(err, &refused) && refused.Status < 500 {
				return Token{}, err
			}
			last = err
		}
		return Token{}, fmt.Errorf("identity: this code does not seem to run in a Container or Function: %w", last)
	}
	return c
}

// Default picks from the environment: TH_CLIENT_ID and TH_CLIENT_SECRET when
// set, otherwise the account of the service this code runs in. TH_IDENTITY_URL
// and TH_IDENTITY_ENDPOINT replace the two addresses.
func Default() (*Credential, error) {
	o := &Options{APIURL: os.Getenv("TH_IDENTITY_URL"), ManagedEndpoint: os.Getenv("TH_IDENTITY_ENDPOINT")}
	id, secret := os.Getenv("TH_CLIENT_ID"), os.Getenv("TH_CLIENT_SECRET")
	if id != "" || secret != "" {
		return NewClientSecret(id, secret, o)
	}
	return NewManaged(o), nil
}

func (c *Credential) doToken(req *http.Request) (Token, error) {
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresOn   int64  `json:"expires_on"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := c.doJSON(req, &out); err != nil {
		return Token{}, err
	}
	expires := time.Unix(out.ExpiresOn, 0)
	if out.ExpiresOn == 0 {
		expires = c.now().Add(time.Duration(out.ExpiresIn) * time.Second)
	}
	return Token{Value: out.AccessToken, ExpiresAt: expires}, nil
}

func (c *Credential) doJSON(req *http.Request, out any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
			Code        string `json:"code"`
			Detail      string `json:"detail"`
		}
		_ = json.Unmarshal(body, &e)
		code, detail := e.Error, e.Description
		if code == "" {
			code, detail = e.Code, e.Detail
		}
		if code == "" {
			code = http.StatusText(resp.StatusCode)
		}
		return &Error{Status: resp.StatusCode, Code: code, Detail: detail}
	}
	return json.Unmarshal(body, out)
}

// Token returns a token for an audience: "" for ThailandHosting's own services,
// or a Container's address (or "service:<id>") to call that Container. Answers
// are kept until shortly before they expire.
func (c *Credential) Token(ctx context.Context, audience string) (Token, error) {
	c.mu.Lock()
	entry := c.tokens[audience]
	if entry == nil {
		entry = &cachedToken{}
		c.tokens[audience] = entry
	}
	c.mu.Unlock()
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.token.Value != "" && c.now().Add(refreshBefore).Before(entry.token.ExpiresAt) {
		return entry.token, nil
	}
	t, err := c.fetch(ctx, audience)
	if err != nil {
		return Token{}, err
	}
	entry.token = t
	return t, nil
}

// TokenSource is Token for clients that take a function, such as the Queue
// Service and Object Storage SDKs.
func (c *Credential) TokenSource(audience string) func(ctx context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		t, err := c.Token(ctx, audience)
		return t.Value, err
	}
}

// Transport is an http.RoundTripper that sends a token with every request, for
// calling a Container or Function as this account. Set Audience to its address.
type Transport struct {
	Credential *Credential
	Audience   string
	// Base is the transport underneath (default http.DefaultTransport).
	Base http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	token, err := t.Credential.Token(req.Context(), t.Audience)
	if err != nil {
		return nil, err
	}
	out := req.Clone(req.Context())
	out.Header.Set("Authorization", "Bearer "+token.Value)
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(out)
}

// DatabaseEndpoint is one way to reach a database or cache.
type DatabaseEndpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	// Username is set when this way needs a different form of the login.
	Username string `json:"username,omitempty"`
	// URL is a complete connection URL, password included.
	URL string `json:"url"`
}

// DatabaseCredentials are a login of this account on a database or cache.
type DatabaseCredentials struct {
	Engine    string    `json:"engine"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	Database  string    `json:"database"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expiresAt"`
	// Private works inside the Project's network. Public is set only when the
	// database's public address is on.
	Private DatabaseEndpoint  `json:"private"`
	Public  *DatabaseEndpoint `json:"public,omitempty"`
}

// DatabaseCredentials returns a login on a database or cache the account was
// granted, by its name or ID. A login lasts hours: ask again when it is near
// ExpiresAt or when a new connection is refused, and open connections keep
// working in the meantime.
func (c *Credential) DatabaseCredentials(ctx context.Context, database string) (DatabaseCredentials, error) {
	var out DatabaseCredentials
	t, err := c.Token(ctx, "")
	if err != nil {
		return out, err
	}
	body, err := json.Marshal(map[string]string{"database": database})
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiURL+"/database-credentials", strings.NewReader(string(body)))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+t.Value)
	err = c.doJSON(req, &out)
	return out, err
}

// Grant is something the account may use.
type Grant struct {
	ResourceType string `json:"resourceType"`
	ResourceID   string `json:"resourceId"`
	Role         string `json:"role"`
}

// Account says who a credential is and what it was granted.
type Account struct {
	ID        string  `json:"id"`
	ClientID  string  `json:"clientId"`
	Name      string  `json:"name"`
	Kind      string  `json:"kind"`
	ProjectID string  `json:"projectId"`
	Grants    []Grant `json:"grants"`
}

// Self asks who this credential is, to check a setup.
func (c *Credential) Self(ctx context.Context) (Account, error) {
	var out Account
	t, err := c.Token(ctx, "")
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiURL+"/self", nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("Authorization", "Bearer "+t.Value)
	err = c.doJSON(req, &out)
	return out, err
}
