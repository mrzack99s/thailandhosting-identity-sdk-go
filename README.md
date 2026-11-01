# ThailandHosting Identity — Go SDK

Get tokens for ThailandHosting service accounts, use the services they were
granted, and check tokens other services send you.

```
go get github.com/mrzack99s/thailandhosting-identity-sdk-go
```

Go 1.23+. No dependencies outside the standard library.

## Which credential

```go
import identity "github.com/mrzack99s/thailandhosting-identity-sdk-go"

// Reads the environment: TH_CLIENT_ID and TH_CLIENT_SECRET when set, otherwise
// the service account of the Container or Function this code runs in.
cred, err := identity.Default()

// Or say which:
cred := identity.NewManaged(nil)                                  // no secret, only inside a service
cred, err := identity.NewClientSecret(clientID, clientSecret, nil) // from anywhere
```

A credential keeps tokens until shortly before they expire and is safe for
concurrent use. Keep one.

## Use the services you were granted

Grant access in the Console first (Service Account → Access). A grant takes
effect within seconds and removing one does too, even for tokens already issued.

**Object Storage and Queue Service.** Give the other SDK a token source:

```go
client, err := queueservice.New(queueservice.Config{Region: "th-bkk-1", TokenSource: cred.TokenSource("")})
```

**Database and Cache.** In a Container or Function, click Connect in the Console
and use the URL it adds to the environment: there is no password to handle, and
this call refuses a workload's token. From outside the platform, the account gets a
login of its own:

```go
login, err := cred.DatabaseCredentials(ctx, "orders") // name or ID
db, err := sql.Open("pgx", login.Private.URL)
```

A login lasts hours. Ask again near `login.ExpiresAt`, or when a new connection
is refused. Open connections keep working. Use `login.Public` from outside the
Project's network, when the database's public address is on.

**Vault.** Give the account a role on the vault, then read secrets and use keys:

```go
vault := cred.Vault("app-production")

secret, err := vault.GetSecret(ctx, "db-password") // newest usable version
fmt.Println(secret.Value, secret.Version)

ciphertext, err := vault.Encrypt(ctx, "customer-data", []byte("hello"), nil)
plaintext, err := vault.Decrypt(ctx, "customer-data", ciphertext, nil)

sig, err := vault.Sign(ctx, "invoice-signer", document)
ok, err := vault.Verify(ctx, "invoice-signer", document, sig)

// More than 64 KiB, or many items: encrypt with a data key yourself and keep
// its Ciphertext beside the data.
dk, err := vault.GenerateDataKey(ctx, "customer-data", 0, nil)
```

**Another Container or Function.** Grant the `Invoke` role, then call it with a
token made for its address:

```go
client := &http.Client{Transport: &identity.Transport{Credential: cred, Audience: "https://orders.containers.th-bkk-1.thailandhosting.com"}}
res, err := client.Get("https://orders.containers.th-bkk-1.thailandhosting.com/items")
```

The platform checks the token at the Container's public address. Traffic sent
straight over the Project's network does not pass that check: verify the token
yourself, as below.

## Check a token someone sent you

```go
v, err := identity.NewVerifier("service:"+os.Getenv("MY_SERVICE_ID"), nil) // or your address
claims, err := v.Verify(ctx, bearer)
// claims.ClientID is the caller, claims.ProjectID its Project.
```

A verifier only accepts tokens made for its audience, so a token sent to another
service cannot be replayed at yours.

## Without an SDK

See the docs for plain HTTP from any language.

## Checking a setup

```go
who, err := cred.Self(ctx) // who.Name, who.ClientID, who.Grants
```
