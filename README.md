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

**Database and Cache.** Their protocols take a password, so the account gets a
login of its own:

```go
login, err := cred.DatabaseCredentials(ctx, "orders") // name or ID
db, err := sql.Open("pgx", login.Private.URL)
```

A login lasts hours. Ask again near `login.ExpiresAt`, or when a new connection
is refused. Open connections keep working. Use `login.Public` from outside the
Project's network, when the database's public address is on.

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
