# go-tlsrevocation

Checks whether the certificates of TLS connections have been revoked, which Go's
`crypto/tls` doesn't do: with OCSP, with CRLs, and against OneCRL, the list of certificates
and keys that Firefox distrusts.

OCSP responses and CRLs come from the CA itself, so one whose key was stolen can't be relied
on to report it. It can't take itself off Mozilla's list, though. The list only counts if
Mozilla signed it, which is checked the way Firefox does.

```console
go get github.com/Knight1/go-tlsrevocation/tlsrevocation
```

It needs Go 1.26 or later, and `golang.org/x/crypto` is its only dependency.

## Usage

For HTTP, give the client a transport that checks every server it connects to:

```go
import "github.com/Knight1/go-tlsrevocation/tlsrevocation"

checker := new(tlsrevocation.Checker)
client := &http.Client{
	Transport: checker.Transport(http.DefaultTransport.(*http.Transport)),
}
```

For anything else that takes a `tls.Config`, such as gRPC, SMTP or a database driver:

```go
config := &tls.Config{VerifyConnection: checker.VerifyConnection}
```

In a server's `tls.Config`, that checks the certificates of its clients.

A program needs only one `Checker`, which remembers what it found out. `checker.Check` returns
that for each certificate of a connection, such as to log it.

## What it refuses

It checks the server's certificate and the CA certificates it chains up to, except for the
root. A refused connection fails before any data is sent, and the error says what each check
found:

```text
Get "https://www.example.com/": tlsrevocation: certificate revoked: www.example.com (OCSP: revoked on 2026-12-01; CRL: good; OneCRL: not distrusted)
```

- `ErrRevoked`: OCSP, the CRL or OneCRL reports a certificate as revoked.
- `ErrUnknown`: a certificate can't be confirmed not to be revoked, as neither OCSP nor the
  CRL vouches for it, or OneCRL couldn't be fetched or verified.

`Checker{AllowUnknown: true}` accepts the unknown ones. That keeps a program working while a
CA's servers are down, but also lets someone use a revoked certificate if they can block the
requests to those servers.

A certificate that's valid for 7 days at most and names neither an OCSP responder nor a CRL
only has to pass OneCRL. CAs may issue those without either, as they expire so soon.

## When it fetches something

The first connection to a server takes a few requests more: to its CAs for the OCSP response
(unless the server staples it) and the CRL, and to Mozilla for OneCRL. After that:

- An answer is used for an hour, and then fetched again for the next connection.
- If there's no newer one, the last one is used until it expires, or for a day with OneCRL.
- If there's none to use, it tries again after a minute, or after an hour if the certificate
  is confirmed without it.
- A certificate that was reported as revoked stays so, unless a newer answer says otherwise.
- What wasn't needed for two days is forgotten.

The requests use the proxy that the environment names, if any. Set `Checker.Client` to send
them another way, but not over a transport that this same `Checker` checks.

## Good to know

- Asking an OCSP responder tells the CA which certificate you check. Stapled responses, CRLs
  and OneCRL don't.
- Only new connections are checked, not those that are open already.
- The checks are part of the TLS handshake. `Transport` extends its handshake timeout for
  them; a timeout of your own has to leave time for them too.
- Without access to Mozilla's servers, every certificate is unknown.
- CRLs over LDAP, delta CRLs and indirect CRLs aren't supported.

## License

[MIT](LICENSE). `tlsrevocation/content-signature-prod.pem` is Mozilla's root certificate
for content signatures, as Firefox includes it.
