// Package tlsrevocation checks the certificates of TLS connections for revocation: with
// OCSP, with CRLs, and against OneCRL, Mozilla's list of the certificates and keys Firefox
// distrusts. crypto/tls verifies a certificate, but not whether it has been revoked since.
//
// A [Checker] checks the servers an HTTP client connects to:
//
//	checker := new(tlsrevocation.Checker)
//	client := &http.Client{
//		Transport: checker.Transport(http.DefaultTransport.(*http.Transport)),
//	}
//
// and those of anything else that takes a [tls.Config], such as gRPC, SMTP or a database
// driver:
//
//	config := &tls.Config{VerifyConnection: checker.VerifyConnection}
//
// It checks the connection's certificate and the CA certificates it chains up to, except
// for the root. The connection is refused, before any data is sent over it, if OCSP, a CRL
// or OneCRL reports one of them as revoked ([ErrRevoked]). So is one with a certificate that
// can't be confirmed not to be revoked ([ErrUnknown]), unless Checker.AllowUnknown is set:
// neither OCSP nor a CRL vouches for it, or OneCRL couldn't be fetched, so a distrusted key
// might slip through. OneCRL matters because a compromised CA can forge its own OCSP
// responses and CRLs, but can't take itself off Mozilla's list.
package tlsrevocation

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrRevoked is wrapped by the error of a connection that's refused because OCSP, a CRL or
// OneCRL reports its certificate, or a CA certificate it chains up to, as revoked.
var ErrRevoked = errors.New("tlsrevocation: certificate revoked")

// ErrUnknown is wrapped by the error of a connection that's refused because its
// certificate, or a CA certificate it chains up to, can't be confirmed not to be revoked:
// neither OCSP nor a CRL vouches for it, or OneCRL couldn't be fetched or isn't signed by
// Mozilla, e.g. as the CA's or Mozilla's servers can't be reached. Checker.AllowUnknown
// accepts such a connection.
var ErrUnknown = errors.New("tlsrevocation: certificate revocation unknown")

// A Checker checks the certificates of TLS connections for revocation. Its zero value is
// ready to use. A program needs only one: it remembers what it found out, for all the
// connections it checks. Several goroutines can use it at once, but its fields must not be
// changed once it's in use.
type Checker struct {
	// AllowUnknown accepts the connections that would be refused with ErrUnknown. That keeps a
	// program working while a CA's servers are down, but also lets someone use a revoked
	// certificate if they can block the requests to those servers. One that's reported as
	// revoked is refused either way.
	AllowUnknown bool

	// Client fetches the OCSP responses, CRLs and OneCRL. If it's nil, a client of the
	// package's own does, over the proxy that the environment names, if any. It must not use a
	// transport that Transport returned for this Checker: the checks would wait for
	// themselves, and fail.
	Client *http.Client

	ocsp   cache[ocspKey, finding]
	crls   cache[crlKey, *crl]
	oneCRL cached[*oneCRL]
}

// A Status is what's known about the revocation of a certificate.
type Status int

const (
	Unknown Status = iota // can't be confirmed not to be revoked
	Good                  // confirmed not to be revoked
	Revoked
)

func (s Status) String() string {
	switch s {
	case Good:
		return "good"
	case Revoked:
		return "revoked"
	}
	return "unknown"
}

// A Result is what the checks found out about a certificate.
type Result struct {
	Certificate *x509.Certificate
	Status      Status
	// Detail is what each check says, such as "OCSP: good, stapled; CRL: good; OneCRL: not
	// distrusted". It's printable ASCII: anything else from a certificate or a server is
	// escaped.
	Detail string
}

// String returns the certificate's name and the Detail, for a log. It's printable ASCII too.
func (r Result) String() string {
	return fmt.Sprintf("%s (%s)", name(r.Certificate), r.Detail)
}

// VerifyConnection checks the certificates of the connection cs, and returns an error that
// wraps ErrRevoked or ErrUnknown if it has to be refused. It's for the VerifyConnection of a
// tls.Config, a client's or a server's: a server's checks the client's certificate, if it
// has one.
//
// The first check of a certificate takes a few requests, each for 10 seconds at most, so a
// timeout for the TLS handshake has to leave time for them.
func (c *Checker) VerifyConnection(cs tls.ConnectionState) error {
	_, err := c.Check(cs)
	return err
}

// Check is VerifyConnection, but also returns what it found out about each certificate it
// checked, such as to log those that AllowUnknown accepts. For a connection that was just
// made, that's what VerifyConnection found out, without another request.
//
// If the certificate chains up to a root in several ways, one without a revoked certificate
// is enough, and the results are that chain's.
func (c *Checker) Check(cs tls.ConnectionState) ([]Result, error) {
	if len(cs.VerifiedChains) == 0 {
		// Either a client without a certificate, or one that wasn't verified (with
		// InsecureSkipVerify, for example), so there's no issuer to check it with
		if len(cs.PeerCertificates) == 0 || c.AllowUnknown {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: %s (the certificate chain wasn't verified)", ErrUnknown, name(cs.PeerCertificates[0]))
	}
	var results []Result
	var err error
	for _, chain := range cs.VerifiedChains {
		chainResults, chainErr := c.checkChain(chain, cs.OCSPResponse)
		if chainErr == nil {
			return chainResults, nil
		}
		// The error is the one of the best chain: ErrRevoked only if each has a revoked
		// certificate, so that AllowUnknown makes no difference
		if err == nil || errors.Is(err, ErrRevoked) && errors.Is(chainErr, ErrUnknown) {
			results, err = chainResults, chainErr
		}
	}
	return results, err
}

// checkChain checks the certificates of chain but its root; staple is the OCSP response the
// peer sent for the first, if any
func (c *Checker) checkChain(chain []*x509.Certificate, staple []byte) ([]Result, error) {
	results := make([]Result, len(chain)-1)
	var wg sync.WaitGroup
	for i := range results {
		var stapled []byte
		if i == 0 {
			stapled = staple
		}
		wg.Go(func() { results[i] = c.checkCertificate(chain[i], chain[i+1], stapled) })
	}
	wg.Wait()
	var err error
	for _, r := range results {
		switch {
		case r.Status == Revoked:
			return results, fmt.Errorf("%w: %s", ErrRevoked, r)
		case r.Status == Unknown && err == nil && !c.AllowUnknown:
			err = fmt.Errorf("%w: %s", ErrUnknown, r)
		}
	}
	return results, err
}

// checkCertificate checks cert, which issuer issued. A server that couldn't be reached is
// only asked again soon if cert isn't good without its answer: it may be what's missing to
// confirm cert, or newer than an outdated one that reports it as revoked.
func (c *Checker) checkCertificate(cert, issuer *x509.Certificate, staple []byte) Result {
	r := c.checkWithin(maxAge, cert, issuer, staple)
	if r.Status != Good {
		r = c.checkWithin(retryAfter, cert, issuer, staple)
	}
	return r
}

// checkWithin checks cert with OCSP, its CRL and OneCRL. Any of them can report it as
// revoked. OneCRL never makes it good: it lists what Firefox distrusts, so a certificate it
// doesn't name may still be revoked by its CA. patience is that of cached.get.
func (c *Checker) checkWithin(patience time.Duration, cert, issuer *x509.Certificate, staple []byte) Result {
	var byOCSP, byCRL, byOneCRL finding
	var wg sync.WaitGroup
	wg.Go(func() { byOCSP = c.checkOCSP(patience, cert, issuer, staple) })
	wg.Go(func() { byCRL = c.checkCRL(patience, cert, issuer) })
	wg.Go(func() { byOneCRL = c.checkOneCRL(patience, cert) })
	wg.Wait()

	r := Result{Certificate: cert, Detail: printable(fmt.Sprintf("OCSP: %s; CRL: %s; OneCRL: %s", byOCSP.detail, byCRL.detail, byOneCRL.detail))}
	switch {
	case byOCSP.status == Revoked || byCRL.status == Revoked || byOneCRL.status == Revoked:
		r.Status = Revoked
	case byOneCRL.status == Unknown:
		// A distrusted key might have slipped through
	case byOCSP.status == Good || byCRL.status == Good:
		r.Status = Good
	case shortLived(cert):
		r.Status = Good
		r.Detail += "; short-lived"
	}
	return r
}

// shortLived reports whether cert is valid for 7 days at most, and names neither an OCSP
// responder nor a CRL: a CA may issue such a certificate without either, as it expires
// before a revocation would make a difference (CA/Browser Forum Baseline Requirements,
// 4.9.1.1)
func shortLived(cert *x509.Certificate) bool {
	return len(cert.OCSPServer) == 0 && len(cert.CRLDistributionPoints) == 0 && cert.NotAfter.Sub(cert.NotBefore) < 7*24*time.Hour
}

// finding is what OCSP, a CRL or OneCRL says about a certificate
type finding struct {
	status Status
	detail string
}

// unless is f, unless err says that what it's from is outdated or missing: that can't vouch
// for a certificate, but one it reports as revoked stays so
func (f finding) unless(err error) finding {
	if err == nil || f.status == Revoked {
		return f
	}
	return finding{detail: err.Error()}
}

// name is what a message calls cert, in printable ASCII
func name(cert *x509.Certificate) string {
	return printable(cmp.Or(cert.Subject.CommonName, strings.Join(cert.DNSNames, ", "), fmt.Sprintf("serial number %x", cert.SerialNumber)))
}

// printable is s with everything but printable ASCII escaped: what's from a certificate or
// a server could hold anything, such as escape sequences for the terminal it's printed on
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
			continue
		}
		quoted := strconv.QuoteRuneToASCII(r)
		b.WriteString(quoted[1 : len(quoted)-1])
	}
	return b.String()
}
