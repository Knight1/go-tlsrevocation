package tlsrevocation

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ocsp"
)

// ocspKey is a certificate and its issuer, by their SHA-256
type ocspKey struct{ cert, issuer [sha256.Size]byte }

// checkOCSP is what OCSP says about cert, which issuer issued: the response the peer
// stapled, if it can be used, or else the CA's responders
func (c *Checker) checkOCSP(patience time.Duration, cert, issuer *x509.Certificate, staple []byte) finding {
	f := finding{detail: "no responder"}
	if len(staple) > 0 {
		stapled, err := parseOCSP(staple, cert, issuer)
		if err == nil {
			stapled.value.detail += ", stapled"
			return stapled.value
		}
		f.detail = "stapled response: " + err.Error()
	}
	if len(cert.OCSPServer) == 0 {
		return f
	}
	f, err := c.ocsp.get(ocspKey{sha256.Sum256(cert.Raw), sha256.Sum256(issuer.Raw)}, patience, func() (answer[finding], error) {
		return c.askOCSP(cert, issuer)
	})
	return f.unless(err)
}

// askOCSP asks the CA's responders about cert, in turn until one knows
func (c *Checker) askOCSP(cert, issuer *x509.Certificate) (answer[finding], error) {
	request, err := ocsp.CreateRequest(cert, issuer, nil)
	if err != nil {
		return answer[finding]{}, err
	}
	for _, url := range cert.OCSPServer {
		var response []byte
		if response, err = c.fetch(url, request); err != nil {
			continue
		}
		var a answer[finding]
		if a, err = parseOCSP(response, cert, issuer); err == nil {
			return a, nil
		}
	}
	return answer[finding]{}, err
}

// parseOCSP is what the OCSP response der says about cert: if issuer signed it, or a
// responder issuer authorized for OCSP, and it's current
func parseOCSP(der []byte, cert, issuer *x509.Certificate) (answer[finding], error) {
	resp, err := ocsp.ParseResponseForCert(der, cert, issuer)
	if err != nil {
		return answer[finding]{}, fmt.Errorf("invalid response: %w", err)
	}
	now := time.Now()
	// The parser checks that issuer signed the responder's certificate, but not that it's
	// for OCSP: any certificate of the CA's, such as another site's, could vouch for cert
	if resp.Certificate != nil && (!slices.Contains(resp.Certificate.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) ||
		!current(resp.Certificate.NotBefore, resp.Certificate.NotAfter, now)) {
		return answer[finding]{}, errors.New("the responder's certificate isn't one for OCSP")
	}
	if !current(resp.ThisUpdate, resp.NextUpdate, now) {
		return answer[finding]{}, errors.New("response not current")
	}
	a := answer[finding]{issued: resp.ThisUpdate, expires: resp.NextUpdate.Add(clockSkew)}
	switch resp.Status {
	case ocsp.Good:
		a.value = finding{Good, "good"}
	case ocsp.Revoked:
		a.value = finding{Revoked, "revoked on " + resp.RevokedAt.Format(time.DateOnly)}
	default:
		return answer[finding]{}, errors.New("the responder doesn't know it")
	}
	return a, nil
}
