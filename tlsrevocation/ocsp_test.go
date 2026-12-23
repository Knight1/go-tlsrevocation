package tlsrevocation

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// An OCSP response counts if the CA signed it, or a responder the CA authorized for OCSP,
// it's about the certificate, and it's current
func TestParseOCSP(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	cert, other := newLeaf(t, &ca, "server", nil, nil), newLeaf(t, &ca, "other", nil, nil)
	responder := func(usage x509.ExtKeyUsage, notAfter time.Time) *pkiCert {
		r := issue(t, &ca, &x509.Certificate{Subject: pkix.Name{CommonName: "Responder"}, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			NotBefore: notAfter.Add(-2 * time.Hour), NotAfter: notAfter})
		return &r
	}
	inAnHour, anHourAgo := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	good := ocsp.Response{Status: ocsp.Good, SerialNumber: cert.cert.SerialNumber}
	with := func(edit func(r *ocsp.Response)) ocsp.Response {
		r := good
		edit(&r)
		return r
	}

	tests := []struct {
		name   string
		der    []byte
		status Status
		detail string // the start of it
	}{
		{"good", ocspAnswer(ca, nil, good), Good, "good"},
		{"revoked", ocspAnswer(ca, nil, with(func(r *ocsp.Response) {
			r.Status, r.RevokedAt = ocsp.Revoked, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		})), Revoked, "revoked on 2026-01-02"},
		{"unknown to the responder", ocspAnswer(ca, nil, with(func(r *ocsp.Response) { r.Status = ocsp.Unknown })), Unknown, "the responder doesn't know it"},
		{"from an OCSP responder", ocspAnswer(ca, responder(x509.ExtKeyUsageOCSPSigning, inAnHour), good), Good, "good"},
		{"from another certificate of the CA's", ocspAnswer(ca, responder(x509.ExtKeyUsageServerAuth, inAnHour), good), Unknown, "the responder's certificate isn't one for OCSP"},
		{"from an expired OCSP responder", ocspAnswer(ca, responder(x509.ExtKeyUsageOCSPSigning, anHourAgo), good), Unknown, "the responder's certificate isn't one for OCSP"},
		{"from another CA", ocspAnswer(newCA(t, nil, "Another CA", nil, nil), nil, good), Unknown, "invalid response: bad OCSP signature"},
		{"for another certificate", ocspAnswer(ca, nil, with(func(r *ocsp.Response) { r.SerialNumber = other.cert.SerialNumber })), Unknown, "invalid response: no response matching"},
		{"expired", ocspAnswer(ca, nil, with(func(r *ocsp.Response) { r.ThisUpdate, r.NextUpdate = anHourAgo.Add(-time.Hour), anHourAgo })), Unknown, "response not current"},
		{"from the future", ocspAnswer(ca, nil, with(func(r *ocsp.Response) { r.ThisUpdate, r.NextUpdate = inAnHour, inAnHour.Add(time.Hour) })), Unknown, "response not current"},
		{"valid forever", ocspAnswer(ca, nil, with(func(r *ocsp.Response) { r.ThisUpdate = anHourAgo })), Unknown, "response not current"},
		{"not a response", []byte("garbage"), Unknown, "invalid response"},
	}
	for _, tt := range tests {
		a, err := parseOCSP(tt.der, cert.cert, ca.cert)
		if f := a.value.unless(err); f.status != tt.status || !strings.HasPrefix(f.detail, tt.detail) {
			t.Errorf("%s: %+v, want %v %q", tt.name, f, tt.status, tt.detail)
		}
		if err == nil && (time.Since(a.issued) > 2*time.Minute || time.Until(a.expires) < time.Hour) {
			t.Errorf("%s: issued %v, expires %v", tt.name, a.issued, a.expires)
		}
	}
}

// OCSP is asked with the stapled response, if it's usable, and else each responder in turn
// until one answers
func TestCheckOCSP(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	checker := &Checker{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/ocsp-request" {
			t.Errorf("%s of %q", r.Method, r.Header.Get("Content-Type"))
		}
		switch r.URL.Host {
		case "good.example":
			req := must(ocsp.ParseRequest(must(io.ReadAll(r.Body))))
			return httpResponse(r, http.StatusOK, string(ocspAnswer(ca, nil, ocsp.Response{Status: ocsp.Good, SerialNumber: req.SerialNumber}))), nil
		case "garbage.example":
			return httpResponse(r, http.StatusOK, "garbage"), nil
		}
		return httpResponse(r, http.StatusInternalServerError, ""), nil
	})}
	tests := []struct {
		name       string
		responders []string
		staple     []byte
		status     Status
		detail     string // the start of it
	}{
		{"no responder", nil, nil, Unknown, "no responder"},
		{"an unusable stapled response, no responder", nil, []byte("garbage"), Unknown, "stapled response: invalid response"},
		{"an unusable stapled response, a responder", []string{"http://good.example/"}, []byte("garbage"), Good, "good"},
		{"a responder down, then another", []string{"http://down.example/", "http://good.example/"}, nil, Good, "good"},
		{"a responder down", []string{"http://down.example/"}, nil, Unknown, "http://down.example/: HTTP 500"},
		{"a responder answering nonsense", []string{"http://garbage.example/"}, nil, Unknown, "invalid response"},
	}
	for _, tt := range tests {
		cert := newLeaf(t, &ca, "server", tt.responders, nil)
		if r := checker.checkOCSP(maxAge, cert.cert, ca.cert, tt.staple); r.status != tt.status || !strings.HasPrefix(r.detail, tt.detail) {
			t.Errorf("%s: %+v, want %v %q", tt.name, r, tt.status, tt.detail)
		}
	}
	// There's nothing to ask about without the issuer's key, as in a certificate that wasn't parsed
	cert := newLeaf(t, &ca, "server", []string{"http://good.example/"}, nil)
	if f := checker.checkOCSP(maxAge, cert.cert, new(x509.Certificate), nil); f.status != Unknown || !strings.HasPrefix(f.detail, "asn1: ") {
		t.Errorf("without the issuer's key: %+v", f)
	}
}
