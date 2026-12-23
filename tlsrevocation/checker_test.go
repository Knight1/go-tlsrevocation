package tlsrevocation

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ocsp"
)

// Each certificate of the servers' chains is checked once, with OCSP and its CRL, and each
// CRL fetched once: the intermediate CA's for all three servers. Each server's connection
// is kept alive.
func TestEachCertificateCheckedOnce(t *testing.T) {
	s := newRevocationServers(t)
	for _, host := range []string{hosts[0], hosts[1], hosts[0], hosts[2], hosts[1]} {
		want := host + " (OCSP: good; CRL: good; OneCRL: not distrusted): good\n" +
			"Test Intermediate CA (OCSP: good; CRL: good; OneCRL: not distrusted): good\n"
		if got, err := s.get(s.client, host); err != nil || got != want {
			t.Fatalf("%s: err = %v\n%swant\n%s", host, err, got, want)
		}
	}
	want := map[string]int{"/ocsp/intermediate": 3, "/crl/intermediate.crl": 1, "/ocsp/root": 1, "/crl/root.crl": 1, "/onecrl": 1, "/onecrl.chain": 1}
	if got := s.fetched(); !maps.Equal(got, want) {
		t.Errorf("fetched %v, want %v", got, want)
	}
	if n := s.connections.Load(); n != 3 {
		t.Errorf("%d connections, want one for each server", n)
	}
}

// A certificate that OCSP or its CRL reports revoked is refused, whatever the other says,
// and even with AllowUnknown: the request isn't sent
func TestRevokedCertificates(t *testing.T) {
	tests := []struct {
		name   string
		revoke func(s *revocationServers)
	}{
		{"the server's, by OCSP", func(s *revocationServers) { s.ocspRevoked = []*big.Int{s.leaves[hosts[0]].cert.SerialNumber} }},
		{"the server's, by its CRL", func(s *revocationServers) { s.crlRevoked = []*big.Int{s.leaves[hosts[0]].cert.SerialNumber} }},
		{"the server's, by the OCSP response it staples", func(s *revocationServers) {
			s.staple = func() []byte {
				return ocspAnswer(s.intermediate, nil, ocsp.Response{Status: ocsp.Revoked, SerialNumber: s.leaves[hosts[0]].cert.SerialNumber, RevokedAt: time.Now()})
			}
		}},
		{"the CA's, by OCSP", func(s *revocationServers) { s.ocspRevoked = []*big.Int{s.intermediate.cert.SerialNumber} }},
		{"the CA's, by its CRL", func(s *revocationServers) { s.crlRevoked = []*big.Int{s.intermediate.cert.SerialNumber} }},
		{"the CA's, with the server's unknown", func(s *revocationServers) {
			s.leaves[hosts[0]] = newLeaf(t, &s.intermediate, hosts[0], nil, []string{s.ca.URL + "/missing"})
			s.crlRevoked = []*big.Int{s.intermediate.cert.SerialNumber}
		}},
	}
	for _, tt := range tests {
		for _, allow := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, allowing unknown ones %v", tt.name, allow), func(t *testing.T) {
				s := newRevocationServers(t)
				s.change(func() { tt.revoke(s) })
				s.checker.AllowUnknown = allow
				_, err := s.get(s.client, hosts[0])
				if !errors.Is(err, ErrRevoked) || s.requests.Load() != 0 {
					t.Errorf("err = %v, %d requests", err, s.requests.Load())
				}
			})
		}
	}
}

// A certificate that neither OCSP nor its CRL confirms is refused, unless that's allowed.
// Either confirming it is enough.
func TestRevocationUnknown(t *testing.T) {
	tests := []struct {
		ocspDown, crlDown, allow bool
		err                      error
	}{
		{true, true, false, ErrUnknown},
		{true, true, true, nil},
		{true, false, false, nil},
		{false, true, false, nil},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("OCSP down %v, CRL down %v, allowed %v", tt.ocspDown, tt.crlDown, tt.allow), func(t *testing.T) {
			s := newRevocationServers(t)
			s.change(func() { s.ocspDown, s.crlDown = tt.ocspDown, tt.crlDown })
			s.checker.AllowUnknown = tt.allow
			out, err := s.get(s.client, hosts[0])
			if !errors.Is(err, tt.err) || (err == nil) != (s.requests.Load() == 1) {
				t.Fatalf("err = %v, %d requests\n%s", err, s.requests.Load(), out)
			}
			if tt.allow && strings.Count(out, "HTTP 500; OneCRL: not distrusted): unknown\n") != 2 {
				t.Errorf("results:\n%s", out)
			}
		})
	}
}

// The OCSP response a server staples spares asking the responder, unless it's unusable:
// here signed with a certificate the CA issued, but not for OCSP
func TestStapledResponses(t *testing.T) {
	for name, usage := range map[string]x509.ExtKeyUsage{"from an OCSP responder": x509.ExtKeyUsageOCSPSigning, "from a server": x509.ExtKeyUsageServerAuth} {
		t.Run(name, func(t *testing.T) {
			s := newRevocationServers(t)
			responder := issue(t, &s.intermediate, &x509.Certificate{Subject: pkix.Name{CommonName: "Responder"}, ExtKeyUsage: []x509.ExtKeyUsage{usage}})
			s.change(func() {
				s.staple = func() []byte {
					return ocspAnswer(s.intermediate, &responder, ocsp.Response{Status: ocsp.Good, SerialNumber: s.leaves[hosts[0]].cert.SerialNumber})
				}
			})
			out, err := s.get(s.client, hosts[0])
			stapled := usage == x509.ExtKeyUsageOCSPSigning
			if asked := s.fetched()["/ocsp/intermediate"]; err != nil || (asked == 0) != stapled || strings.Contains(out, "OCSP: good, stapled;") != stapled {
				t.Errorf("err = %v, asked the responder %d times\n%s", err, asked, out)
			}
		})
	}
}

// A certificate of a server's chain that Mozilla's OneCRL distrusts is refused, even with
// AllowUnknown; and when OneCRL can't be fetched, the certificate is left unconfirmed and
// refused unless that's allowed, even though OCSP and its CRL vouch for it
func TestOneCRLRevocation(t *testing.T) {
	for name, record := range map[string]func(s *revocationServers) oneCRLRecord{
		"the server's, by serial": func(s *revocationServers) oneCRLRecord { return oneCRLBySerial(s.leaves[hosts[0]].cert) },
		"the server's, by key":    func(s *revocationServers) oneCRLRecord { return oneCRLByKey(s.leaves[hosts[0]].cert) },
		"the CA's, by key":        func(s *revocationServers) oneCRLRecord { return oneCRLByKey(s.intermediate.cert) },
	} {
		for _, allow := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, allowing unknown %v", name, allow), func(t *testing.T) {
				s := newRevocationServers(t)
				s.change(func() { s.oneCRLRecords = []oneCRLRecord{record(s)} })
				s.checker.AllowUnknown = allow
				_, err := s.get(s.client, hosts[0])
				if !errors.Is(err, ErrRevoked) || !strings.Contains(err.Error(), "OneCRL: distrusted") || s.requests.Load() != 0 {
					t.Errorf("err = %v, %d requests", err, s.requests.Load())
				}
			})
		}
	}
	// A OneCRL that isn't Mozilla's counts as none, even one that distrusts nothing
	for name, tt := range map[string]struct {
		change func(s *revocationServers)
		detail string
	}{
		"unreachable": {func(s *revocationServers) { s.oneCRLDown = true }, "OneCRL: not fetched"},
		"forged":      {func(s *revocationServers) { s.oneCRLForged = true }, "OneCRL: signature not verified: the signature doesn't match"},
	} {
		for _, allow := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, allowing unknown %v", name, allow), func(t *testing.T) {
				s := newRevocationServers(t)
				s.change(func() { tt.change(s) })
				s.checker.AllowUnknown = allow
				out, err := s.get(s.client, hosts[0])
				if allow {
					if err != nil || s.requests.Load() != 1 || !strings.Contains(out, tt.detail) {
						t.Errorf("err = %v, %d requests\n%s", err, s.requests.Load(), out)
					}
				} else if !errors.Is(err, ErrUnknown) || !strings.Contains(err.Error(), tt.detail) || s.requests.Load() != 0 {
					t.Errorf("err = %v, %d requests", err, s.requests.Load())
				}
			})
		}
	}
}

// Without certificate verification (InsecureSkipVerify), there's nothing to check the
// certificates with: the server is refused, unless that's allowed. What one Checker allows,
// another doesn't.
func TestUnverifiedChain(t *testing.T) {
	s := newRevocationServers(t)
	s.base.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	allowing := &Checker{AllowUnknown: true, Client: s.checker.Client}
	if out, err := s.get(&http.Client{Transport: allowing.Transport(s.base)}, hosts[0]); err == nil || s.requests.Load() != 1 {
		t.Errorf("allowed: err = %v, %d requests\n%s", err, s.requests.Load(), out) // the error is that of s.checker, for the same connection
	}
	if results, err := allowing.Check(tls.ConnectionState{PeerCertificates: []*x509.Certificate{s.root.cert}}); results != nil || err != nil {
		t.Errorf("allowed: %v, err = %v", results, err)
	}
	_, err := s.get(&http.Client{Transport: s.checker.Transport(s.base)}, hosts[0])
	if !errors.Is(err, ErrUnknown) || !strings.HasSuffix(err.Error(), hosts[0]+" (the certificate chain wasn't verified)") || s.requests.Load() != 1 {
		t.Errorf("err = %v, %d requests", err, s.requests.Load())
	}
}

// A certificate valid for 7 days at most that names neither an OCSP responder nor a CRL, as
// a CA may issue it, has nothing to check, so it's no reason to refuse the server. One
// that's valid for longer, or names a CRL, is checked as any other.
func TestShortLivedCertificates(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	anHourAgo := time.Now().Add(-time.Hour)
	leaf := func(validity time.Duration, ocspURLs, crlURLs []string) *x509.Certificate {
		return issue(t, &ca, &x509.Certificate{Subject: pkix.Name{CommonName: "server"}, NotBefore: anHourAgo, NotAfter: anHourAgo.Add(validity),
			OCSPServer: ocspURLs, CRLDistributionPoints: crlURLs}).cert
	}
	checker := &Checker{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		if resp := oneCRLResponse(r, oneCRLJSON()); resp != nil { // OneCRL reachable and empty; the certificate's own CA offline
			return resp, nil
		}
		return nil, errors.New("offline")
	})}
	tests := []struct {
		name   string
		cert   *x509.Certificate
		err    error
		result string // the start of it
	}{
		{"for 6 days", leaf(6*24*time.Hour, nil, nil), nil, "server (OCSP: no responder; CRL: no CRL; OneCRL: not distrusted; short-lived): good\n"},
		{"for 7 days", leaf(7*24*time.Hour, nil, nil), ErrUnknown, "server (OCSP: no responder; CRL: no CRL; OneCRL: not distrusted): unknown\n"},
		{"for 6 days, with an OCSP responder", leaf(6*24*time.Hour, []string{"http://ca.example/ocsp"}, nil), ErrUnknown, `server (OCSP: Post "http://ca.example/ocsp": offline; CRL: no CRL;`},
		{"for 6 days, with a CRL", leaf(6*24*time.Hour, nil, []string{"http://ca.example/1.crl"}), ErrUnknown, `server (OCSP: no responder; CRL: Get "http://ca.example/1.crl": offline;`},
	}
	for _, tt := range tests {
		results, err := checker.Check(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{tt.cert, ca.cert}}})
		if out := lines(results); !errors.Is(err, tt.err) || !strings.HasPrefix(out, tt.result) {
			t.Errorf("%s: err = %v\n%s", tt.name, err, out)
		}
	}
}

// A certificate that chains up to a root in several ways is accepted if one of them has no
// revoked certificate: here the CA has a certificate from each of two roots. The error is
// ErrRevoked only if there's a revoked one in each, so AllowUnknown makes no difference.
func TestSeveralChains(t *testing.T) {
	var roots [2]pkiCert
	var cas [2]*x509.Certificate
	for i := range roots {
		roots[i] = newCA(t, nil, fmt.Sprintf("Root %d", i), nil, nil)
	}
	ca := newCA(t, &roots[0], "Test CA", nil, []string{"http://ca.example/0"})
	template := *ca.cert
	template.CRLDistributionPoints = []string{"http://ca.example/1"}
	cas[0], cas[1] = ca.cert, must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, &template, roots[1].cert, &ca.key.PublicKey, roots[1].key))))
	leaf := newLeaf(t, &ca, "server", nil, []string{"http://ca.example/leaf"})
	cs := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf.cert, cas[0], roots[0].cert}, {leaf.cert, cas[1], roots[1].cert}}}

	const good, revoked, down = "good", "revoked", "down"
	for _, tt := range []struct {
		cas   [2]string // what the CRL of each root is, for the CA's certificate
		allow bool
		err   error
		chain int // whose results there are
	}{
		{[2]string{good, revoked}, false, nil, 0},
		{[2]string{revoked, good}, false, nil, 1},
		{[2]string{down, good}, false, nil, 1},
		{[2]string{revoked, revoked}, false, ErrRevoked, 0},
		{[2]string{revoked, revoked}, true, ErrRevoked, 0},
		{[2]string{revoked, down}, false, ErrUnknown, 1},
		{[2]string{revoked, down}, true, nil, 1},
		{[2]string{down, revoked}, false, ErrUnknown, 0},
		{[2]string{down, revoked}, true, nil, 0},
	} {
		checker := &Checker{AllowUnknown: tt.allow, Client: fakeClient(func(r *http.Request) (*http.Response, error) {
			if resp := oneCRLResponse(r, oneCRLJSON()); resp != nil {
				return resp, nil
			}
			if r.URL.Path == "/leaf" {
				return httpResponse(r, http.StatusOK, string(crlOf(ca, x509.RevocationList{}))), nil
			}
			i := int(r.URL.Path[1] - '0')
			var list x509.RevocationList
			switch tt.cas[i] {
			case down:
				return nil, errors.New("down")
			case revoked:
				list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: cas[i].SerialNumber, RevocationTime: time.Now()}}
			}
			return httpResponse(r, http.StatusOK, string(crlOf(roots[i], list))), nil
		})}
		results, err := checker.Check(cs)
		if !errors.Is(err, tt.err) || len(results) != 2 || results[0].Certificate != leaf.cert || results[1].Certificate != cas[tt.chain] {
			t.Errorf("%v, allowing unknown %v: err = %v\n%s", tt.cas, tt.allow, err, lines(results))
		}
	}
}

// A server checks the certificate of a client that has one
func TestClientCertificates(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	server := newLeaf(t, &ca, "server", nil, nil)
	client := issue(t, &ca, &x509.Certificate{Subject: pkix.Name{CommonName: "client"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CRLDistributionPoints: []string{"http://ca.example/ca.crl"}})
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	revoked := []x509.RevocationListEntry{{SerialNumber: client.cert.SerialNumber, RevocationTime: time.Now()}}
	for _, tt := range []struct {
		name    string
		certs   []tls.Certificate // the client's
		revoked []x509.RevocationListEntry
		err     error
	}{
		{"no certificate", nil, nil, nil},
		{"a good one", []tls.Certificate{{Certificate: [][]byte{client.cert.Raw}, PrivateKey: client.key}}, nil, nil},
		{"a revoked one", []tls.Certificate{{Certificate: [][]byte{client.cert.Raw}, PrivateKey: client.key}}, revoked, ErrRevoked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checker := &Checker{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
				if resp := oneCRLResponse(r, oneCRLJSON()); resp != nil {
					return resp, nil
				}
				return httpResponse(r, http.StatusOK, string(crlOf(ca, x509.RevocationList{RevokedCertificateEntries: tt.revoked}))), nil
			})}
			serverConn, clientConn := net.Pipe()
			defer serverConn.Close()
			go io.Copy(io.Discard, tls.Client(clientConn, &tls.Config{RootCAs: roots, ServerName: "server", Certificates: tt.certs}))
			conn := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{server.cert.Raw}, PrivateKey: server.key}},
				ClientCAs: roots, ClientAuth: tls.VerifyClientCertIfGiven, VerifyConnection: checker.VerifyConnection})
			if err := conn.Handshake(); !errors.Is(err, tt.err) {
				t.Errorf("err = %v, want %v", err, tt.err)
			}
		})
	}
}

// world is a CA with a certificate, whose servers answer as its fields say, as Mozilla's do:
// for tests in a synctest bubble, where time passes at once
type world struct {
	ca, leaf pkiCert
	signer   *contentSigner
	// By "OCSP", "CRL" and "OneCRL": whether its server is down, whether it reports the
	// certificate as revoked, and the requests for it
	down, revoked map[string]bool
	requests      map[string]*atomic.Int32
	age           time.Duration // of the answers
}

func newWorld(t *testing.T) *world {
	w := &world{ca: newCA(t, nil, "Test CA", nil, nil), signer: newContentSigner(p384Key(), nil), down: make(map[string]bool), revoked: make(map[string]bool),
		requests: map[string]*atomic.Int32{"OCSP": {}, "CRL": {}, "OneCRL": {}}}
	w.leaf = newLeaf(t, &w.ca, "server", []string{"http://ca.example/ocsp"}, []string{"http://ca.example/ca.crl"})
	old := contentSignatureRoots
	contentSignatureRoots = w.signer.pool()
	t.Cleanup(func() { contentSignatureRoots = old })
	return w
}

// answer answers the checks' requests. What the CA says is valid for two days.
func (w *world) answer(r *http.Request) (*http.Response, error) {
	if r.URL.String() == contentChainURL {
		return httpResponse(r, http.StatusOK, string(w.signer.chain)), nil
	}
	source := map[string]string{"http://ca.example/ocsp": "OCSP", "http://ca.example/ca.crl": "CRL", oneCRLURL: "OneCRL"}[r.URL.String()]
	w.requests[source].Add(1)
	if w.down[source] {
		return nil, errors.New("down")
	}
	issued := time.Now().Add(-w.age)
	expires := issued.Add(48 * time.Hour)
	var body []byte
	switch source {
	case "OCSP":
		response := ocsp.Response{Status: ocsp.Good, SerialNumber: w.leaf.cert.SerialNumber, ThisUpdate: issued, NextUpdate: expires}
		if w.revoked[source] {
			response.Status, response.RevokedAt = ocsp.Revoked, issued
		}
		body = ocspAnswer(w.ca, nil, response)
	case "CRL":
		list := x509.RevocationList{ThisUpdate: issued, NextUpdate: expires}
		if w.revoked[source] {
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: w.leaf.cert.SerialNumber, RevocationTime: issued}}
		}
		body = crlOf(w.ca, list)
	case "OneCRL":
		var records []oneCRLRecord
		if w.revoked[source] {
			records = append(records, oneCRLBySerial(w.leaf.cert))
		}
		body = w.signer.changesetOf(issued, records...)
	}
	return httpResponse(r, http.StatusOK, string(body)), nil
}

// check has c check the certificate
func (w *world) check(c *Checker) error {
	return c.VerifyConnection(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{w.leaf.cert, w.ca.cert}}})
}

// A revocation is noticed when the last answer is an hour old. Until then, there are no
// further requests.
func TestRevokedLater(t *testing.T) {
	for _, source := range []string{"OCSP", "CRL", "OneCRL"} {
		t.Run(source, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newWorld(t)
				c := &Checker{Client: fakeClient(w.answer)}
				if err := w.check(c); err != nil {
					t.Fatal(err)
				}
				w.revoked[source] = true
				time.Sleep(maxAge - time.Second)
				if err := w.check(c); err != nil || w.requests[source].Load() != 1 {
					t.Errorf("before the hour is over: err = %v, %d requests", err, w.requests[source].Load())
				}
				time.Sleep(time.Second)
				if err := w.check(c); !errors.Is(err, ErrRevoked) || w.requests[source].Load() != 2 {
					t.Errorf("an hour later: err = %v, %d requests", err, w.requests[source].Load())
				}
			})
		})
	}
}

// Servers that failed are asked again after a minute, not on each connection until then
func TestServersBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWorld(t)
		c := &Checker{Client: fakeClient(w.answer)}
		w.down["OCSP"], w.down["CRL"], w.down["OneCRL"] = true, true, true
		if err := w.check(c); !errors.Is(err, ErrUnknown) {
			t.Fatalf("err = %v", err)
		}
		clear(w.down)
		time.Sleep(retryAfter - time.Second)
		if err := w.check(c); !errors.Is(err, ErrUnknown) {
			t.Errorf("before the minute is over: err = %v", err)
		}
		for source, requests := range w.requests {
			if n := requests.Load(); n != 1 {
				t.Errorf("before the minute is over: %d requests for %s", n, source)
			}
		}
		time.Sleep(time.Second)
		if err := w.check(c); err != nil {
			t.Errorf("a minute later: err = %v", err)
		}
	})
}

// While one of OCSP and the CRL vouches for the certificate, the other is only asked again
// after an hour if its server is down, as each time could hold up a connection for 10
// seconds. Once it's needed, it's asked again after a minute.
func TestOneServerDown(t *testing.T) {
	for down, up := range map[string]string{"OCSP": "CRL", "CRL": "OCSP"} {
		t.Run(down, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newWorld(t)
				c := &Checker{Client: fakeClient(w.answer)}
				w.down[down] = true
				for minute := range 60 {
					if err := w.check(c); err != nil || w.requests[down].Load() != 1 {
						t.Fatalf("after %d minutes: err = %v, %d requests", minute, err, w.requests[down].Load())
					}
					time.Sleep(time.Minute)
				}
				if err := w.check(c); err != nil || w.requests[down].Load() != 2 {
					t.Errorf("an hour later: err = %v, %d requests", err, w.requests[down].Load())
				}
				w.down[up] = true
				time.Sleep(47 * time.Hour)
				if err := w.check(c); err != nil {
					t.Errorf("while the last answer holds: err = %v", err)
				}
				time.Sleep(time.Hour + clockSkew) // it expires
				if err := w.check(c); !errors.Is(err, ErrUnknown) {
					t.Errorf("with both down: err = %v", err)
				}
				w.down[down] = false
				time.Sleep(retryAfter)
				if err := w.check(c); err != nil {
					t.Errorf("a minute after it's back: err = %v", err)
				}
			})
		})
	}
}

// While the servers can't be reached, their last answers hold until they expire: the CA's
// as long as they say, here for two days, and OneCRL for one
func TestServersDown(t *testing.T) {
	for _, tt := range []struct {
		name   string
		down   func(w *world)
		hours  int
		detail string
	}{
		{"the CA's", func(w *world) { w.down["OCSP"], w.down["CRL"] = true, true }, 48, `(OCSP: Post "http://ca.example/ocsp": down; CRL: Get "http://ca.example/ca.crl": down; OneCRL: not distrusted)`},
		{"Mozilla's", func(w *world) { w.down["OneCRL"] = true }, 24, `(OCSP: good; CRL: good; OneCRL: not fetched: Get "` + oneCRLURL + `": down)`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newWorld(t)
				c := &Checker{Client: fakeClient(w.answer)}
				if err := w.check(c); err != nil {
					t.Fatal(err)
				}
				tt.down(w)
				for hour := 1; hour < tt.hours; hour++ {
					time.Sleep(time.Hour)
					if err := w.check(c); err != nil {
						t.Fatalf("after %d hours: err = %v", hour, err)
					}
				}
				time.Sleep(time.Hour + clockSkew)
				if err := w.check(c); !errors.Is(err, ErrUnknown) || !strings.HasSuffix(err.Error(), tt.detail) {
					t.Errorf("after %d hours: err = %v, want %s", tt.hours, err, tt.detail)
				}
			})
		})
	}
}

// A certificate that was reported as revoked stays so when the servers can't be reached
// anymore, long after the answer expired and even with AllowUnknown, and when an answer from
// before the revocation is replayed. A newer answer counts, though.
func TestRevokedStaysRevoked(t *testing.T) {
	for _, source := range []string{"OCSP", "CRL", "OneCRL"} {
		t.Run(source, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newWorld(t)
				c := &Checker{AllowUnknown: true, Client: fakeClient(w.answer)}
				w.revoked[source] = true
				if err := w.check(c); !errors.Is(err, ErrRevoked) {
					t.Fatalf("err = %v", err)
				}
				w.revoked[source] = false
				time.Sleep(maxAge)
				w.age = maxAge + time.Minute
				if err := w.check(c); !errors.Is(err, ErrRevoked) {
					t.Errorf("with an answer from before: err = %v", err)
				}
				w.down["OCSP"], w.down["CRL"], w.down["OneCRL"] = true, true, true
				for day := 1; day <= 7; day++ {
					time.Sleep(24 * time.Hour)
					if err := w.check(c); !errors.Is(err, ErrRevoked) {
						t.Fatalf("%d days later: err = %v", day, err)
					}
				}
				clear(w.down)
				w.age = 0
				time.Sleep(retryAfter)
				if err := w.check(c); err != nil {
					t.Errorf("with a newer answer: err = %v", err)
				}
			})
		})
	}
}

// What's from a certificate or a server is escaped in results and errors, as it could hold
// escape sequences for a terminal
func TestPrintableResults(t *testing.T) {
	for _, tt := range []struct {
		cert *x509.Certificate
		want string
	}{
		{&x509.Certificate{Subject: pkix.Name{CommonName: "example.com"}, DNSNames: []string{"www.example.com"}}, "example.com (OCSP: good)"},
		{&x509.Certificate{DNSNames: []string{"example.com", "www.example.com"}}, "example.com, www.example.com (OCSP: good)"},
		{&x509.Certificate{SerialNumber: big.NewInt(0xabc)}, "serial number abc (OCSP: good)"},
		{&x509.Certificate{Subject: pkix.Name{CommonName: "a \"quoted\"\\ \x1b[2J\r\n\u00e9\u202e\xff\x7f"}}, `a "quoted"\ \x1b[2J\r\n\u00e9\u202e\ufffd\x7f (OCSP: good)`},
	} {
		if got := (Result{Certificate: tt.cert, Detail: "OCSP: good"}).String(); got != tt.want {
			t.Errorf("%s, want %s", got, tt.want)
		}
	}

	ca := newCA(t, nil, "Test CA", nil, nil)
	leaf := newLeaf(t, &ca, "server\x1b[2J", []string{"http://ca.example/"}, nil)
	checker := &Checker{Client: fakeClient(func(*http.Request) (*http.Response, error) { return nil, errors.New("down\x1b[2J") })}
	results, err := checker.Check(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf.cert, ca.cert}}})
	if len(results) != 1 || err == nil || printable(err.Error()) != err.Error() || printable(results[0].Detail) != results[0].Detail ||
		!strings.Contains(err.Error(), `server\x1b[2J (OCSP: Post "http://ca.example/": down\x1b[2J;`) {
		t.Errorf("%q, err = %q", results, err)
	}
}

func TestStatusString(t *testing.T) {
	for status, want := range map[Status]string{Unknown: "unknown", Good: "good", Revoked: "revoked", 9: "unknown"} {
		if got := status.String(); got != want {
			t.Errorf("%d: %s, want %s", status, got, want)
		}
	}
}
