package tlsrevocation

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// realDefaultClient is the defaultClient that TestMain replaces
var realDefaultClient = defaultClient

// TestMain makes sure the tests never reach the network: a request fails unless the test
// answers it (newRevocationServers, fakeClient)
func TestMain(m *testing.M) {
	offline := fakeClient(func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("the test tried to reach %s", r.URL.Host)
	})
	http.DefaultTransport, defaultClient = offline.Transport, offline
	contentSignatureRoots = testContentSigner.pool() // OneCRL is signed by the tests' own content signer
	os.Exit(m.Run())
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// fakeClient is a client whose requests f answers
func fakeClient(f roundTripFunc) *http.Client {
	return &http.Client{Transport: f}
}

func httpResponse(r *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

// broken fails to read
type broken struct{}

func (broken) Read([]byte) (int, error) { return 0, errors.New("broken") }

// hosts are the servers the tests connect to
var hosts = []string{"api.example", "bikeapi.example", "vehicleregistry.example"}

// pkiCert is a certificate of a test PKI, with its key
type pkiCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var pkiSerial atomic.Int64

// issue issues a certificate from template, signed by issuer, or else self-signed. Without
// NotAfter, it's valid for the hour before and after now.
func issue(t testing.TB, issuer *pkiCert, template *x509.Certificate) pkiCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = big.NewInt(pkiSerial.Add(1))
	if template.NotAfter.IsZero() {
		template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	}
	parent, signer := template, key
	if issuer != nil {
		parent, signer = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pkiCert{cert, key}
}

// newCA issues a CA certificate, whose own revocation OCSP and the CRL at the URLs tell
func newCA(t testing.TB, issuer *pkiCert, name string, ocspURLs, crlURLs []string) pkiCert {
	return issue(t, issuer, &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, OCSPServer: ocspURLs, CRLDistributionPoints: crlURLs})
}

// newLeaf issues a server certificate for host
func newLeaf(t testing.TB, issuer *pkiCert, host string, ocspURLs, crlURLs []string) pkiCert {
	return issue(t, issuer, &x509.Certificate{Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, OCSPServer: ocspURLs, CRLDistributionPoints: crlURLs})
}

// ocspAnswer is issuer's OCSP response from template, signed by issuer, or by responder
// along with its certificate. Without ThisUpdate, it's valid from a minute ago for an hour.
func ocspAnswer(issuer pkiCert, responder *pkiCert, template ocsp.Response) []byte {
	signer := issuer
	if responder != nil {
		signer, template.Certificate = *responder, responder.cert
	}
	if template.ThisUpdate.IsZero() {
		template.ThisUpdate, template.NextUpdate = time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	}
	return must(ocsp.CreateResponse(issuer.cert, signer.cert, template, signer.key))
}

// crlOf is a CRL from template, signed by issuer. Without ThisUpdate, it's valid from a
// minute ago for an hour.
func crlOf(issuer pkiCert, template x509.RevocationList) []byte {
	template.Number = big.NewInt(1)
	if template.ThisUpdate.IsZero() {
		template.ThisUpdate, template.NextUpdate = time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	}
	return must(x509.CreateRevocationList(rand.Reader, &template, issuer.cert, issuer.key))
}

// revocationServers is a test PKI, a root CA and an intermediate one, with the servers the
// tests connect to: one TLS server for all the hosts, with a certificate from the
// intermediate CA for each, and another server for the CAs' OCSP responders and CRLs, and
// for OneCRL. Until the test says otherwise, nothing is revoked.
type revocationServers struct {
	root, intermediate pkiCert
	leaves             map[string]pkiCert // by host
	api, ca            *httptest.Server

	base    *http.Transport // reaches both servers, and only them
	checker *Checker        // fetches over base
	client  *http.Client    // over checker's Transport of base

	mu                      sync.Mutex     // for the test to change what the servers do
	ocspRevoked, crlRevoked []*big.Int     // the serial numbers OCSP and the CRLs report revoked
	ocspDown, crlDown       bool           // they answer HTTP 500
	oneCRLDown              bool           // OneCRL answers HTTP 500
	oneCRLForged            bool           // OneCRL is signed by a key that isn't Mozilla's
	oneCRLRecords           []oneCRLRecord // what OneCRL serves (none, so nothing distrusted, by default)
	staple                  func() []byte  // what the TLS server staples, if anything
	fetches                 map[string]int // requests to the CA, by path

	connections, requests atomic.Int32 // to hosts
}

func newRevocationServers(t *testing.T) *revocationServers {
	t.Helper()
	s := &revocationServers{leaves: make(map[string]pkiCert), fetches: make(map[string]int)}
	s.ca = httptest.NewServer(http.HandlerFunc(s.serveCA))
	t.Cleanup(s.ca.Close)
	s.root = newCA(t, nil, "Test Root CA", nil, nil)
	s.intermediate = newCA(t, &s.root, "Test Intermediate CA", []string{s.ca.URL + "/ocsp/root"}, []string{s.ca.URL + "/crl/root.crl"})
	for _, host := range hosts {
		s.leaves[host] = newLeaf(t, &s.intermediate, host, []string{s.ca.URL + "/ocsp/intermediate"}, []string{s.ca.URL + "/crl/intermediate.crl"})
	}

	s.api = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests.Add(1)
		io.WriteString(w, `{}`)
	}))
	s.api.Config.ErrorLog = log.New(io.Discard, "", 0) // the handshakes the checks refuse
	s.api.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			s.connections.Add(1)
		}
	}
	s.api.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		leaf := s.leaves[hello.ServerName]
		cert := &tls.Certificate{Certificate: [][]byte{leaf.cert.Raw, s.intermediate.cert.Raw}, PrivateKey: leaf.key}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.staple != nil {
			cert.OCSPStaple = s.staple()
		}
		return cert, nil
	}}
	s.api.StartTLS()
	t.Cleanup(s.api.Close)

	roots := x509.NewCertPool()
	roots.AddCert(s.root.cert)
	s.base = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: s.dial}
	s.checker = &Checker{Client: fakeClient(s.fetch)}
	s.client = &http.Client{Transport: s.checker.Transport(s.base)}
	return s
}

// dial connects to the servers: hosts to the TLS server, the CA to its own
func (s *revocationServers) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	switch {
	case slices.Contains(hosts, host):
		addr = s.api.Listener.Addr().String()
	case addr != s.ca.Listener.Addr().String():
		return nil, fmt.Errorf("the test tried to reach %s", addr)
	}
	return new(net.Dialer).DialContext(ctx, network, addr)
}

// fetch answers the checks' requests over base; those to Mozilla's servers go to the CA's
func (s *revocationServers) fetch(r *http.Request) (*http.Response, error) {
	if path := map[string]string{oneCRLURL: "/onecrl", contentChainURL: "/onecrl.chain"}[r.URL.String()]; path != "" {
		r = r.Clone(r.Context())
		r.URL, r.Host = must(url.Parse(s.ca.URL+path)), ""
	}
	return s.base.RoundTrip(r)
}

// serveCA answers the OCSP requests to /ocsp/<CA>, and serves the CA's CRL at
// /crl/<CA>.crl, for the root CA or the intermediate one; and OneCRL at /onecrl, with the
// chain it's signed with at /onecrl.chain
func (s *revocationServers) serveCA(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fetches[r.URL.Path]++
	issuer := s.intermediate
	if strings.HasSuffix(r.URL.Path, "/root") || strings.HasSuffix(r.URL.Path, "/root.crl") {
		issuer = s.root
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/ocsp/") && !s.ocspDown:
		body, _ := io.ReadAll(r.Body)
		req, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		answer := ocsp.Response{Status: ocsp.Good, SerialNumber: req.SerialNumber}
		if containsSerial(s.ocspRevoked, req.SerialNumber) {
			answer.Status, answer.RevokedAt = ocsp.Revoked, time.Now().Add(-time.Hour)
		}
		w.Write(ocspAnswer(issuer, nil, answer))
	case strings.HasPrefix(r.URL.Path, "/crl/") && !s.crlDown:
		var revoked []x509.RevocationListEntry
		for _, serial := range s.crlRevoked {
			revoked = append(revoked, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: time.Now().Add(-time.Hour)})
		}
		w.Write(crlOf(issuer, x509.RevocationList{RevokedCertificateEntries: revoked}))
	case r.URL.Path == "/onecrl.chain":
		w.Write(testContentSigner.chain)
	case r.URL.Path == "/onecrl" && s.oneCRLForged:
		w.Write(forgedContentSigner.changeset(s.oneCRLRecords...))
	case r.URL.Path == "/onecrl" && !s.oneCRLDown:
		w.Write(oneCRLJSON(s.oneCRLRecords...))
	default:
		http.Error(w, "down", http.StatusInternalServerError)
	}
}

// oneCRLBySerial is a OneCRL record distrusting cert by its issuer and serial
func oneCRLBySerial(cert *x509.Certificate) oneCRLRecord {
	return oneCRLRecord{
		IssuerName:   base64.StdEncoding.EncodeToString(cert.RawIssuer),
		SerialNumber: base64.StdEncoding.EncodeToString(serialBytes(cert.SerialNumber)),
	}
}

// oneCRLByKey is a OneCRL record distrusting cert's key by its subject and public key hash
func oneCRLByKey(cert *x509.Certificate) oneCRLRecord {
	hash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return oneCRLRecord{
		Subject:    base64.StdEncoding.EncodeToString(cert.RawSubject),
		PubKeyHash: base64.StdEncoding.EncodeToString(hash[:]),
	}
}

// oneCRLRecord is one of OneCRL's entries: a certificate by its issuer and serial, or a key
// by its subject and the hash of its public key info
type oneCRLRecord struct {
	IssuerName, SerialNumber, Subject, PubKeyHash string
}

// contentChainURL is where the test's OneCRL says its signer's certificate chain is
const contentChainURL = "http://content-signature.example/onecrl.chain"

// contentSigner signs as Mozilla's content signing does, with a PKI of its own: a root, an
// intermediate CA, and a certificate for oneCRLSigner, for code signing, with key. chain is
// the PEM of the signer's and the intermediate's certificates.
type contentSigner struct {
	root  *x509.Certificate
	key   crypto.Signer
	chain []byte
}

var (
	// testContentSigner is the one the tests trust (TestMain makes its root
	// contentSignatureRoots), whose chain is at contentChainURL
	testContentSigner = newContentSigner(p384Key(), nil)
	// forgedContentSigner signs with another key, as someone who isn't Mozilla would
	forgedContentSigner = newContentSigner(p384Key(), nil)
)

func p384Key() *ecdsa.PrivateKey {
	return must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
}

// newContentSigner issues a content signing PKI, the signer's certificate for key, as change
// changes it. All of it is valid from an hour ago, for a month.
func newContentSigner(key crypto.Signer, change func(*x509.Certificate)) *contentSigner {
	now := time.Now()
	ca := func(name string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(pkiSerial.Add(1)), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour)}
	}
	sign := func(template, parent *x509.Certificate, key, parentKey crypto.Signer) *x509.Certificate {
		return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey))))
	}
	rootKey, intermediateKey := p384Key(), p384Key()
	rootTemplate := ca("Test Content Signing Root")
	root := sign(rootTemplate, rootTemplate, rootKey, rootKey)
	intermediate := sign(ca("Test Content Signing Intermediate"), root, intermediateKey, rootKey)
	template := &x509.Certificate{SerialNumber: big.NewInt(pkiSerial.Add(1)), Subject: pkix.Name{CommonName: oneCRLSigner}, DNSNames: []string{oneCRLSigner},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour)}
	if change != nil {
		change(template)
	}
	signer := sign(template, intermediate, key, intermediateKey)
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signer.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intermediate.Raw})...)
	return &contentSigner{root, key, chain}
}

// pool is a pool of s's root
func (s *contentSigner) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(s.root)
	return pool
}

// sign is the content signature of content, with s's ECDSA key: base64url of r || s, each
// as wide as the key
func (s *contentSigner) sign(content []byte) string {
	key := s.key.(*ecdsa.PrivateKey)
	hash := sha512.Sum384(append([]byte("Content-Signature:\x00"), content...))
	r, sig := must2(ecdsa.Sign(rand.Reader, key, hash[:]))
	size := (key.Curve.Params().BitSize + 7) / 8
	return base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, size)), sig.FillBytes(make([]byte, size))...))
}

// must2 is must for two results
func must2[T, U any](t T, u U, err error) (T, U) {
	if err != nil {
		panic(err)
	}
	return t, u
}

// changeset is the changeset Firefox Remote Settings serves for the records, which s signs,
// its chain at contentChainURL. The records go out in the reverse order of their ids, the
// signature signs them in order.
func (s *contentSigner) changeset(records ...oneCRLRecord) []byte {
	return s.changesetOf(time.UnixMilli(1700000000000), records...)
}

// changesetOf is changeset for a list that last changed at the time
func (s *contentSigner) changesetOf(changed time.Time, records ...oneCRLRecord) []byte {
	timestamp := strconv.FormatInt(changed.UnixMilli(), 10)
	data, changes := make([]any, len(records)), make([]any, len(records))
	for i, rec := range records {
		data[i] = map[string]any{"id": fmt.Sprintf("%03d", i), "last_modified": json.Number(timestamp),
			"issuerName": rec.IssuerName, "serialNumber": rec.SerialNumber, "subject": rec.Subject, "pubKeyHash": rec.PubKeyHash}
		changes[len(records)-1-i] = data[i]
	}
	signature := s.sign(canonicalJSON(map[string]any{"data": data, "last_modified": timestamp}))
	return must(json.Marshal(map[string]any{
		"metadata":  map[string]any{"signature": contentSignature{X5U: contentChainURL, Mode: "p384ecdsa", Signature: signature}},
		"timestamp": json.Number(timestamp),
		"changes":   changes,
	}))
}

// oneCRLJSON is the changeset Firefox Remote Settings serves for the records, signed by
// testContentSigner
func oneCRLJSON(records ...oneCRLRecord) []byte {
	return testContentSigner.changeset(records...)
}

// oneCRLResponse answers r, with body, if it's for OneCRL, or with testContentSigner's chain
// if it's for that; for anything else it's nil
func oneCRLResponse(r *http.Request, body []byte) *http.Response {
	switch r.URL.String() {
	case oneCRLURL:
		return httpResponse(r, http.StatusOK, string(body))
	case contentChainURL:
		return httpResponse(r, http.StatusOK, string(testContentSigner.chain))
	}
	return nil
}

func containsSerial(serials []*big.Int, serial *big.Int) bool {
	return slices.ContainsFunc(serials, func(s *big.Int) bool { return s.Cmp(serial) == 0 })
}

// change changes what the servers do
func (s *revocationServers) change(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// fetched returns the requests to the CA so far, by path
func (s *revocationServers) fetched() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.fetches)
}

// get requests host's root with client, and returns what the checker found out about the
// server's certificates, a line for each
func (s *revocationServers) get(client *http.Client, host string) (string, error) {
	resp, err := client.Get("https://" + host + "/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body) // so the connection is kept alive
	results, err := s.checker.Check(*resp.TLS)
	return lines(results), err
}

// lines returns the results, a line for each
func lines(results []Result) string {
	var out strings.Builder
	for _, r := range results {
		fmt.Fprintf(&out, "%s: %s\n", r, r.Status)
	}
	return out.String()
}
