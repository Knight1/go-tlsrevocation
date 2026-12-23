package tlsrevocation

import (
	"cmp"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// idpExtension is an issuingDistributionPoint CRL extension with distributionPoint (if not
// nil) and the fields after it, each DER
func idpExtension(distributionPoint []byte, fields ...[]byte) pkix.Extension {
	if distributionPoint != nil {
		fields = append([][]byte{must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: distributionPoint}))}, fields...)
	}
	value := must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: slices.Concat(fields...)}))
	return pkix.Extension{Id: oidIssuingDistributionPoint, Critical: true, Value: value}
}

// fullName is the DistributionPointName with the names, each DER
func fullName(names ...[]byte) []byte {
	return must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: slices.Concat(names...)}))
}

// uri is a GeneralName that's a URL
func uri(u string) []byte {
	return must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(u)}))
}

// The fields of an issuingDistributionPoint after its distributionPoint
var (
	onlyContainsUserCerts      = []byte{0x81, 0x01, 0xff}
	onlyContainsCACerts        = []byte{0x82, 0x01, 0xff}
	onlySomeReasons            = []byte{0x83, 0x02, 0x06, 0x40} // keyCompromise
	indirectCRL                = []byte{0x84, 0x01, 0xff}
	onlyContainsAttributeCerts = []byte{0x85, 0x01, 0xff}
)

// A CRL counts if the CA signed it, it's current, and it covers the certificate: it has no
// critical extension this package doesn't know, and if it's for some of the CA's
// certificates only, the certificate is one of them
func TestParseCRL(t *testing.T) {
	const crlURL = "http://ca.example/1.crl"
	root := newCA(t, nil, "Test Root CA", nil, nil)
	ca := newCA(t, &root, "Test CA", nil, nil)
	cert := newLeaf(t, &ca, "server", nil, nil)
	anHourAgo := time.Now().Add(-time.Hour)
	unknownOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	extensions := func(extensions ...pkix.Extension) x509.RevocationList {
		return x509.RevocationList{ExtraExtensions: extensions}
	}

	tests := []struct {
		name   string
		issuer pkiCert // signs the CRL: ca, unless set
		crl    x509.RevocationList
		of     *pkiCert // the certificate looked up: cert, unless set
		status Status
		detail string // the start of it
	}{
		{"good", pkiCert{}, x509.RevocationList{}, nil, Good, "good"},
		{"revoked", pkiCert{}, x509.RevocationList{RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(1), RevocationTime: anHourAgo}, {SerialNumber: cert.cert.SerialNumber, RevocationTime: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)},
		}}, nil, Revoked, "revoked on 2026-01-02"},
		{"from another CA", root, x509.RevocationList{}, nil, Unknown, crlURL + " isn't signed by the issuer"},
		{"expired", pkiCert{}, x509.RevocationList{ThisUpdate: anHourAgo.Add(-time.Hour), NextUpdate: anHourAgo}, nil, Unknown, crlURL + " isn't current"},
		{"for this URL", pkiCert{}, extensions(idpExtension(fullName(uri(crlURL)))), nil, Good, "good"},
		{"for this URL among others", pkiCert{}, extensions(idpExtension(fullName(uri("http://ca.example/0.crl"),
			must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("ca.example")})), uri(crlURL)))), nil, Good, "good"},
		{"for another URL, as part of the CA's CRL", pkiCert{}, extensions(idpExtension(fullName(uri("http://ca.example/2.crl")))), nil, Unknown, crlURL + " doesn't cover"},
		{"for a name relative to the CA", pkiCert{}, extensions(idpExtension(must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true})))), nil, Unknown, crlURL + " doesn't cover"},
		{"for a URL that isn't one", pkiCert{}, extensions(idpExtension(fullName([]byte{0x86, 0x05, 'x'}))), nil, Unknown, crlURL + " doesn't cover"},
		{"for a malformed distribution point", pkiCert{}, extensions(idpExtension([]byte{0xa0})), nil, Unknown, crlURL + " doesn't cover"},
		{"with a malformed issuingDistributionPoint", pkiCert{}, extensions(pkix.Extension{Id: oidIssuingDistributionPoint, Critical: true, Value: []byte{0x30}}), nil, Unknown, crlURL + " doesn't cover"},
		{"for servers' certificates", pkiCert{}, extensions(idpExtension(nil, onlyContainsUserCerts)), nil, Good, "good"},
		{"for servers' certificates, of a CA", pkiCert{}, extensions(idpExtension(nil, onlyContainsUserCerts)), &ca, Unknown, crlURL + " doesn't cover"},
		{"for CAs' certificates", pkiCert{}, extensions(idpExtension(nil, onlyContainsCACerts)), nil, Unknown, crlURL + " doesn't cover"},
		{"for CAs' certificates, of a CA", pkiCert{}, extensions(idpExtension(nil, onlyContainsCACerts)), &ca, Good, "good"},
		{"for some reasons", pkiCert{}, extensions(idpExtension(nil, onlySomeReasons)), nil, Unknown, crlURL + " doesn't cover"},
		{"for other CAs' certificates too", pkiCert{}, extensions(idpExtension(nil, indirectCRL)), nil, Unknown, crlURL + " doesn't cover"},
		{"for attribute certificates", pkiCert{}, extensions(idpExtension(nil, onlyContainsAttributeCerts)), nil, Unknown, crlURL + " doesn't cover"},
		{"with an unknown critical extension", pkiCert{}, extensions(pkix.Extension{Id: unknownOID, Critical: true, Value: []byte{0x05, 0x00}}), nil, Unknown, crlURL + " doesn't cover"},
		{"with an unknown extension", pkiCert{}, extensions(pkix.Extension{Id: unknownOID, Value: []byte{0x05, 0x00}}), nil, Good, "good"},
		{"with an entry's unknown critical extension", pkiCert{}, x509.RevocationList{RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(1), RevocationTime: anHourAgo, ExtraExtensions: []pkix.Extension{{Id: unknownOID, Critical: true, Value: []byte{0x05, 0x00}}}},
		}}, nil, Unknown, crlURL + " doesn't cover"},
	}
	for _, tt := range tests {
		issuer, of := cmp.Or(tt.issuer, ca), cmp.Or(tt.of, &cert)
		a, err := parseCRL(crlOf(issuer, tt.crl), crlURL, ca.cert)
		if f := a.value.find(of.cert).unless(err); f.status != tt.status || !strings.HasPrefix(f.detail, tt.detail) {
			t.Errorf("%s: %+v, want %v %q", tt.name, f, tt.status, tt.detail)
		}
		if err == nil && (time.Since(a.issued) > 2*time.Minute || time.Until(a.expires) < time.Hour) {
			t.Errorf("%s: issued %v, expires %v", tt.name, a.issued, a.expires)
		}
	}
}

// The CRLs are looked up in turn until one counts, each fetched once
func TestCheckCRL(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	var mu sync.Mutex
	fetched := make(map[string]int)
	checker := &Checker{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		fetched[r.URL.String()]++
		mu.Unlock()
		switch r.URL.Host {
		case "good.example":
			return httpResponse(r, http.StatusOK, string(crlOf(ca, x509.RevocationList{}))), nil
		case "expired.example":
			return httpResponse(r, http.StatusOK, string(crlOf(ca, x509.RevocationList{ThisUpdate: time.Now().Add(-2 * time.Hour), NextUpdate: time.Now().Add(-time.Hour)}))), nil
		case "garbage.example":
			return httpResponse(r, http.StatusOK, "garbage"), nil
		}
		return httpResponse(r, http.StatusNotFound, ""), nil
	})}
	tests := []struct {
		name   string
		crls   []string
		status Status
		detail string // the start of it
	}{
		{"no CRL", nil, Unknown, "no CRL"},
		{"in LDAP only", []string{"ldap://ldap.example/cn=Test%20CA?certificateRevocationList"}, Unknown, "no CRL"},
		{"missing", []string{"http://missing.example/ca.crl"}, Unknown, "http://missing.example/ca.crl: HTTP 404"},
		{"not a CRL", []string{"http://garbage.example/ca.crl"}, Unknown, "invalid CRL from http://garbage.example/ca.crl"},
		{"expired, then one", []string{"http://expired.example/ca.crl", "https://good.example/ca.crl"}, Good, "good"},
		{"missing, then one", []string{"http://missing.example/ca.crl", "https://good.example/ca.crl"}, Good, "good"},
	}
	for _, tt := range tests {
		cert := newLeaf(t, &ca, "server", nil, tt.crls)
		if r := checker.checkCRL(maxAge, cert.cert, ca.cert); r.status != tt.status || !strings.HasPrefix(r.detail, tt.detail) {
			t.Errorf("%s: %+v, want %v %q", tt.name, r, tt.status, tt.detail)
		}
	}
	if n := fetched["https://good.example/ca.crl"]; n != 1 {
		t.Errorf("a CRL fetched %d times, want once", n)
	}
}

// A CRL only counts for the certificates of the CA that signed it, even if those of another
// name it too, and whichever is looked up first
func TestCRLOfAnotherCA(t *testing.T) {
	ca, other := newCA(t, nil, "Test CA", nil, nil), newCA(t, nil, "Another CA", nil, nil)
	crls := []string{"http://ca.example/ca.crl"}
	cert, foreign := newLeaf(t, &ca, "server", nil, crls), newLeaf(t, &other, "server", nil, crls)
	for _, order := range [][]pkiCert{{cert, foreign}, {foreign, cert}} {
		checker := &Checker{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
			return httpResponse(r, http.StatusOK, string(crlOf(ca, x509.RevocationList{}))), nil
		})}
		for i, leaf := range order {
			issuer, want := ca, Good
			if leaf == foreign {
				issuer, want = other, Unknown
			}
			if f := checker.checkCRL(maxAge, leaf.cert, issuer.cert); f.status != want {
				t.Errorf("%s's, looked up as number %d: %+v, want %v", issuer.cert.Subject.CommonName, i+1, f, want)
			}
		}
	}
}
