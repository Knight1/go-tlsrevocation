package tlsrevocation

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"slices"
	"strings"
	"time"
)

// crlKey is a CRL's URL and the SHA-256 of the certificate of the CA that signs it
type crlKey struct {
	url    string
	issuer [sha256.Size]byte
}

// crl is a CA's list of the certificates it revoked. Keeping only what's looked up takes
// much less memory than the x509.RevocationList, of which some have 100,000s of entries.
type crl struct {
	url     string
	revoked map[string]time.Time // when each was revoked, by serial number in hexadecimal
	// Whether it covers certificates of servers and clients, and those of CAs
	leaves, cas bool
}

// checkCRL looks cert up in the CRLs it names (LDAP ones aside), which issuer signs
func (c *Checker) checkCRL(patience time.Duration, cert, issuer *x509.Certificate) finding {
	f := finding{detail: "no CRL"}
	for _, url := range cert.CRLDistributionPoints {
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			continue
		}
		list, err := c.crls.get(crlKey{url, sha256.Sum256(issuer.Raw)}, patience, func() (answer[*crl], error) {
			der, err := c.fetch(url, nil)
			if err != nil {
				return answer[*crl]{}, err
			}
			return parseCRL(der, url, issuer)
		})
		if f = list.find(cert).unless(err); f.status != Unknown {
			return f
		}
	}
	return f
}

// parseCRL parses the CRL der, which was fetched from url: if issuer signed it, and it's
// current
func parseCRL(der []byte, url string, issuer *x509.Certificate) (answer[*crl], error) {
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return answer[*crl]{}, fmt.Errorf("invalid CRL from %s: %w", url, err)
	}
	if err := list.CheckSignatureFrom(issuer); err != nil {
		return answer[*crl]{}, fmt.Errorf("%s isn't signed by the issuer: %w", url, err)
	}
	if !current(list.ThisUpdate, list.NextUpdate, time.Now()) {
		return answer[*crl]{}, fmt.Errorf("%s isn't current", url)
	}
	l := &crl{url: url, revoked: make(map[string]time.Time, len(list.RevokedCertificateEntries))}
	l.leaves, l.cas = scope(list, url)
	for _, e := range list.RevokedCertificateEntries {
		l.revoked[e.SerialNumber.Text(16)] = e.RevocationTime
	}
	return answer[*crl]{l, list.ThisUpdate, list.NextUpdate.Add(clockSkew)}, nil
}

// find is what l says about cert: nothing, if it's nil
func (l *crl) find(cert *x509.Certificate) finding {
	if l == nil {
		return finding{}
	}
	if cert.IsCA && !l.cas || !cert.IsCA && !l.leaves {
		return finding{detail: l.url + " doesn't cover the certificate"}
	}
	if at, ok := l.revoked[cert.SerialNumber.Text(16)]; ok {
		return finding{Revoked, "revoked on " + at.Format(time.DateOnly)}
	}
	return finding{Good, "good"}
}

// oidIssuingDistributionPoint is the CRL extension that says which certificates the CRL
// covers: when the CA splits its revoked certificates over several CRLs, for example
var oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}

// issuingDistributionPoint is that extension (RFC 5280, 5.2.5)
type issuingDistributionPoint struct {
	DistributionPoint          asn1.RawValue  `asn1:"optional,tag:0"` // a DistributionPointName
	OnlyContainsUserCerts      bool           `asn1:"optional,tag:1"`
	OnlyContainsCACerts        bool           `asn1:"optional,tag:2"`
	OnlySomeReasons            asn1.BitString `asn1:"optional,tag:3"`
	IndirectCRL                bool           `asn1:"optional,tag:4"`
	OnlyContainsAttributeCerts bool           `asn1:"optional,tag:5"`
}

// scope is which of the issuer's certificates list, fetched from url, covers: those of
// servers and clients, and those of CAs. It covers neither if it has a critical extension
// this package doesn't know, or it's for another URL, some revocation reasons, or other
// issuers. Without that, the CRL of other certificates could vouch for one it doesn't cover.
func scope(list *x509.RevocationList, url string) (leaves, cas bool) {
	for _, e := range list.RevokedCertificateEntries {
		if slices.ContainsFunc(e.Extensions, func(ext pkix.Extension) bool { return ext.Critical }) {
			return false, false
		}
	}
	leaves, cas = true, true
	for _, ext := range list.Extensions {
		switch {
		case ext.Id.Equal(oidIssuingDistributionPoint):
			var idp issuingDistributionPoint
			if rest, err := asn1.Unmarshal(ext.Value, &idp); err != nil || len(rest) > 0 {
				return false, false
			}
			if idp.OnlySomeReasons.BitLength > 0 || idp.IndirectCRL || idp.OnlyContainsAttributeCerts ||
				len(idp.DistributionPoint.FullBytes) > 0 && !slices.Contains(distributionPointURLs(idp.DistributionPoint.Bytes), url) {
				return false, false
			}
			leaves, cas = leaves && !idp.OnlyContainsCACerts, cas && !idp.OnlyContainsUserCerts
		case ext.Critical:
			return false, false
		}
	}
	return leaves, cas
}

// distributionPointURLs returns the URLs of a DistributionPointName: those of its fullName
func distributionPointURLs(der []byte) []string {
	var fullName asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &fullName); err != nil || len(rest) > 0 || fullName.Class != asn1.ClassContextSpecific || fullName.Tag != 0 {
		return nil
	}
	var urls []string
	for names := fullName.Bytes; len(names) > 0; {
		var name asn1.RawValue
		var err error
		if names, err = asn1.Unmarshal(names, &name); err != nil {
			return nil
		}
		if name.Class == asn1.ClassContextSpecific && name.Tag == 6 { // uniformResourceIdentifier
			urls = append(urls, string(name.Bytes))
		}
	}
	return urls
}
