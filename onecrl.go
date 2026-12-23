package tlsrevocation

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"time"
)

const (
	// oneCRLURL is Mozilla's OneCRL, the certificates and keys Firefox distrusts, which
	// Firefox Remote Settings serves as JSON, with its content signature: the records, the
	// timestamp and the signature in one response, so they can't be from different versions
	// of the list. (_expected is the timestamp the client expects; any one will do, as a CDN
	// cache key.)
	oneCRLURL = "https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/changeset?_expected=0"
	// oneCRLMaxAge is how long OneCRL is used if it can't be fetched again. It doesn't say
	// itself when it expires.
	oneCRLMaxAge = 24 * time.Hour
)

// oneCRL is Mozilla's OneCRL, as two sets to look a certificate up in. It never vouches for
// a certificate, only distrusts one.
type oneCRL struct {
	bySerial  map[string]struct{} // base64(issuer DN) + NUL + base64(serial): a specific certificate
	byKey     map[string]struct{} // base64(subject DN) + NUL + base64(SHA-256 of the SPKI): a key
	issued    time.Time           // when the list last changed
	signed    []byte              // what signature has to sign for the list to be Mozilla's
	signature contentSignature
}

// checkOneCRL looks cert up in Mozilla's OneCRL. "Not distrusted" is good only in that the
// list was checked: checkWithin doesn't take it as a confirmation.
func (c *Checker) checkOneCRL(patience time.Duration, cert *x509.Certificate) finding {
	list, err := c.oneCRL.get(patience, c.fetchOneCRL)
	return list.find(cert).unless(err)
}

// fetchOneCRL fetches Mozilla's OneCRL. One whose signature doesn't check out is an error,
// as it may not be Mozilla's.
func (c *Checker) fetchOneCRL() (answer[*oneCRL], error) {
	body, err := c.fetch(oneCRLURL, nil)
	if err != nil {
		return answer[*oneCRL]{}, fmt.Errorf("not fetched: %w", err)
	}
	list, err := parseOneCRL(body)
	if err != nil {
		return answer[*oneCRL]{}, err
	}
	if err := c.verifyContentSignature(list.signed, list.signature); err != nil {
		return answer[*oneCRL]{}, fmt.Errorf("signature not verified: %w", err)
	}
	// Without its monotonic clock (Round), the time goes on while the computer sleeps
	return answer[*oneCRL]{list, list.issued, time.Now().Round(0).Add(oneCRLMaxAge)}, nil
}

// parseOneCRL parses the changeset Firefox Remote Settings serves: {"metadata": {"signature":
// {...}}, "timestamp": N, "changes": [record, ...]}. A record names a certificate by its
// "issuerName" and "serialNumber", or a key by its "subject" and "pubKeyHash" (the hash of
// its public key info). The records are read from what the signature signs, the canonical
// JSON of {"data": the records but deleted ones, by "id", "last_modified": "N"}, so nothing
// the signature doesn't cover can distrust a certificate, or keep one from being distrusted.
func parseOneCRL(body []byte) (*oneCRL, error) {
	var doc struct {
		Metadata struct {
			Signature contentSignature `json:"signature"`
		} `json:"metadata"`
		Timestamp json.Number      `json:"timestamp"`
		Changes   []map[string]any `json:"changes"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("invalid JSON: more after the changeset")
	}
	timestamp, err := doc.Timestamp.Int64()
	if err != nil {
		return nil, fmt.Errorf("invalid timestamp: %w", err)
	}
	records := slices.DeleteFunc(doc.Changes, func(rec map[string]any) bool { return rec["deleted"] == true })
	slices.SortStableFunc(records, func(a, b map[string]any) int { return strings.Compare(text(a["id"]), text(b["id"])) })
	data := make([]any, len(records))
	list := &oneCRL{bySerial: make(map[string]struct{}), byKey: make(map[string]struct{}), issued: time.UnixMilli(timestamp), signature: doc.Metadata.Signature}
	for i, rec := range records {
		data[i] = rec
		if issuer, serial := text(rec["issuerName"]), text(rec["serialNumber"]); issuer != "" && serial != "" {
			list.bySerial[issuer+"\x00"+serial] = struct{}{}
		}
		if subject, hash := text(rec["subject"]), text(rec["pubKeyHash"]); subject != "" && hash != "" {
			list.byKey[subject+"\x00"+hash] = struct{}{}
		}
	}
	list.signed = canonicalJSON(map[string]any{"data": data, "last_modified": doc.Timestamp.String()})
	return list, nil
}

// text is v if it's a string, or else ""
func text(v any) string {
	s, _ := v.(string)
	return s
}

// find is what l says about cert: nothing, if it's nil
func (l *oneCRL) find(cert *x509.Certificate) finding {
	if l == nil {
		return finding{}
	}
	if l.distrusts(cert) {
		return finding{Revoked, "distrusted"}
	}
	return finding{Good, "not distrusted"}
}

// distrusts reports whether OneCRL names cert: by its issuer and serial, or by its subject
// and the hash of its public key info, which distrusts the key whatever certificate holds it
func (l *oneCRL) distrusts(cert *x509.Certificate) bool {
	issuer := base64.StdEncoding.EncodeToString(cert.RawIssuer)
	if _, ok := l.bySerial[issuer+"\x00"+base64.StdEncoding.EncodeToString(serialBytes(cert.SerialNumber))]; ok {
		return true
	}
	subject := base64.StdEncoding.EncodeToString(cert.RawSubject)
	hash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	_, ok := l.byKey[subject+"\x00"+base64.StdEncoding.EncodeToString(hash[:])]
	return ok
}

// serialBytes is the DER content octets of serial, the way OneCRL (and the certificate it
// came from) encodes a serial number: the INTEGER's value, with a leading zero byte when its
// top bit would otherwise make it negative. Marshaling a big.Int as ASN.1 can't fail here.
func serialBytes(serial *big.Int) []byte {
	var raw asn1.RawValue
	must(asn1.Unmarshal(must(asn1.Marshal(serial)), &raw))
	return raw.Bytes
}

// must returns v, and panics if err isn't nil: for calls that can't fail with the arguments
// this package gives them
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
