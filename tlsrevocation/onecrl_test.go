package tlsrevocation

import (
	"errors"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// serialBytes is the serial's DER content: its value, with a leading zero when the top bit
// would otherwise make it negative, as OneCRL and the certificate encode it
func TestSerialBytes(t *testing.T) {
	for _, tt := range []struct {
		serial *big.Int
		want   []byte
	}{
		{big.NewInt(0), []byte{0x00}},
		{big.NewInt(0x7f), []byte{0x7f}},
		{big.NewInt(0x80), []byte{0x00, 0x80}}, // a leading zero keeps it positive
		{big.NewInt(0xff), []byte{0x00, 0xff}},
		{big.NewInt(0x1234), []byte{0x12, 0x34}},
	} {
		if got := serialBytes(tt.serial); !slices.Equal(got, tt.want) {
			t.Errorf("serialBytes(%#x) = %#x, want %#x", tt.serial, got, tt.want)
		}
	}
}

// parseOneCRL reads the records that name both the fields a lookup needs, by serial or by
// key, and skips the rest and the deleted ones; what the signature has to sign is the
// canonical JSON of the records, by id, and the timestamp. Invalid JSON is an error, and so
// is a timestamp that isn't one.
func TestParseOneCRL(t *testing.T) {
	list, err := parseOneCRL([]byte(`{"metadata": {"signature": {"x5u": "https://cdn.example/chain", "mode": "p384ecdsa", "signature": "c2ln"}},
		"timestamp": 1700000000000,
		"changes": [
			{"id": "b", "subject": "c3Vi", "pubKeyHash": "aGFzaA==", "last_modified": 1700000000000},
			{"id": "a", "issuerName": "aXNz", "serialNumber": "AQ==", "enabled": true, "details": {"why": "caf\u00e9\n"}},
			{"id": "d", "issuerName": "only-an-issuer", "subject": 1, "pubKeyHash": "aGFzaA=="},
			{"id": "c", "deleted": true, "subject": "ZGVs", "pubKeyHash": "aGFzaA=="}
		]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := list.bySerial["aXNz\x00AQ=="]; !ok || len(list.bySerial) != 1 {
		t.Errorf("bySerial = %v", list.bySerial)
	}
	if _, ok := list.byKey["c3Vi\x00aGFzaA=="]; !ok || len(list.byKey) != 1 {
		t.Errorf("byKey = %v", list.byKey)
	}
	want := `{"data":[{"details":{"why":"caf\u00e9\n"},"enabled":true,"id":"a","issuerName":"aXNz","serialNumber":"AQ=="},` +
		`{"id":"b","last_modified":1700000000000,"pubKeyHash":"aGFzaA==","subject":"c3Vi"},` +
		`{"id":"d","issuerName":"only-an-issuer","pubKeyHash":"aGFzaA==","subject":1}],"last_modified":"1700000000000"}`
	if string(list.signed) != want {
		t.Errorf("signed %s\nwant   %s", list.signed, want)
	}
	if sig := (contentSignature{X5U: "https://cdn.example/chain", Mode: "p384ecdsa", Signature: "c2ln"}); list.signature != sig {
		t.Errorf("signature = %+v", list.signature)
	}
	if want := time.Date(2023, 11, 14, 22, 13, 20, 0, time.UTC); !list.issued.Equal(want) {
		t.Errorf("issued %v, want %v", list.issued, want)
	}
	for body, want := range map[string]string{
		"not json":                           "invalid JSON",
		`{"timestamp": 1, "changes": [1]}`:   "invalid JSON",
		`{"timestamp": 1, "changes": []} {}`: "invalid JSON",
		`{"changes": []}`:                    "invalid timestamp",
		`{"timestamp": 1.5, "changes": []}`:  "invalid timestamp",
	} {
		if _, err := parseOneCRL([]byte(body)); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: err = %v, want %s", body, err, want)
		}
	}
}

// OneCRL distrusts a certificate it names by issuer and serial, or by subject and public key
// hash, and no other
func TestOneCRLDistrusts(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	cert, other := newLeaf(t, &ca, "server", nil, nil), newLeaf(t, &ca, "other", nil, nil)
	bySerial := must(parseOneCRL(oneCRLJSON(oneCRLBySerial(cert.cert))))
	byKey := must(parseOneCRL(oneCRLJSON(oneCRLByKey(cert.cert))))
	empty := must(parseOneCRL(oneCRLJSON()))
	if !bySerial.distrusts(cert.cert) || bySerial.distrusts(other.cert) {
		t.Error("by serial")
	}
	if !byKey.distrusts(cert.cert) || byKey.distrusts(other.cert) {
		t.Error("by key")
	}
	if empty.distrusts(cert.cert) {
		t.Error("an empty list distrusts a certificate")
	}
}

// checkOneCRL fetches the list once and reports a certificate it names as revoked, one it
// doesn't as good (checked, not vouched for), and a list it can't fetch or parse as unknown
func TestCheckOneCRL(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	cert := newLeaf(t, &ca, "server", nil, nil)
	listed := oneCRLBySerial(cert.cert)
	tests := []struct {
		name      string
		body      string
		status    int
		offline   bool
		chainDown bool // the signer's certificate chain answers HTTP 404
		want      Status
		detail    string // the start of it
	}{
		{"not distrusted", string(oneCRLJSON()), http.StatusOK, false, false, Good, "not distrusted"},
		{"distrusted", string(oneCRLJSON(listed)), http.StatusOK, false, false, Revoked, "distrusted"},
		{"invalid JSON", "garbage", http.StatusOK, false, false, Unknown, "invalid JSON"},
		{"server down", "", http.StatusInternalServerError, false, false, Unknown, "not fetched:"},
		{"offline", "", 0, true, false, Unknown, "not fetched:"},
		{"signed with another key", string(forgedContentSigner.changeset(listed)), http.StatusOK, false, false, Unknown,
			"signature not verified: the signature doesn't match"},
		{"with a record added", strings.Replace(string(oneCRLJSON()), `"changes":[]`,
			`"changes":[{"id":"x","issuerName":"`+listed.IssuerName+`","serialNumber":"`+listed.SerialNumber+`"}]`, 1), http.StatusOK, false, false, Unknown,
			"signature not verified: the signature doesn't match"},
		{"with a record removed", strings.Replace(string(oneCRLJSON(listed)), `"changes":[{`, `"changes":[],"removed":[{`, 1), http.StatusOK, false, false, Unknown,
			"signature not verified: the signature doesn't match"},
		{"without the signer's certificate chain", string(oneCRLJSON()), http.StatusOK, false, true, Unknown,
			"signature not verified: " + contentChainURL + ": HTTP 404"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checker := &Checker{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
				switch {
				case tt.offline:
					return nil, errors.New("offline")
				case r.URL.String() == contentChainURL && tt.chainDown:
					return httpResponse(r, http.StatusNotFound, ""), nil
				case r.URL.String() == contentChainURL:
					return oneCRLResponse(r, nil), nil
				}
				return httpResponse(r, tt.status, tt.body), nil
			})}
			if r := checker.checkOneCRL(maxAge, cert.cert); r.status != tt.want || !strings.HasPrefix(r.detail, tt.detail) {
				t.Errorf("%+v, want %v %q", r, tt.want, tt.detail)
			}
		})
	}
}

// must panics with an error, rather than going on without the value
func TestMust(t *testing.T) {
	want := errors.New("failed")
	defer func() {
		if got := recover(); got != want {
			t.Errorf("recovered %v, want %v", got, want)
		}
	}()
	must(0, want)
}
