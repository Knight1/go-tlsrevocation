package tlsrevocation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// zeros reads as many zero bytes as asked for
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// A response too big, unreadable or not there is an error, and so is a URL that isn't one
func TestFetch(t *testing.T) {
	checker := &Checker{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "big.example":
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(zeros{}), Request: r}, nil
		case "broken.example":
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(broken{}), Request: r}, nil
		case "missing.example":
			return httpResponse(r, http.StatusNotFound, ""), nil
		}
		return nil, errors.New("offline")
	})}
	for url, want := range map[string]string{
		"http://big.example/ca.crl":     fmt.Sprintf("http://big.example/ca.crl: more than %d bytes", maxFetchSize),
		"http://broken.example/ca.crl":  "http://broken.example/ca.crl: broken",
		"http://missing.example/ca.crl": "http://missing.example/ca.crl: HTTP 404",
		"http://offline.example/ca.crl": "offline",
		"http://ca.example/\x7f":        "invalid control character in URL",
	} {
		if _, err := checker.fetch(url, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", url, err, want)
		}
	}
}

// A server that doesn't answer is given up on after 10 seconds, whatever the client's own
// timeout is
func TestFetchTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		checker := &Checker{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		})}
		start := time.Now()
		if _, err := checker.fetch("http://slow.example/", nil); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != fetchTimeout {
			t.Errorf("err = %v after %v", err, time.Since(start))
		}
	})
}

// Without a Client, a Checker fetches with one of the package's own, over its own transport:
// http.DefaultTransport may be one that checks revocation itself, which the checks would
// wait for
func TestDefaultClient(t *testing.T) {
	if transport, ok := realDefaultClient.Transport.(*http.Transport); !ok || transport.Proxy == nil {
		t.Errorf("the default client's transport is %+v", realDefaultClient.Transport)
	}
	s := newRevocationServers(t)
	oldTransport, oldClient := http.DefaultTransport, defaultClient
	t.Cleanup(func() { http.DefaultTransport, defaultClient = oldTransport, oldClient })
	defaultClient, s.checker.Client = s.checker.Client, nil
	http.DefaultTransport = s.checker.Transport(s.base)
	if _, err := s.get(http.DefaultClient, hosts[0]); err != nil || s.fetched()["/onecrl"] != 1 {
		t.Errorf("err = %v, fetched %v", err, s.fetched())
	}
}
