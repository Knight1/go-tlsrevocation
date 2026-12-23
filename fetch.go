package tlsrevocation

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	// fetchTimeout limits each fetch of an OCSP response, a CRL, or OneCRL
	fetchTimeout = 10 * time.Second
	// maxFetchSize limits the size of an OCSP response, a CRL, or OneCRL
	maxFetchSize = 32 << 20
	// clockSkew is how far the clocks of a CA and this computer may disagree
	clockSkew = 5 * time.Minute
)

// defaultClient fetches for a Checker without a Client. Its transport is its own: a program
// may well replace http.DefaultTransport with one that checks revocation, and with that,
// the checks would wait for themselves.
var defaultClient = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, IdleConnTimeout: 90 * time.Second}}

// fetch returns the body of url's response: to a GET, or with an OCSP request, a POST
func (c *Checker) fetch(url string, ocspRequest []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	method, header := http.MethodGet, http.Header{}
	if ocspRequest != nil {
		method = http.MethodPost
		header.Set("Content-Type", "application/ocsp-request")
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(ocspRequest))
	if err != nil {
		return nil, err
	}
	req.Header = header
	resp, err := cmp.Or(c.Client, defaultClient).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if len(body) > maxFetchSize {
		return nil, fmt.Errorf("%s: more than %d bytes", url, maxFetchSize)
	}
	return body, nil
}

// current reports whether an OCSP response or CRL valid from thisUpdate to nextUpdate is
// valid now. One without nextUpdate never is: as the zero time, that's long past.
func current(thisUpdate, nextUpdate, now time.Time) bool {
	return !thisUpdate.After(now.Add(clockSkew)) && !now.After(nextUpdate.Add(clockSkew))
}
