package tlsrevocation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Transport returns a copy with the checks, and leaves base as it is. A limit for the TLS
// handshake gets longer, as the checks are part of it; without a limit, there's still none.
func TestTransport(t *testing.T) {
	base := &http.Transport{TLSClientConfig: new(tls.Config), TLSHandshakeTimeout: time.Second}
	copied := new(Checker).Transport(base)
	if copied == base || copied.TLSClientConfig.VerifyConnection == nil || base.TLSClientConfig.VerifyConnection != nil ||
		copied.TLSHandshakeTimeout != time.Second+2*fetchTimeout || base.TLSHandshakeTimeout != time.Second {
		t.Errorf("copy %+v\nof %+v", copied, base)
	}
	if limit := new(Checker).Transport(&http.Transport{}).TLSHandshakeTimeout; limit != 0 {
		t.Errorf("a transport without a limit got one of %v", limit)
	}
}

// A VerifyConnection the transport has already, such as to pin a key, still runs, before the
// checks: if it refuses the server, there are none
func TestTransportKeepsVerifyConnection(t *testing.T) {
	s := newRevocationServers(t)
	refused := errors.New("another key is pinned")
	verdict := refused
	s.base.TLSClientConfig.VerifyConnection = func(tls.ConnectionState) error { return verdict }
	client := &http.Client{Transport: s.checker.Transport(s.base)}
	if _, err := s.get(client, hosts[0]); !errors.Is(err, refused) || len(s.fetched()) != 0 {
		t.Errorf("err = %v, fetched %v", err, s.fetched())
	}
	verdict = nil
	if _, err := s.get(client, hosts[0]); err != nil {
		t.Errorf("err = %v", err)
	}
	s.change(func() { s.ocspRevoked = []*big.Int{s.leaves[hosts[1]].cert.SerialNumber} })
	if _, err := s.get(client, hosts[1]); !errors.Is(err, ErrRevoked) {
		t.Errorf("err = %v", err)
	}
}

// notTLS is a connection that doesn't say it's a TLS one
type notTLS struct {
	net.Conn
	closed *atomic.Bool
}

func (c notTLS) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// A transport with a TLS dialer of its own ignores its TLSClientConfig, so the connections
// that dialer returns are checked, whether or not it did the handshake. One that can't be
// checked is refused, unless that's allowed.
func TestTransportDialTLS(t *testing.T) {
	broken := errors.New("broken")
	for _, tt := range []struct {
		name    string
		dialer  func(conn *tls.Conn) (net.Conn, error) // what it makes of the connection
		revoked bool
		allow   bool
		err     string // what it contains, "" for none
	}{
		{"good", func(conn *tls.Conn) (net.Conn, error) { return conn, nil }, false, false, ""},
		{"good, after its handshake", func(conn *tls.Conn) (net.Conn, error) { return conn, conn.Handshake() }, false, false, ""},
		{"revoked", func(conn *tls.Conn) (net.Conn, error) { return conn, nil }, true, false, ErrRevoked.Error()},
		{"revoked, after its handshake", func(conn *tls.Conn) (net.Conn, error) { return conn, conn.Handshake() }, true, false, ErrRevoked.Error()},
		{"not a TLS connection", func(conn *tls.Conn) (net.Conn, error) { return notTLS{Conn: conn}, nil }, false, false,
			ErrUnknown.Error() + ": the transport's own TLS dialer returned a tlsrevocation.notTLS"},
		{"not a TLS connection, but allowed", func(conn *tls.Conn) (net.Conn, error) { return notTLS{Conn: conn}, nil }, false, true, ""},
		{"a failing handshake", func(conn *tls.Conn) (net.Conn, error) {
			return tls.Client(conn.NetConn(), &tls.Config{ServerName: hosts[0], RootCAs: x509.NewCertPool()}), nil
		}, false, false, "x509: certificate signed by unknown authority"},
		{"an error", func(*tls.Conn) (net.Conn, error) { return nil, broken }, false, false, "broken"},
		{"no connection", func(*tls.Conn) (net.Conn, error) { return nil, nil }, false, false, "returned (nil, nil)"},
	} {
		for _, deprecated := range []bool{false, true} {
			name := tt.name + " (DialTLSContext)"
			if deprecated {
				name = tt.name + " (DialTLS)"
			}
			t.Run(name, func(t *testing.T) {
				s := newRevocationServers(t)
				if tt.revoked {
					s.change(func() { s.ocspRevoked = []*big.Int{s.leaves[hosts[0]].cert.SerialNumber} })
				}
				s.checker.AllowUnknown = tt.allow
				var closed atomic.Bool
				dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
					conn, err := s.dial(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					conn, err = tt.dialer(tls.Client(conn, &tls.Config{RootCAs: s.base.TLSClientConfig.RootCAs, ServerName: hosts[0]}))
					if other, ok := conn.(notTLS); ok {
						conn = notTLS{other.Conn, &closed}
					}
					return conn, err
				}
				base := s.base.Clone()
				if deprecated {
					base.DialTLS = func(network, addr string) (net.Conn, error) { return dial(t.Context(), network, addr) }
				} else {
					base.DialTLSContext = dial
				}
				resp, err := (&http.Client{Transport: s.checker.Transport(base)}).Get("https://" + hosts[0] + "/")
				if err == nil {
					resp.Body.Close()
				}
				if (err == nil) != (tt.err == "") || err != nil && !strings.Contains(err.Error(), tt.err) || (err == nil) != (s.requests.Load() == 1) {
					t.Errorf("err = %v, want %q, %d requests", err, tt.err, s.requests.Load())
				}
				if errors.Is(err, ErrUnknown) && !closed.Load() {
					t.Error("the refused connection isn't closed")
				}
			})
		}
	}
}

// A resumed TLS session is checked as any other connection, although the server doesn't send
// its certificate again
func TestTransportResumedSession(t *testing.T) {
	s := newRevocationServers(t)
	s.base.DisableKeepAlives = true
	s.base.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(0)
	var resumed bool
	s.base.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		resumed = cs.DidResume
		return nil
	}
	if _, err := s.get(&http.Client{Transport: s.checker.Transport(s.base)}, hosts[0]); err != nil || resumed {
		t.Fatalf("err = %v, resumed %v", err, resumed)
	}
	s.change(func() { s.crlRevoked = []*big.Int{s.leaves[hosts[0]].cert.SerialNumber} })
	another := &Checker{Client: s.checker.Client} // which doesn't know the certificate yet
	if _, err := s.get(&http.Client{Transport: another.Transport(s.base)}, hosts[0]); !errors.Is(err, ErrRevoked) || !resumed {
		t.Errorf("err = %v, resumed %v", err, resumed)
	}
}

// The copy speaks HTTP/2 whenever base does, which a transport without a TLSClientConfig
// does by itself
func TestTransportHTTP2(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Proto) }))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate()) // it's its own root, so there's nothing to check
	for _, tt := range []struct {
		name  string
		base  *http.Transport
		proto string
	}{
		{"plain", &http.Transport{}, "HTTP/2.0"},
		{"with HTTP/2 disabled", &http.Transport{TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}, "HTTP/1.1"},
		{"with a TLSClientConfig", &http.Transport{TLSClientConfig: new(tls.Config)}, "HTTP/1.1"},
		{"with ForceAttemptHTTP2", &http.Transport{TLSClientConfig: new(tls.Config), ForceAttemptHTTP2: true}, "HTTP/2.0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			copied := new(Checker).Transport(tt.base)
			copied.TLSClientConfig.RootCAs = roots
			resp, err := (&http.Client{Transport: copied}).Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if proto := string(must(io.ReadAll(resp.Body))); proto != tt.proto {
				t.Errorf("%s, want %s", proto, tt.proto)
			}
		})
	}
}
