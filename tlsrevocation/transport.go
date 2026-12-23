package tlsrevocation

import (
	"cmp"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"slices"
)

// Transport returns a copy of base that checks the certificates of each server it connects
// to, and sends no request to one that's refused. The copy has connections of its own, so
// call this once and keep using the copy.
//
// A VerifyConnection that base has in its TLSClientConfig still runs, before the checks. If
// base has a DialTLSContext or DialTLS, the connections it returns are checked if they're a
// *tls.Conn, or have its HandshakeContext and ConnectionState; others are refused, unless
// AllowUnknown is set.
//
// The checks are part of the TLS handshake, so the copy's TLSHandshakeTimeout is longer than
// base's, if it has one.
func (c *Checker) Transport(base *http.Transport) *http.Transport {
	t := base.Clone()
	config := cmp.Or(t.TLSClientConfig, new(tls.Config))
	verify := config.VerifyConnection
	config.VerifyConnection = func(cs tls.ConnectionState) error {
		if verify != nil {
			if err := verify(cs); err != nil {
				return err
			}
		}
		return c.VerifyConnection(cs)
	}
	t.TLSClientConfig = config
	if slices.Contains(config.NextProtos, "h2") {
		// Without a TLSClientConfig, base speaks HTTP/2 by itself. Its Clone gets one that
		// offers HTTP/2 to the server, but with that, only speaks it if it's told to.
		t.ForceAttemptHTTP2 = true
	}
	if t.TLSHandshakeTimeout > 0 {
		t.TLSHandshakeTimeout += 2 * fetchTimeout
	}

	// With a TLS dialer of its own, a transport ignores its TLSClientConfig
	dial := t.DialTLSContext
	if dialTLS := t.DialTLS; dial == nil && dialTLS != nil {
		dial = func(_ context.Context, network, addr string) (net.Conn, error) { return dialTLS(network, addr) }
	}
	if dial != nil {
		t.DialTLS = nil
		t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err != nil || conn == nil {
				return nil, err
			}
			if err := c.checkConn(ctx, conn); err != nil {
				conn.Close()
				return nil, err
			}
			return conn, nil
		}
	}
	return t
}

// checkConn checks the certificates of conn, after its TLS handshake
func (c *Checker) checkConn(ctx context.Context, conn net.Conn) error {
	tlsConn, ok := conn.(interface {
		HandshakeContext(context.Context) error
		ConnectionState() tls.ConnectionState
	})
	if !ok {
		if c.AllowUnknown {
			return nil
		}
		return fmt.Errorf("%w: the transport's own TLS dialer returned a %T, which can't be checked", ErrUnknown, conn)
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return err
	}
	return c.VerifyConnection(tlsConn.ConnectionState())
}
