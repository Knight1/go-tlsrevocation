package tlsrevocation_test

import (
	"crypto/tls"
	"errors"
	"log"
	"net/http"

	"github.com/Knight1/go-tlsrevocation/tlsrevocation"
)

// These are compiled, but never run: they'd connect to real servers.

func ExampleChecker_Transport() {
	checker := new(tlsrevocation.Checker)
	client := &http.Client{Transport: checker.Transport(http.DefaultTransport.(*http.Transport))}

	resp, err := client.Get("https://www.example.com/")
	switch {
	case errors.Is(err, tlsrevocation.ErrRevoked):
		log.Fatal("don't trust this server: ", err)
	case errors.Is(err, tlsrevocation.ErrUnknown):
		log.Fatal("can't tell whether to trust this server: ", err)
	case err != nil:
		log.Fatal(err)
	}
	defer resp.Body.Close()
}

func ExampleChecker_VerifyConnection() {
	checker := new(tlsrevocation.Checker)
	conn, err := tls.Dial("tcp", "mail.example.com:465", &tls.Config{VerifyConnection: checker.VerifyConnection})
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
}

// Log the certificates that can't be confirmed, instead of refusing them
func ExampleChecker_Check() {
	checker := &tlsrevocation.Checker{AllowUnknown: true}
	client := &http.Client{Transport: checker.Transport(http.DefaultTransport.(*http.Transport))}

	resp, err := client.Get("https://www.example.com/")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	results, _ := checker.Check(*resp.TLS)
	for _, r := range results {
		if r.Status == tlsrevocation.Unknown {
			log.Printf("not confirmed: %s", r)
		}
	}
}
