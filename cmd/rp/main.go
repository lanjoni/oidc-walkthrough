package main

import (
	"fmt"
	"log"
	"net"
	"net/http"

	"github.com/lanjoni/oidc-walkthrough/internal/oidc"
	"github.com/lanjoni/oidc-walkthrough/internal/rp"
)

func main() {
	issuer, err := oidc.Env("OP_ISSUER")
	must(err)
	clientID, err := oidc.Env("CLIENT_ID")
	must(err)
	if clientID != rp.ClientID {
		log.Fatalf("CLIENT_ID must be %s", rp.ClientID)
	}
	redirect, err := oidc.Env("REDIRECT_URI")
	must(err)
	if redirect != rp.RedirectURI {
		log.Fatalf("REDIRECT_URI must be %s", rp.RedirectURI)
	}
	secret, err := oidc.Env("CLIENT_SECRET")
	must(err)

	srv, err := rp.New(issuer, secret, redirect)
	must(err)
	addr := fmt.Sprintf("%s:%d", rp.Host, rp.Port)
	ln, err := net.Listen("tcp", addr)
	must(err)
	log.Printf("rp listening on http://%s", addr)
	must(http.Serve(ln, logRequests(srv.Handler())))
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(rw, r)
		log.Printf(`rp: "%s %s" %d`, r.Method, r.URL.RequestURI(), rw.status)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}
