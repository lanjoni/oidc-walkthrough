package main

import (
	"fmt"
	"log"
	"net"
	"net/http"

	"github.com/lanjoni/oidc-walkthrough/internal/oidc"
	"github.com/lanjoni/oidc-walkthrough/internal/op"
)

func main() {
	user, err := oidc.Env("TOY_USER")
	must(err)
	password, err := oidc.Env("TOY_PASSWORD")
	must(err)
	secret, err := oidc.Env("TOY_CLIENT_SECRET")
	must(err)
	redirect, err := oidc.Env("REDIRECT_URI")
	must(err)

	srv, err := op.New(op.Issuer, user, password, secret, redirect)
	must(err)
	log.Printf("op: issuer %s", srv.Issuer)
	log.Printf("op: client_id %s", op.ClientID)
	log.Printf("op: signing key is in memory only")
	addr := fmt.Sprintf("%s:%d", op.Host, op.Port)
	ln, err := net.Listen("tcp", addr)
	must(err)
	log.Printf("op listening on http://%s", addr)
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
		log.Printf(`op: "%s %s" %d`, r.Method, r.URL.RequestURI(), rw.status)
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
