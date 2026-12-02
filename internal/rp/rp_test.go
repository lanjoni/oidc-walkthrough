package rp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lanjoni/oidc-walkthrough/internal/oidc"
	"github.com/lanjoni/oidc-walkthrough/internal/op"
)

const (
	rpUser   = "jane"
	rpPass   = "rp-test-password"
	rpSecret = "rp-test-secret"
)

func pairedServers(t *testing.T) (*op.Server, *Server, *httptest.Server, *httptest.Server) {
	t.Helper()
	var opHandler, rpHandler http.Handler
	opTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		opHandler.ServeHTTP(w, r)
	}))
	rpTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rpHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(opTS.Close)
	t.Cleanup(rpTS.Close)

	redirect := rpTS.URL + "/callback"
	opSrv, err := op.New(opTS.URL, rpUser, rpPass, rpSecret, redirect)
	if err != nil {
		t.Fatal(err)
	}
	opHandler = opSrv.Handler()

	rpSrv, err := New(opTS.URL, rpSecret, redirect)
	if err != nil {
		t.Fatal(err)
	}
	rpHandler = rpSrv.Handler()
	return opSrv, rpSrv, opTS, rpTS
}

func rpDo(t *testing.T, method, rawURL string, jar map[string]string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(jar) > 0 {
		parts := make([]string, 0, len(jar))
		for k, v := range jar {
			parts = append(parts, k+"="+v)
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range resp.Header.Values("Set-Cookie") {
		pair := strings.SplitN(c, ";", 2)[0]
		name, value, ok := strings.Cut(pair, "=")
		if ok && jar != nil {
			jar[name] = value
		}
	}
	return resp.StatusCode, resp.Header, body
}

func TestCallbackRejectsState(t *testing.T) {
	_, rpSrv, _, rpTS := pairedServers(t)
	jar := map[string]string{}

	status, hdr, body := rpDo(t, http.MethodGet, rpTS.URL+"/login", jar)
	if status != 302 {
		t.Fatalf("login %d %s", status, body)
	}
	authURL := hdr.Get("Location")
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	wantState := u.Query().Get("state")
	if wantState == "" {
		t.Fatal("missing state")
	}
	sid := jar["rp_session"]
	if sid == "" {
		t.Fatal("missing rp_session")
	}
	rpSrv.mu.Lock()
	rec := rpSrv.records[sid]
	rpSrv.mu.Unlock()
	if rec == nil || rec.State != wantState {
		t.Fatalf("record %#v", rec)
	}

	tests := []struct {
		name  string
		query string
	}{
		{"missing state", "code=abc"},
		{"wrong state", "code=abc&state=not-the-state"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Fresh login transaction each case.
			j := map[string]string{}
			status, hdr, body := rpDo(t, http.MethodGet, rpTS.URL+"/login", j)
			if status != 302 {
				t.Fatalf("login %d %s", status, body)
			}
			status, _, body = rpDo(t, http.MethodGet, rpTS.URL+"/callback?"+tt.query, j)
			if status != 400 {
				t.Fatalf("status %d", status)
			}
			if !strings.Contains(string(body), "state did not match this browser.") {
				t.Fatalf("body %s", body)
			}
			// Must not have progressed to a user session.
			status, _, body = rpDo(t, http.MethodGet, rpTS.URL+"/", j)
			if status != 200 || !strings.Contains(string(body), "Sign in") {
				t.Fatalf("home after bad state: %s", body)
			}
			_ = hdr
		})
	}
}

func TestIDTokenRejectsEachCheck(t *testing.T) {
	clk := time.Unix(1_700_000_100, 0).UTC()
	key, kid, jwk, err := oidc.NewRSA()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := oidc.PublicKeyFromJWK(jwk)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Issuer: "https://op.example",
		Now:    func() time.Time { return clk },
		keys:   []keyEntry{{Kid: kid, Key: pub}},
	}
	access := "SlAV32hkKG"
	base := map[string]any{
		"iss":     s.Issuer,
		"sub":     "248289761001",
		"aud":     ClientID,
		"exp":     int64(1_700_000_600),
		"iat":     int64(1_700_000_000),
		"nonce":   "nonce-value",
		"at_hash": oidc.MustAtHash(access),
	}
	rec := &record{Issuer: s.Issuer, Nonce: "nonce-value"}

	sign := func(claims map[string]any) string {
		t.Helper()
		tok, err := oidc.SignJWT(key, kid, claims)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	good := sign(base)
	if _, _, err := s.idToken(good, access, rec); err != nil {
		t.Fatalf("good token: %v", err)
	}

	otherKey, otherKid, _, err := oidc.NewRSA()
	if err != nil {
		t.Fatal(err)
	}
	jwksTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(jwksTS.Close)
	s.jwksURI = jwksTS.URL
	s.client = jwksTS.Client()

	tests := []struct {
		name   string
		check  string
		token  func() string
		access string
		rec    *record
	}{
		{
			name:  "alg none",
			check: "alg",
			token: func() string {
				h := oidc.B64URL([]byte(`{"alg":"none","kid":"` + kid + `"}`))
				p := strings.Split(good, ".")[1]
				return h + "." + p + ".x"
			},
			access: access, rec: rec,
		},
		{
			name:  "unexpected alg",
			check: "alg",
			token: func() string {
				h := oidc.B64URL([]byte(`{"alg":"HS256","kid":"` + kid + `"}`))
				p := strings.Split(good, ".")[1]
				return h + "." + p + "." + strings.Split(good, ".")[2]
			},
			access: access, rec: rec,
		},
		{
			name:  "wrong key kid",
			check: "signature",
			token: func() string {
				tok, err := oidc.SignJWT(otherKey, kid, base)
				if err != nil {
					t.Fatal(err)
				}
				return tok
			},
			access: access, rec: rec,
		},
		{
			name:  "unknown kid",
			check: "kid",
			token: func() string {
				tok, err := oidc.SignJWT(otherKey, otherKid, base)
				if err != nil {
					t.Fatal(err)
				}
				return tok
			},
			access: access, rec: rec,
		},
		{
			name:  "tampered payload",
			check: "signature",
			token: func() string {
				p := strings.Split(good, ".")
				b := []byte(p[1])
				b[len(b)-1] ^= 1
				return p[0] + "." + string(b) + "." + p[2]
			},
			access: access, rec: rec,
		},
		{
			name:  "wrong iss",
			check: "iss",
			token: func() string {
				c := copyClaims(base)
				c["iss"] = "https://attacker.example"
				return sign(c)
			},
			access: access, rec: rec,
		},
		{
			name:  "wrong aud",
			check: "aud",
			token: func() string {
				c := copyClaims(base)
				c["aud"] = "other"
				return sign(c)
			},
			access: access, rec: rec,
		},
		{
			name:  "missing aud",
			check: "aud",
			token: func() string {
				c := copyClaims(base)
				delete(c, "aud")
				return sign(c)
			},
			access: access, rec: rec,
		},
		{
			name:  "expired exp",
			check: "exp",
			token: func() string {
				c := copyClaims(base)
				c["exp"] = int64(1_700_000_000) // now(100)+skew(60) past exp
				return sign(c)
			},
			access: access, rec: rec,
		},
		{
			name:  "future iat",
			check: "iat",
			token: func() string {
				c := copyClaims(base)
				c["iat"] = int64(1_700_000_200)
				return sign(c)
			},
			access: access, rec: rec,
		},
		{
			name:  "wrong nonce",
			check: "nonce",
			token: func() string {
				c := copyClaims(base)
				c["nonce"] = "nope"
				return sign(c)
			},
			access: access, rec: rec,
		},
		{
			name:  "missing nonce",
			check: "nonce",
			token: func() string {
				c := copyClaims(base)
				delete(c, "nonce")
				return sign(c)
			},
			access: access, rec: rec,
		},
		{
			name:  "bad at_hash",
			check: "at_hash",
			token: func() string {
				c := copyClaims(base)
				c["at_hash"] = "aaaaaaaaaaaaaaaaaaaaaa"
				return sign(c)
			},
			access: access, rec: rec,
		},
		{
			name:  "wrong azp",
			check: "azp",
			token: func() string {
				c := copyClaims(base)
				c["azp"] = "other-client"
				return sign(c)
			},
			access: access, rec: rec,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// fetchJWKS on a kid miss replaces s.keys; restore the planted key.
			defer func() {
				s.mu.Lock()
				s.keys = []keyEntry{{Kid: kid, Key: pub}}
				s.mu.Unlock()
			}()
			_, _, err := s.idToken(tt.token(), tt.access, tt.rec)
			r, ok := err.(oidc.Rejected)
			if !ok || r.Check != tt.check {
				t.Fatalf("got %v, want %s", err, tt.check)
			}
		})
	}
}

func TestUserInfoSubMismatchDiscarded(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": "someone-else", "name": "Nope"})
	}))
	t.Cleanup(ts.Close)

	s := &Server{
		userinfoEndpoint: ts.URL,
		client:           ts.Client(),
	}
	profile, err := s.userinfo("token", "248289761001")
	if err != nil {
		t.Fatal(err)
	}
	if profile != nil {
		t.Fatalf("expected discarded profile, got %#v", profile)
	}
}

func TestUserInfoSubMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": "248289761001", "name": "Jane Doe"})
	}))
	t.Cleanup(ts.Close)
	s := &Server{userinfoEndpoint: ts.URL, client: ts.Client()}
	profile, err := s.userinfo("token", "248289761001")
	if err != nil {
		t.Fatal(err)
	}
	if profile["name"] != "Jane Doe" {
		t.Fatalf("%#v", profile)
	}
}

func copyClaims(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
