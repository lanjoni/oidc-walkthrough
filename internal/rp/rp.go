// Package rp is the toy relying party.
//
//	startup discovery and issuer check     docs/09-discovery.md
//	GET /login                             docs/01-authorization-request.md
//	GET /callback, state, then the code    docs/03-authorization-code.md
//	POST to the token endpoint             docs/04-token-endpoint.md
//	ID token checks, then a session        docs/05-id-token.md, docs/06-jwks.md
//	UserInfo, then sub comparison          docs/07, docs/08
package rp

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lanjoni/oidc-walkthrough/internal/httpx"
	"github.com/lanjoni/oidc-walkthrough/internal/oidc"
)

const (
	Host        = "127.0.0.1"
	Port        = 8081
	RedirectURI = "http://127.0.0.1:8081/callback"
	ClientID    = "walkthrough-rp"
)

type keyEntry struct {
	Kid string
	Key *rsa.PublicKey
}

type record struct {
	Kind        string
	State       string
	Nonce       string
	Verifier    string
	Issuer      string
	Sub         string
	Aud         string
	Profile     map[string]any
	AccessToken string
}

type Server struct {
	Issuer       string
	ClientSecret string
	RedirectURI  string
	Now          func() time.Time

	mu                    sync.Mutex
	records               map[string]*record
	keys                  []keyEntry
	authorizationEndpoint string
	tokenEndpoint         string
	userinfoEndpoint      string
	jwksURI               string

	client *http.Client
}

func New(issuer, clientSecret, redirectURI string) (*Server, error) {
	if redirectURI == "" {
		redirectURI = RedirectURI
	}
	s := &Server{
		Issuer:       issuer,
		ClientSecret: clientSecret,
		RedirectURI:  redirectURI,
		Now:          time.Now,
		records:      map[string]*record{},
		client: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if err := s.discover(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", s.start)
	mux.HandleFunc("/callback", s.callback)
	mux.HandleFunc("/", s.home)
	return mux
}

func (s *Server) discover() error {
	urlStr := s.Issuer + "/.well-known/openid-configuration"
	var document map[string]any
	var last error
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		status, body, err := s.call(http.MethodGet, urlStr, nil, nil)
		if err != nil {
			last = err
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if status != http.StatusOK {
			last = fmt.Errorf("HTTP %d", status)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if err := json.Unmarshal(body, &document); err != nil {
			return err
		}
		last = nil
		break
	}
	if document == nil {
		return fmt.Errorf("discovery failed: %v", last)
	}
	iss, _ := document["issuer"].(string)
	if iss != s.Issuer {
		return fmt.Errorf("discovery issuer %q != %q", iss, s.Issuer)
	}
	if !stringIn(document["code_challenge_methods_supported"], "S256") {
		return fmt.Errorf("discovery does not advertise S256")
	}
	if !stringIn(document["id_token_signing_alg_values_supported"], "RS256") {
		return fmt.Errorf("discovery does not advertise RS256")
	}
	s.authorizationEndpoint, _ = document["authorization_endpoint"].(string)
	s.tokenEndpoint, _ = document["token_endpoint"].(string)
	s.userinfoEndpoint, _ = document["userinfo_endpoint"].(string)
	s.jwksURI, _ = document["jwks_uri"].(string)
	if err := s.fetchJWKS(true); err != nil {
		return err
	}
	log.Printf("rp: discovery issuer %s", s.Issuer)
	return nil
}

func (s *Server) fetchJWKS(fatal bool) error {
	status, body, err := s.call(http.MethodGet, s.jwksURI, nil, nil)
	if err != nil || status != http.StatusOK {
		if fatal {
			if err != nil {
				return err
			}
			return fmt.Errorf("jwks fetch failed: HTTP %d", status)
		}
		return oidc.Rejected{Check: "jwks"}
	}
	var doc struct {
		Keys []oidc.JWK `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return err
	}
	loaded := []keyEntry{}
	for _, jwk := range doc.Keys {
		if jwk.Kty != "RSA" {
			continue
		}
		if jwk.Use != "" && jwk.Use != "sig" {
			continue
		}
		if jwk.Alg != "" && jwk.Alg != "RS256" {
			continue
		}
		if jwk.Kid == "" {
			continue
		}
		pub, err := oidc.PublicKeyFromJWK(jwk)
		if err != nil {
			continue
		}
		loaded = append(loaded, keyEntry{Kid: jwk.Kid, Key: pub})
	}
	s.mu.Lock()
	s.keys = loaded
	s.mu.Unlock()
	return nil
}

func (s *Server) start(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	state := oidc.RandomToken()
	nonce := oidc.RandomToken()
	verifier := oidc.RandomToken()
	sid := oidc.RandomToken()
	s.mu.Lock()
	s.records[sid] = &record{
		Kind:     "tx",
		State:    state,
		Nonce:    nonce,
		Verifier: verifier,
		Issuer:   s.Issuer,
	}
	s.mu.Unlock()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {ClientID},
		"redirect_uri":          {s.RedirectURI},
		"scope":                 {"openid profile email"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {oidc.S256CodeChallenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	w.Header().Add("Set-Cookie", httpx.CookieHeader("rp_session", sid))
	httpx.Redirect(w, s.authorizationEndpoint+"?"+q.Encode())
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	sid := httpx.Cookies(r)["rp_session"]
	s.mu.Lock()
	rec := s.records[sid]
	s.mu.Unlock()
	if rec == nil || rec.Kind != "tx" {
		httpx.Write(w, http.StatusBadRequest, "text/html; charset=utf-8", page("No login is in progress."), nil)
		return
	}
	if errCode, ok := httpx.One(q, "error"); ok {
		s.mu.Lock()
		delete(s.records, sid)
		s.mu.Unlock()
		httpx.Write(w, http.StatusBadRequest, "text/html; charset=utf-8", page("OP returned "+errCode+"."), nil)
		return
	}
	if returnedISS, ok := httpx.One(q, "iss"); ok && !oidc.Eq(returnedISS, rec.Issuer) {
		s.mu.Lock()
		delete(s.records, sid)
		s.mu.Unlock()
		httpx.Write(w, http.StatusBadRequest, "text/html; charset=utf-8", page("iss in the callback does not match."), nil)
		return
	}
	state, ok := httpx.One(q, "state")
	if !ok || !oidc.Eq(state, rec.State) {
		s.mu.Lock()
		delete(s.records, sid)
		s.mu.Unlock()
		log.Printf("rp: state mismatch, token endpoint not called")
		httpx.Write(w, http.StatusBadRequest, "text/html; charset=utf-8", page("state did not match this browser."), nil)
		return
	}
	code, ok := httpx.One(q, "code")
	if !ok {
		s.mu.Lock()
		delete(s.records, sid)
		s.mu.Unlock()
		httpx.Write(w, http.StatusBadRequest, "text/html; charset=utf-8", page("callback had no code."), nil)
		return
	}
	verifier := rec.Verifier
	rec.Verifier = ""
	token, err := s.token(code, verifier)
	if err != nil {
		s.mu.Lock()
		delete(s.records, sid)
		s.mu.Unlock()
		log.Printf("rp: token error %v", err)
		httpx.Write(w, http.StatusBadRequest, "text/html; charset=utf-8", page(err.Error()), nil)
		return
	}
	claims, kid, err := s.idToken(token["id_token"].(string), token["access_token"].(string), rec)
	if err != nil {
		s.mu.Lock()
		delete(s.records, sid)
		s.mu.Unlock()
		log.Printf("rp: rejected %s", oidc.FmtRejected(err))
		httpx.Write(w, http.StatusBadRequest, "text/html; charset=utf-8", page("ID token rejected ("+oidc.FmtRejected(err)+")."), nil)
		return
	}
	profile, err := s.userinfo(token["access_token"].(string), claims["sub"].(string))
	if err != nil {
		s.mu.Lock()
		delete(s.records, sid)
		s.mu.Unlock()
		log.Printf("rp: token error %v", err)
		httpx.Write(w, http.StatusBadRequest, "text/html; charset=utf-8", page(err.Error()), nil)
		return
	}
	access := ""
	if profile != nil {
		access = token["access_token"].(string)
	}
	s.mu.Lock()
	s.records[sid] = &record{
		Kind:        "user",
		Issuer:      claims["iss"].(string),
		Sub:         claims["sub"].(string),
		Aud:         ClientID,
		Profile:     profile,
		AccessToken: access,
	}
	user := s.records[sid]
	s.mu.Unlock()
	log.Printf("rp: accepted iss=%s sub=%s aud=%s kid=%s", user.Issuer, user.Sub, ClientID, kid)
	httpx.Write(w, http.StatusOK, "text/html; charset=utf-8", sessionPage(user), nil)
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	sid := httpx.Cookies(r)["rp_session"]
	s.mu.Lock()
	rec := s.records[sid]
	s.mu.Unlock()
	if rec == nil || rec.Kind != "user" {
		httpx.Write(w, http.StatusOK, "text/html; charset=utf-8", []byte(`<!doctype html><p><a href="/login">Sign in</a></p>`), nil)
		return
	}
	httpx.Write(w, http.StatusOK, "text/html; charset=utf-8", sessionPage(rec), nil)
}

func (s *Server) token(code, verifier string) (map[string]any, error) {
	body := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {s.RedirectURI},
		"client_id":     {ClientID},
		"code_verifier": {verifier},
	}.Encode()
	raw := url.QueryEscape(ClientID) + ":" + url.QueryEscape(s.ClientSecret)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
	status, payload, err := s.call(http.MethodPost, s.tokenEndpoint, map[string]string{
		"Content-Type":  "application/x-www-form-urlencoded",
		"Authorization": basic,
	}, []byte(body))
	if err != nil {
		return nil, err
	}
	var document map[string]any
	_ = json.Unmarshal(payload, &document)
	if status != http.StatusOK {
		if e, ok := document["error"].(string); ok {
			return nil, fmt.Errorf("%s", e)
		}
		return nil, fmt.Errorf("HTTP %d", status)
	}
	tt, _ := document["token_type"].(string)
	if !strings.EqualFold(tt, "Bearer") {
		return nil, fmt.Errorf("token_type was not Bearer")
	}
	if _, ok := document["id_token"].(string); !ok {
		return nil, fmt.Errorf("token response missed id_token or access_token")
	}
	if _, ok := document["access_token"].(string); !ok {
		return nil, fmt.Errorf("token response missed id_token or access_token")
	}
	return document, nil
}

func (s *Server) idToken(token, accessToken string, rec *record) (map[string]any, string, error) {
	header, err := oidc.HeaderUntrusted(token)
	if err != nil {
		return nil, "", err
	}
	if err := oidc.CheckJOSEHeader(header); err != nil {
		return nil, "", err
	}
	kid, _ := header["kid"].(string)
	key, err := s.keyFor(kid)
	if err != nil {
		return nil, "", err
	}
	claims, err := oidc.VerifyRS256(key, token)
	if err != nil {
		return nil, "", err
	}
	if _, err := oidc.CheckIDTokenClaims(claims, rec.Issuer, ClientID, rec.Nonce, s.now().Unix(), 60); err != nil {
		return nil, "", err
	}
	if err := oidc.CheckAtHash(claims, accessToken); err != nil {
		return nil, "", err
	}
	return claims, kid, nil
}

func (s *Server) keyFor(kid string) (*rsa.PublicKey, error) {
	if key := s.findKey(kid); key != nil {
		return key, nil
	}
	if err := s.fetchJWKS(false); err != nil {
		return nil, err
	}
	if key := s.findKey(kid); key != nil {
		return key, nil
	}
	return nil, oidc.Rejected{Check: "kid"}
}

func (s *Server) findKey(kid string) *rsa.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found *rsa.PublicKey
	n := 0
	for _, e := range s.keys {
		if e.Kid == kid {
			found = e.Key
			n++
		}
	}
	if n != 1 {
		return nil
	}
	return found
}

func (s *Server) userinfo(accessToken, sub string) (map[string]any, error) {
	status, payload, err := s.call(http.MethodGet, s.userinfoEndpoint, map[string]string{
		"Authorization": "Bearer " + accessToken,
		"Accept":        "application/json",
	}, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		log.Printf("rp: userinfo HTTP %d", status)
		return nil, nil
	}
	// content-type checked via call headers? call returns body only.
	// Re-fetch headers by making call return content-type - simpler: parse and check.
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("UserInfo content-type was not application/json")
	}
	got, _ := claims["sub"].(string)
	if got != sub {
		log.Printf("rp: userinfo sub mismatch, profile discarded")
		return nil, nil
	}
	return claims, nil
}

func (s *Server) call(method, urlStr string, headers map[string]string, body []byte) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = strings.NewReader(string(body))
	}
	req, err := http.NewRequest(method, urlStr, rdr)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if method == http.MethodGet && strings.Contains(urlStr, "userinfo") {
		ct := resp.Header.Get("Content-Type")
		if resp.StatusCode == http.StatusOK && !strings.HasPrefix(ct, "application/json") {
			return resp.StatusCode, payload, fmt.Errorf("UserInfo content-type was not application/json")
		}
	}
	return resp.StatusCode, payload, nil
}

func stringIn(v any, want string) bool {
	arr, ok := v.([]any)
	if !ok {
		return false
	}
	for _, item := range arr {
		if s, ok := item.(string); ok && s == want {
			return true
		}
	}
	return false
}

func page(message string) []byte {
	return []byte("<!doctype html><p>" + httpx.EscapeHTML(message) + "</p>")
}

func sessionPage(rec *record) []byte {
	profile := rec.Profile
	if profile == nil {
		profile = map[string]any{}
	}
	name, _ := profile["name"].(string)
	email, _ := profile["email"].(string)
	ev := ""
	switch profile["email_verified"].(type) {
	case bool:
		if profile["email_verified"].(bool) {
			ev = "true"
		} else {
			ev = "false"
		}
	}
	rows := [][2]string{
		{"iss", rec.Issuer},
		{"sub", rec.Sub},
		{"aud", rec.Aud},
		{"name", name},
		{"email", email},
		{"email_verified", ev},
	}
	var body strings.Builder
	for _, row := range rows {
		body.WriteString("<dt>" + httpx.EscapeHTML(row[0]) + "</dt><dd>" + httpx.EscapeHTML(row[1]) + "</dd>")
	}
	note := "ID token checked: signature, iss, aud, exp, iat, nonce, at_hash."
	if rec.Profile == nil {
		note += " UserInfo was discarded."
	}
	return []byte("<!doctype html><title>signed in</title><h1>Signed in</h1><dl>" + body.String() + "</dl><p>" + httpx.EscapeHTML(note) + "</p>")
}
