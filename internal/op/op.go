// Package op is the toy OpenID Provider.
//
//	GET  /.well-known/openid-configuration   docs/09-discovery.md
//	GET  /jwks                                docs/06-jwks.md
//	GET  /authorize                           docs/01-authorization-request.md
//	POST /login, POST /consent                docs/02-login.md
//	302  redirect with code                   docs/03-authorization-code.md
//	POST /token                               docs/04-token-endpoint.md
//	ID token minted there                     docs/05-id-token.md
//	GET/POST /userinfo                        docs/08-userinfo.md
//
// Issuer is http://127.0.0.1:8080. Core section 2 requires https; this is the
// local-study exception in docs/00-implementation.md.
package op

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	Host       = "127.0.0.1"
	Port       = 8080
	Issuer     = "http://127.0.0.1:8080"
	ClientID   = "walkthrough-rp"
	Sub        = "248289761001"
	Name       = "Jane Doe"
	Email      = "janedoe@example.com"
	CodeTTL    = 60 * time.Second
	AccessTTL  = 3600 * time.Second
	IDTokenTTL = 600 * time.Second
	TxTTL      = 300 * time.Second
)

type Server struct {
	Issuer       string
	User         string
	Password     string
	ClientSecret string
	RedirectURI  string
	Now          func() time.Time

	key *rsa.PrivateKey
	kid string
	jwk oidc.JWK

	mu       sync.Mutex
	tx       map[string]*tx
	sessions map[string]*session
	forms    map[string]string
	codes    map[string]*codeRec
	access   map[string]*accessRec
}

type tx struct {
	ClientID            string
	RedirectURI         string
	Scope               []string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Prompt              []string
	MaxAge              *int
	Expires             time.Time
	Sub                 string
	AuthTime            int64
}

type session struct {
	Sub      string
	AuthTime int64
}

type codeRec struct {
	ClientID            string
	RedirectURI         string
	Sub                 string
	Scope               []string
	Nonce               string
	AuthTime            int64
	CodeChallenge       string
	CodeChallengeMethod string
	Expires             time.Time
	Used                bool
	AccessHash          string
}

type accessRec struct {
	Sub      string
	ClientID string
	Scope    []string
	Expires  time.Time
}

func New(issuer, user, password, clientSecret, redirectURI string) (*Server, error) {
	if issuer == "" {
		issuer = Issuer
	}
	key, kid, jwk, err := oidc.NewRSA()
	if err != nil {
		return nil, err
	}
	return &Server{
		Issuer:       issuer,
		User:         user,
		Password:     password,
		ClientSecret: clientSecret,
		RedirectURI:  redirectURI,
		Now:          time.Now,
		key:          key,
		kid:          kid,
		jwk:          jwk,
		tx:           map[string]*tx{},
		sessions:     map[string]*session{},
		forms:        map[string]string{},
		codes:        map[string]*codeRec{},
		access:       map[string]*accessRec{},
	}, nil
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("/jwks", s.jwks)
	mux.HandleFunc("/authorize", s.authorize)
	mux.HandleFunc("/login", s.login)
	mux.HandleFunc("/consent", s.consent)
	mux.HandleFunc("/token", s.token)
	mux.HandleFunc("/userinfo", s.userinfo)
	return mux
}

func (s *Server) discovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	doc := map[string]any{
		"issuer":                                s.Issuer,
		"authorization_endpoint":                s.Issuer + "/authorize",
		"token_endpoint":                        s.Issuer + "/token",
		"userinfo_endpoint":                     s.Issuer + "/userinfo",
		"jwks_uri":                              s.Issuer + "/jwks",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		"scopes_supported":                      []string{"openid", "profile", "email"},
		"claims_supported": []string{
			"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "at_hash",
			"name", "email", "email_verified",
		},
		"code_challenge_methods_supported": []string{"S256"},
	}
	writeJSON(w, http.StatusOK, doc, http.Header{"Cache-Control": {"max-age=60"}})
}

func (s *Server) jwks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": []oidc.JWK{s.jwk}}, http.Header{
		"Cache-Control": {"public, max-age=300"},
	})
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	clientID, _ := httpx.One(q, "client_id")
	redirectURI, _ := httpx.One(q, "redirect_uri")
	if clientID != ClientID || redirectURI != s.RedirectURI {
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("unknown client or redirect_uri\n"), nil)
		return
	}
	state, _ := httpx.One(q, "state")
	fail := func(errorCode, description string, st *string) {
		s.redirectError(w, errorCode, description, st)
	}
	responseType, ok := httpx.One(q, "response_type")
	if !ok {
		fail("invalid_request", "response_type is required", nilIfEmpty(state))
		return
	}
	if responseType != "code" {
		fail("unsupported_response_type", "response_type must be code", nilIfEmpty(state))
		return
	}
	scope, ok := httpx.One(q, "scope")
	if !ok || !containsOpenID(scope) {
		fail("invalid_request", "openid scope is required", nilIfEmpty(state))
		return
	}
	nonce, _ := httpx.One(q, "nonce")
	if state == "" || nonce == "" {
		fail("invalid_request", "state and nonce are required", nilIfEmpty(state))
		return
	}
	if q.Has("request") {
		fail("request_not_supported", "request parameter is not supported", &state)
		return
	}
	if q.Has("request_uri") {
		fail("request_uri_not_supported", "request_uri parameter is not supported", &state)
		return
	}
	challenge, _ := httpx.One(q, "code_challenge")
	method, _ := httpx.One(q, "code_challenge_method")
	if method != "S256" || !oidc.Unreserved.MatchString(challenge) {
		fail("invalid_request", "S256 code_challenge required", &state)
		return
	}
	pRaw, _ := httpx.One(q, "prompt")
	promptVals, promptErr := parsePromptValue(pRaw)
	if promptErr != "" {
		fail("invalid_request", promptErr, &state)
		return
	}
	maxAge, maxAgeOK := parseMaxAge(q.Get("max_age"))
	if !maxAgeOK {
		fail("invalid_request", "max_age must be a non-negative integer", &state)
		return
	}

	txID := oidc.RandomToken()
	s.mu.Lock()
	s.tx[txID] = &tx{
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		Scope:               strings.Split(scope, " "),
		State:               state,
		Nonce:               nonce,
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		Prompt:              promptVals,
		MaxAge:              maxAge,
		Expires:             s.now().Add(TxTTL),
	}
	s.mu.Unlock()
	s.continueAuth(w, r, txID)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("bad form\n"), nil)
		return
	}
	txID, _ := httpx.One(r.PostForm, "request_id")
	csrf, _ := httpx.One(r.PostForm, "csrf")
	if !s.csrfOK(r, csrf) || !s.liveTx(txID) {
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("csrf check failed\n"), nil)
		return
	}
	username, _ := httpx.One(r.PostForm, "username")
	password, _ := httpx.One(r.PostForm, "password")
	userOK := oidc.Eq(username, s.User)
	passOK := oidc.Eq(password, s.Password)
	if !userOK || !passOK {
		s.loginForm(w, r, txID, true)
		return
	}
	now := s.now().Unix()
	cookies := httpx.Cookies(r)
	if old := cookies["op_session"]; old != "" {
		s.mu.Lock()
		delete(s.sessions, old)
		s.mu.Unlock()
	}
	sid := oidc.RandomToken()
	s.mu.Lock()
	t := s.tx[txID]
	if t == nil || s.now().After(t.Expires) {
		delete(s.tx, txID)
		s.mu.Unlock()
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("csrf check failed\n"), nil)
		return
	}
	s.sessions[sid] = &session{Sub: Sub, AuthTime: now}
	t.Sub = Sub
	t.AuthTime = now
	s.mu.Unlock()
	s.consentForm(w, r, txID, &sid)
}

func (s *Server) consent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("bad form\n"), nil)
		return
	}
	txID, _ := httpx.One(r.PostForm, "request_id")
	csrf, _ := httpx.One(r.PostForm, "csrf")
	if !s.csrfOK(r, csrf) || !s.liveTx(txID) {
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("csrf check failed\n"), nil)
		return
	}
	decision, _ := httpx.One(r.PostForm, "decision")
	s.mu.Lock()
	t := s.tx[txID]
	if t == nil || s.now().After(t.Expires) {
		delete(s.tx, txID)
		s.mu.Unlock()
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("csrf check failed\n"), nil)
		return
	}
	state := t.State
	sub := t.Sub
	s.mu.Unlock()
	if decision == "deny" {
		s.mu.Lock()
		delete(s.tx, txID)
		s.mu.Unlock()
		s.redirectError(w, "access_denied", "the user denied the request", &state)
		return
	}
	if decision != "allow" || sub == "" {
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("consent requires an authenticated transaction\n"), nil)
		return
	}
	s.issueCode(w, txID)
}

func (s *Server) continueAuth(w http.ResponseWriter, r *http.Request, txID string) {
	s.mu.Lock()
	t := s.tx[txID]
	if t == nil {
		s.mu.Unlock()
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("unknown client or redirect_uri\n"), nil)
		return
	}
	cookies := httpx.Cookies(r)
	sess := s.sessions[cookies["op_session"]]
	prompt := append([]string(nil), t.Prompt...)
	var maxAge *int
	if t.MaxAge != nil {
		v := *t.MaxAge
		maxAge = &v
	}
	state := t.State
	s.mu.Unlock()

	now := s.now().Unix()
	needsLogin := sess == nil || contains(prompt, "login")
	if sess != nil && maxAge != nil {
		age := now - sess.AuthTime
		if *maxAge == 0 || age > int64(*maxAge) {
			needsLogin = true
		}
	}
	if contains(prompt, "none") {
		errCode := "login_required"
		if !needsLogin {
			errCode = "consent_required"
		}
		s.mu.Lock()
		delete(s.tx, txID)
		s.mu.Unlock()
		s.redirectError(w, errCode, errCode, &state)
		return
	}
	if needsLogin {
		s.loginForm(w, r, txID, false)
		return
	}
	s.mu.Lock()
	t = s.tx[txID]
	if t == nil || sess == nil {
		s.mu.Unlock()
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("unknown client or redirect_uri\n"), nil)
		return
	}
	t.Sub = sess.Sub
	t.AuthTime = sess.AuthTime
	s.mu.Unlock()
	s.consentForm(w, r, txID, nil)
}

func (s *Server) issueCode(w http.ResponseWriter, txID string) {
	s.mu.Lock()
	t := s.tx[txID]
	if t == nil {
		s.mu.Unlock()
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("consent requires an authenticated transaction\n"), nil)
		return
	}
	delete(s.tx, txID)
	code := oidc.RandomToken()
	s.codes[oidc.SHA256Hex(code)] = &codeRec{
		ClientID:            t.ClientID,
		RedirectURI:         t.RedirectURI,
		Sub:                 t.Sub,
		Scope:               t.Scope,
		Nonce:               t.Nonce,
		AuthTime:            t.AuthTime,
		CodeChallenge:       t.CodeChallenge,
		CodeChallengeMethod: t.CodeChallengeMethod,
		Expires:             s.now().Add(CodeTTL),
	}
	redirectURI := t.RedirectURI
	state := t.State
	sub := t.Sub
	s.mu.Unlock()
	loc := redirectURI + "?" + url.Values{"code": {code}, "state": {state}}.Encode()
	log.Printf("op: issued code for sub=%s", sub)
	httpx.Redirect(w, loc)
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}
	id, secret, ok := basicAuth(r.Header.Get("Authorization"))
	if !ok {
		id, secret = "", ""
	}
	idOK := oidc.Eq(id, ClientID)
	secretOK := oidc.Eq(secret, s.ClientSecret)
	if !ok || !idOK || !secretOK {
		oauthError(w, http.StatusUnauthorized, "invalid_client", true)
		return
	}
	if gt, _ := httpx.One(r.PostForm, "grant_type"); gt != "authorization_code" {
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", false)
		return
	}
	if bodyClient, ok := httpx.One(r.PostForm, "client_id"); ok && bodyClient != ClientID {
		oauthError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	code, _ := httpx.One(r.PostForm, "code")
	redirectURI, _ := httpx.One(r.PostForm, "redirect_uri")
	verifier, _ := httpx.One(r.PostForm, "code_verifier")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.redeem(w, code, redirectURI, verifier)
}

func (s *Server) redeem(w http.ResponseWriter, code, redirectURI, verifier string) {
	if code == "" {
		oauthError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	rec := s.codes[oidc.SHA256Hex(code)]
	if rec == nil || s.now().After(rec.Expires) {
		oauthError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	if rec.Used {
		if rec.AccessHash != "" {
			delete(s.access, rec.AccessHash)
		}
		oauthError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	if rec.ClientID != ClientID || redirectURI != rec.RedirectURI {
		oauthError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	if err := oidc.CheckChallenge(verifier, rec.CodeChallenge); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}

	rec.Used = true
	accessToken := oidc.RandomToken()
	accessHash := oidc.SHA256Hex(accessToken)
	rec.AccessHash = accessHash
	now := s.now()
	s.access[accessHash] = &accessRec{
		Sub:      rec.Sub,
		ClientID: rec.ClientID,
		Scope:    rec.Scope,
		Expires:  now.Add(AccessTTL),
	}
	claims := map[string]any{
		"iss":       s.Issuer,
		"sub":       rec.Sub,
		"aud":       rec.ClientID,
		"exp":       now.Add(IDTokenTTL).Unix(),
		"iat":       now.Unix(),
		"auth_time": rec.AuthTime,
		"nonce":     rec.Nonce,
		"at_hash":   oidc.MustAtHash(accessToken),
	}
	idToken, err := oidc.SignJWT(s.key, s.kid, claims)
	if err != nil {
		oauthError(w, http.StatusBadRequest, "server_error", false)
		return
	}
	body := map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int(AccessTTL / time.Second),
		"id_token":     idToken,
	}
	log.Printf("op: token ok sub=%s", rec.Sub)
	writeJSON(w, http.StatusOK, body, http.Header{
		"Cache-Control": {"no-store"},
		"Pragma":        {"no-cache"},
	})
}

func (s *Server) userinfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Query().Has("access_token") {
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("access_token in the query is not accepted\n"), nil)
		return
	}
	token, ok := bearer(r.Header.Get("Authorization"))
	var rec *accessRec
	if ok {
		s.mu.Lock()
		rec = s.access[oidc.SHA256Hex(token)]
		s.mu.Unlock()
	}
	if rec == nil || s.now().After(rec.Expires) {
		desc := "The access token is missing or unknown"
		if rec != nil {
			desc = "The access token expired"
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="invalid_token", error_description="%s"`, desc))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	claims := map[string]any{"sub": rec.Sub}
	if contains(rec.Scope, "profile") {
		claims["name"] = Name
	}
	if contains(rec.Scope, "email") {
		claims["email"] = Email
		claims["email_verified"] = true
	}
	writeJSON(w, http.StatusOK, claims, nil)
}

func (s *Server) liveTx(txID string) bool {
	if txID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tx[txID]
	if !ok {
		return false
	}
	if s.now().After(t.Expires) {
		delete(s.tx, txID)
		return false
	}
	return true
}

func (s *Server) csrfOK(r *http.Request, posted string) bool {
	fid := httpx.Cookies(r)["op_form"]
	if fid == "" || posted == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, ok := s.forms[fid]
	if !ok {
		return false
	}
	return oidc.Eq(stored, posted)
}

func (s *Server) armForm(r *http.Request, w http.ResponseWriter) string {
	cookies := httpx.Cookies(r)
	fid := cookies["op_form"]
	s.mu.Lock()
	defer s.mu.Unlock()
	if fid == "" || s.forms[fid] == "" {
		fid = oidc.RandomToken()
		w.Header().Add("Set-Cookie", httpx.CookieHeader("op_form", fid))
	}
	csrf := oidc.RandomToken()
	s.forms[fid] = csrf
	return csrf
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request, txID string, failed bool) {
	csrf := s.armForm(r, w)
	httpx.FrameHeaders(w)
	note := ""
	if failed {
		note = "<p>Wrong username or password.</p>"
	}
	body := fmt.Sprintf(`<!doctype html>
<html><head><title>Sign in</title></head><body>
<h1>Sign in</h1>
%s
<form method="post" action="%s/login">
<input type="hidden" name="request_id" value="%s">
<input type="hidden" name="csrf" value="%s">
<label>Username <input name="username" autocomplete="username"></label>
<label>Password <input type="password" name="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button>
</form>
</body></html>
`, note, s.Issuer, httpx.EscapeHTML(txID), httpx.EscapeHTML(csrf))
	httpx.Write(w, http.StatusOK, "text/html; charset=utf-8", []byte(body), nil)
}

func (s *Server) consentForm(w http.ResponseWriter, r *http.Request, txID string, sessionCookie *string) {
	csrf := s.armForm(r, w)
	if sessionCookie != nil {
		w.Header().Add("Set-Cookie", httpx.CookieHeader("op_session", *sessionCookie))
	}
	httpx.FrameHeaders(w)
	s.mu.Lock()
	t := s.tx[txID]
	if t == nil {
		s.mu.Unlock()
		httpx.Write(w, http.StatusBadRequest, "text/plain; charset=utf-8", []byte("csrf check failed\n"), nil)
		return
	}
	clientID := t.ClientID
	redirectURI := t.RedirectURI
	s.mu.Unlock()
	host := ""
	if u, err := url.Parse(redirectURI); err == nil {
		host = u.Host
	}
	body := fmt.Sprintf(`<!doctype html>
<html><head><title>Consent</title></head><body>
<h1>Allow this client?</h1>
<p>client_id %s</p>
<p>redirect host %s</p>
<ul><li>sign-in (openid)</li><li>profile</li><li>email</li></ul>
<form method="post" action="%s/consent">
<input type="hidden" name="request_id" value="%s">
<input type="hidden" name="csrf" value="%s">
<button name="decision" value="allow" type="submit">Allow</button>
<button name="decision" value="deny" type="submit">Deny</button>
</form>
</body></html>
`, httpx.EscapeHTML(clientID), httpx.EscapeHTML(host), s.Issuer, httpx.EscapeHTML(txID), httpx.EscapeHTML(csrf))
	httpx.Write(w, http.StatusOK, "text/html; charset=utf-8", []byte(body), nil)
}

func (s *Server) redirectError(w http.ResponseWriter, errorCode, description string, state *string) {
	v := url.Values{"error": {errorCode}, "error_description": {description}}
	if state != nil && *state != "" {
		v.Set("state", *state)
	}
	httpx.Redirect(w, s.RedirectURI+"?"+v.Encode())
}

func parsePromptValue(value string) ([]string, string) {
	if value == "" {
		return nil, ""
	}
	parts := strings.Split(value, " ")
	if contains(parts, "none") && len(parts) > 1 {
		return nil, "prompt=none cannot be combined with another value"
	}
	return parts, ""
}

func parseMaxAge(value string) (*int, bool) {
	if value == "" {
		return nil, true
	}
	if len(value) > 10 {
		return nil, false
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return nil, false
		}
	}
	n := 0
	for _, c := range value {
		digit := int(c - '0')
		if n > (int(^uint(0)>>1)-digit)/10 {
			return nil, false
		}
		n = n*10 + digit
	}
	return &n, true
}

func basicAuth(header string) (string, string, bool) {
	scheme, rest, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") || rest == "" {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(rest)
	if err != nil {
		return "", "", false
	}
	idEnc, secretEnc, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", "", false
	}
	id, err1 := url.QueryUnescape(idEnc)
	secret, err2 := url.QueryUnescape(secretEnc)
	if err1 != nil || err2 != nil {
		return "", "", false
	}
	return id, secret, true
}

func bearer(header string) (string, bool) {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.Contains(token, " ") {
		return "", false
	}
	return token, true
}

func oauthError(w http.ResponseWriter, status int, errorCode string, authenticate bool) {
	log.Printf("op: token rejected %s", errorCode)
	h := http.Header{"Cache-Control": {"no-store"}, "Pragma": {"no-cache"}}
	if authenticate {
		h.Set("WWW-Authenticate", `Basic realm="op"`)
	}
	writeJSON(w, status, map[string]any{"error": errorCode}, h)
}

func writeJSON(w http.ResponseWriter, status int, doc any, extra http.Header) {
	body, err := json.Marshal(doc)
	if err != nil {
		http.Error(w, "encode", http.StatusInternalServerError)
		return
	}
	httpx.Write(w, status, "application/json", body, extra)
}

func containsOpenID(scope string) bool {
	for _, p := range strings.Split(scope, " ") {
		if p == "openid" {
			return true
		}
	}
	return false
}

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
