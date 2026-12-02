package op

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lanjoni/oidc-walkthrough/internal/oidc"
)

const (
	testUser   = "jane"
	testPass   = "test-password"
	testSecret = "test-client-secret"
)

type clock struct {
	t time.Time
}

func (c *clock) now() time.Time { return c.t }

func testOP(t *testing.T, redirect string) (*Server, *httptest.Server, *clock) {
	t.Helper()
	clk := &clock{t: time.Unix(1_700_000_000, 0).UTC()}
	var handler http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	if redirect == "" {
		redirect = "http://127.0.0.1:8081/callback"
	}
	srv, err := New(ts.URL, testUser, testPass, testSecret, redirect)
	if err != nil {
		t.Fatal(err)
	}
	srv.Now = clk.now
	handler = srv.Handler()
	return srv, ts, clk
}

func do(t *testing.T, method, rawURL string, header http.Header, body string, jar map[string]string) (int, http.Header, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, rdr)
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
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
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range resp.Header.Values("Set-Cookie") {
		pair := strings.SplitN(c, ";", 2)[0]
		name, value, ok := strings.Cut(pair, "=")
		if ok {
			if jar == nil {
				continue
			}
			jar[name] = value
		}
	}
	return resp.StatusCode, resp.Header, payload
}

func basic(secret string) string {
	raw := url.QueryEscape(ClientID) + ":" + url.QueryEscape(secret)
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
}

func authorizeQuery(redirect, challenge, method, scope string) string {
	v := url.Values{
		"response_type": {"code"},
		"client_id":     {ClientID},
		"redirect_uri":  {redirect},
		"scope":         {scope},
		"state":         {"state-value"},
		"nonce":         {"nonce-value"},
	}
	if challenge != "" {
		v.Set("code_challenge", challenge)
	}
	if method != "" {
		v.Set("code_challenge_method", method)
	}
	return v.Encode()
}

func hidden(t *testing.T, html, name string) string {
	t.Helper()
	needle := `name="` + name + `" value="`
	i := strings.Index(html, needle)
	if i < 0 {
		t.Fatalf("field %s missing in %s", name, html[:min(200, len(html))])
	}
	rest := html[i+len(needle):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		t.Fatalf("field %s unclosed", name)
	}
	return rest[:end]
}

func loginAndCode(t *testing.T, ts *httptest.Server, redirect, verifier string) string {
	t.Helper()
	jar := map[string]string{}
	challenge := oidc.S256CodeChallenge(verifier)
	status, _, body := do(t, http.MethodGet, ts.URL+"/authorize?"+authorizeQuery(redirect, challenge, "S256", "openid profile email"), nil, "", jar)
	if status != 200 {
		t.Fatalf("authorize %d %s", status, body)
	}
	html := string(body)
	reqID := hidden(t, html, "request_id")
	csrf := hidden(t, html, "csrf")
	posted := url.Values{
		"request_id": {reqID},
		"csrf":       {csrf},
		"username":   {testUser},
		"password":   {testPass},
	}.Encode()
	status, _, body = do(t, http.MethodPost, ts.URL+"/login", http.Header{
		"Content-Type": {"application/x-www-form-urlencoded"},
	}, posted, jar)
	if status != 200 || !strings.Contains(string(body), "Allow") {
		t.Fatalf("login %d %s", status, body)
	}
	html = string(body)
	reqID = hidden(t, html, "request_id")
	csrf = hidden(t, html, "csrf")
	posted = url.Values{
		"request_id": {reqID},
		"csrf":       {csrf},
		"decision":   {"allow"},
	}.Encode()
	status, hdr, body := do(t, http.MethodPost, ts.URL+"/consent", http.Header{
		"Content-Type": {"application/x-www-form-urlencoded"},
	}, posted, jar)
	if status != 302 {
		t.Fatalf("consent %d %s", status, body)
	}
	loc := hdr.Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatalf("no code in %s", loc)
	}
	return code
}

func tokenForm(code, redirect, verifier string) string {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirect},
		"client_id":     {ClientID},
		"code_verifier": {verifier},
	}.Encode()
}

func TestDiscoveryFields(t *testing.T) {
	_, ts, _ := testOP(t, "")
	status, _, body := do(t, http.MethodGet, ts.URL+"/.well-known/openid-configuration", nil, "", nil)
	if status != 200 {
		t.Fatalf("status %d", status)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	checks := map[string]string{
		"issuer":                 ts.URL,
		"authorization_endpoint": ts.URL + "/authorize",
		"token_endpoint":         ts.URL + "/token",
		"userinfo_endpoint":      ts.URL + "/userinfo",
		"jwks_uri":               ts.URL + "/jwks",
	}
	for k, want := range checks {
		if got, _ := doc[k].(string); got != want {
			t.Fatalf("%s=%v want %s", k, doc[k], want)
		}
	}
	if !stringSliceHas(doc["code_challenge_methods_supported"], "S256") {
		t.Fatalf("S256 missing: %v", doc["code_challenge_methods_supported"])
	}
	if !stringSliceHas(doc["id_token_signing_alg_values_supported"], "RS256") {
		t.Fatalf("RS256 missing: %v", doc["id_token_signing_alg_values_supported"])
	}
	if !stringSliceHas(doc["response_types_supported"], "code") {
		t.Fatalf("code missing: %v", doc["response_types_supported"])
	}
}

func TestJWKSPublishesSigningKey(t *testing.T) {
	srv, ts, _ := testOP(t, "")
	status, _, body := do(t, http.MethodGet, ts.URL+"/jwks", nil, "", nil)
	if status != 200 {
		t.Fatalf("status %d", status)
	}
	var doc struct {
		Keys []oidc.JWK `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Keys) != 1 {
		t.Fatalf("keys %d", len(doc.Keys))
	}
	k := doc.Keys[0]
	if k.Kid != srv.kid || k.Alg != "RS256" || k.Use != "sig" || k.Kty != "RSA" || k.N == "" || k.E == "" {
		t.Fatalf("jwk %#v", k)
	}
	pub, err := oidc.PublicKeyFromJWK(k)
	if err != nil {
		t.Fatal(err)
	}
	token, err := oidc.SignJWT(srv.key, srv.kid, map[string]any{"sub": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oidc.VerifyRS256(pub, token); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorizeRejects(t *testing.T) {
	redirect := "http://rp.example/callback"
	_, ts, _ := testOP(t, redirect)
	verifier := strings.Repeat("a", 43)
	challenge := oidc.S256CodeChallenge(verifier)

	tests := []struct {
		name       string
		query      string
		wantStatus int
		wantBody   string
		wantLocErr string
	}{
		{
			name:       "unknown client_id",
			query:      strings.Replace(authorizeQuery(redirect, challenge, "S256", "openid"), "client_id="+ClientID, "client_id=unknown", 1),
			wantStatus: 400,
			wantBody:   "unknown client or redirect_uri",
		},
		{
			name:       "mismatched redirect_uri",
			query:      authorizeQuery("http://evil.example/cb", challenge, "S256", "openid"),
			wantStatus: 400,
			wantBody:   "unknown client or redirect_uri",
		},
		{
			name:       "missing openid scope",
			query:      authorizeQuery(redirect, challenge, "S256", "profile email"),
			wantStatus: 302,
			wantLocErr: "invalid_request",
		},
		{
			name:       "missing code_challenge",
			query:      authorizeQuery(redirect, "", "S256", "openid"),
			wantStatus: 302,
			wantLocErr: "invalid_request",
		},
		{
			name:       "invalid code_challenge",
			query:      authorizeQuery(redirect, "short", "S256", "openid"),
			wantStatus: 302,
			wantLocErr: "invalid_request",
		},
		{
			name:       "non-S256 method",
			query:      authorizeQuery(redirect, challenge, "plain", "openid"),
			wantStatus: 302,
			wantLocErr: "invalid_request",
		},
		{
			name:       "request parameter",
			query:      authorizeQuery(redirect, challenge, "S256", "openid") + "&request=eyJhbGciOiJub25lIn0.e30.",
			wantStatus: 302,
			wantLocErr: "request_not_supported",
		},
		{
			name:       "request_uri parameter",
			query:      authorizeQuery(redirect, challenge, "S256", "openid") + "&request_uri=https://evil.example/r",
			wantStatus: 302,
			wantLocErr: "request_uri_not_supported",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, hdr, body := do(t, http.MethodGet, ts.URL+"/authorize?"+tt.query, nil, "", nil)
			if status != tt.wantStatus {
				t.Fatalf("status %d body %s", status, body)
			}
			if tt.wantBody != "" && !strings.Contains(string(body), tt.wantBody) {
				t.Fatalf("body %s", body)
			}
			if tt.wantLocErr != "" {
				loc := hdr.Get("Location")
				u, err := url.Parse(loc)
				if err != nil {
					t.Fatal(err)
				}
				if u.Query().Get("error") != tt.wantLocErr {
					t.Fatalf("location %s", loc)
				}
			}
		})
	}
}

func TestTokenRejects(t *testing.T) {
	redirect := "http://rp.example/callback"
	srv, ts, clk := testOP(t, redirect)
	verifier := strings.Repeat("b", 43)

	t.Run("wrong client secret", func(t *testing.T) {
		code := loginAndCode(t, ts, redirect, verifier)
		status, _, body := do(t, http.MethodPost, ts.URL+"/token", http.Header{
			"Content-Type":  {"application/x-www-form-urlencoded"},
			"Authorization": {basic("wrong-secret")},
		}, tokenForm(code, redirect, verifier), nil)
		assertOAuthError(t, status, body, 401, "invalid_client")
	})

	t.Run("wrong client_id in basic", func(t *testing.T) {
		code := loginAndCode(t, ts, redirect, verifier)
		raw := url.QueryEscape("other-client") + ":" + url.QueryEscape(testSecret)
		status, _, body := do(t, http.MethodPost, ts.URL+"/token", http.Header{
			"Content-Type":  {"application/x-www-form-urlencoded"},
			"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(raw))},
		}, tokenForm(code, redirect, verifier), nil)
		assertOAuthError(t, status, body, 401, "invalid_client")
	})

	t.Run("wrong code_verifier", func(t *testing.T) {
		code := loginAndCode(t, ts, redirect, verifier)
		bad := strings.Repeat("c", 43)
		status, _, body := do(t, http.MethodPost, ts.URL+"/token", http.Header{
			"Content-Type":  {"application/x-www-form-urlencoded"},
			"Authorization": {basic(testSecret)},
		}, tokenForm(code, redirect, bad), nil)
		assertOAuthError(t, status, body, 400, "invalid_grant")
	})

	t.Run("reused code", func(t *testing.T) {
		code := loginAndCode(t, ts, redirect, verifier)
		hdr := http.Header{
			"Content-Type":  {"application/x-www-form-urlencoded"},
			"Authorization": {basic(testSecret)},
		}
		status, _, body := do(t, http.MethodPost, ts.URL+"/token", hdr, tokenForm(code, redirect, verifier), nil)
		if status != 200 {
			t.Fatalf("first redeem %d %s", status, body)
		}
		var tok map[string]any
		if err := json.Unmarshal(body, &tok); err != nil {
			t.Fatal(err)
		}
		access, _ := tok["access_token"].(string)
		status, _, body = do(t, http.MethodPost, ts.URL+"/token", hdr, tokenForm(code, redirect, verifier), nil)
		assertOAuthError(t, status, body, 400, "invalid_grant")
		status, _, body = do(t, http.MethodGet, ts.URL+"/userinfo", http.Header{
			"Authorization": {"Bearer " + access},
		}, "", nil)
		if status != 401 {
			t.Fatalf("access token after reuse: %d %s", status, body)
		}
	})

	t.Run("expired code", func(t *testing.T) {
		code := loginAndCode(t, ts, redirect, verifier)
		clk.t = clk.t.Add(CodeTTL + time.Second)
		status, _, body := do(t, http.MethodPost, ts.URL+"/token", http.Header{
			"Content-Type":  {"application/x-www-form-urlencoded"},
			"Authorization": {basic(testSecret)},
		}, tokenForm(code, redirect, verifier), nil)
		assertOAuthError(t, status, body, 400, "invalid_grant")
		clk.t = time.Unix(1_700_000_000, 0).UTC()
	})

	t.Run("redirect_uri mismatch", func(t *testing.T) {
		code := loginAndCode(t, ts, redirect, verifier)
		status, _, body := do(t, http.MethodPost, ts.URL+"/token", http.Header{
			"Content-Type":  {"application/x-www-form-urlencoded"},
			"Authorization": {basic(testSecret)},
		}, tokenForm(code, "http://other.example/cb", verifier), nil)
		assertOAuthError(t, status, body, 400, "invalid_grant")
	})

	t.Run("code issued to another client", func(t *testing.T) {
		code := oidc.RandomToken()
		srv.mu.Lock()
		srv.codes[oidc.SHA256Hex(code)] = &codeRec{
			ClientID:            "other-client",
			RedirectURI:         redirect,
			Sub:                 Sub,
			Scope:               []string{"openid"},
			Nonce:               "n",
			AuthTime:            clk.t.Unix(),
			CodeChallenge:       oidc.S256CodeChallenge(verifier),
			CodeChallengeMethod: "S256",
			Expires:             clk.t.Add(CodeTTL),
		}
		srv.mu.Unlock()
		status, _, body := do(t, http.MethodPost, ts.URL+"/token", http.Header{
			"Content-Type":  {"application/x-www-form-urlencoded"},
			"Authorization": {basic(testSecret)},
		}, tokenForm(code, redirect, verifier), nil)
		assertOAuthError(t, status, body, 400, "invalid_grant")
	})
}

func TestUserInfo(t *testing.T) {
	redirect := "http://rp.example/callback"
	_, ts, _ := testOP(t, redirect)
	verifier := strings.Repeat("d", 43)
	code := loginAndCode(t, ts, redirect, verifier)
	status, _, body := do(t, http.MethodPost, ts.URL+"/token", http.Header{
		"Content-Type":  {"application/x-www-form-urlencoded"},
		"Authorization": {basic(testSecret)},
	}, tokenForm(code, redirect, verifier), nil)
	if status != 200 {
		t.Fatalf("token %d %s", status, body)
	}
	var tok map[string]any
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatal(err)
	}
	access, _ := tok["access_token"].(string)

	t.Run("missing bearer", func(t *testing.T) {
		status, _, body := do(t, http.MethodGet, ts.URL+"/userinfo", nil, "", nil)
		if status != 401 {
			t.Fatalf("status %d %s", status, body)
		}
	})
	t.Run("invalid bearer", func(t *testing.T) {
		status, _, body := do(t, http.MethodGet, ts.URL+"/userinfo", http.Header{
			"Authorization": {"Bearer not-a-real-token"},
		}, "", nil)
		if status != 401 {
			t.Fatalf("status %d %s", status, body)
		}
	})
	t.Run("success returns sub", func(t *testing.T) {
		status, hdr, body := do(t, http.MethodGet, ts.URL+"/userinfo", http.Header{
			"Authorization": {"Bearer " + access},
		}, "", nil)
		if status != 200 {
			t.Fatalf("status %d %s", status, body)
		}
		if !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
			t.Fatalf("ct %s", hdr.Get("Content-Type"))
		}
		var claims map[string]any
		if err := json.Unmarshal(body, &claims); err != nil {
			t.Fatal(err)
		}
		if claims["sub"] != Sub {
			t.Fatalf("claims %#v", claims)
		}
	})
}

func assertOAuthError(t *testing.T, status int, body []byte, wantStatus int, wantErr string) {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("status %d body %s", status, body)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["error"] != wantErr {
		t.Fatalf("error %#v", doc)
	}
}

func stringSliceHas(v any, want string) bool {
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

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
