package e2e_test

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/lanjoni/oidc-walkthrough/internal/oidc"
	"github.com/lanjoni/oidc-walkthrough/internal/op"
	"github.com/lanjoni/oidc-walkthrough/internal/rp"
)

func TestAuthorizationCodeFlow(t *testing.T) {
	const (
		user     = "jane"
		password = "e2e-password"
		secret   = "e2e-client-secret"
	)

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
	opSrv, err := op.New(opTS.URL, user, password, secret, redirect)
	if err != nil {
		t.Fatal(err)
	}
	opHandler = opSrv.Handler()

	rpSrv, err := rp.New(opTS.URL, secret, redirect)
	if err != nil {
		t.Fatal(err)
	}
	rpHandler = rpSrv.Handler()

	jar := map[string]string{}

	status, _, body := get(t, opTS.URL+"/.well-known/openid-configuration", jar)
	if status != 200 {
		t.Fatalf("discovery %d", status)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["issuer"] != opTS.URL {
		t.Fatalf("issuer %v", doc["issuer"])
	}

	status, hdr, body := get(t, rpTS.URL+"/login", jar)
	if status != 302 {
		t.Fatalf("rp login %d %s", status, body)
	}
	authURL := hdr.Get("Location")

	status, _, body = get(t, authURL, jar)
	if status != 200 {
		t.Fatalf("authorize %d", status)
	}
	html := string(body)
	reqID := mustHidden(t, html, "request_id")
	csrf := mustHidden(t, html, "csrf")
	posted := url.Values{
		"request_id": {reqID},
		"csrf":       {csrf},
		"username":   {user},
		"password":   {password},
	}.Encode()
	status, _, body = postForm(t, opTS.URL+"/login", posted, jar)
	if status != 200 || !strings.Contains(string(body), "Allow") {
		t.Fatalf("login %d %s", status, body)
	}
	html = string(body)
	reqID = mustHidden(t, html, "request_id")
	csrf = mustHidden(t, html, "csrf")
	posted = url.Values{
		"request_id": {reqID},
		"csrf":       {csrf},
		"decision":   {"allow"},
	}.Encode()
	status, hdr, body = postForm(t, opTS.URL+"/consent", posted, jar)
	if status != 302 {
		t.Fatalf("consent %d %s", status, body)
	}
	loc := hdr.Get("Location")
	if !strings.HasPrefix(loc, redirect+"?") {
		t.Fatalf("redirect %s", loc)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	code := u.Query().Get("code")

	// Wrong PKCE verifier is rejected and must not consume the code.
	bad := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirect},
		"client_id":     {rp.ClientID},
		"code_verifier": {strings.Repeat("a", 43)},
	}.Encode()
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(
		url.QueryEscape(rp.ClientID)+":"+url.QueryEscape(secret),
	))
	status, thdr, body := post(t, opTS.URL+"/token", http.Header{
		"Content-Type":  {"application/x-www-form-urlencoded"},
		"Authorization": {basic},
	}, bad, jar)
	var errDoc map[string]any
	_ = json.Unmarshal(body, &errDoc)
	if status != 400 || errDoc["error"] != "invalid_grant" {
		t.Fatalf("bad pkce %d %s", status, body)
	}
	if !strings.Contains(strings.ToLower(thdr.Get("Cache-Control")), "no-store") {
		t.Fatalf("cache-control %s", thdr.Get("Cache-Control"))
	}

	status, _, body = get(t, loc, jar)
	if status != 200 {
		t.Fatalf("callback %d %s", status, body)
	}
	page := string(body)
	for _, needle := range []string{
		op.Sub,
		op.Name,
		op.Email,
		"true",
		opTS.URL,
		rp.ClientID,
		"ID token checked: signature, iss, aud, exp, iat, nonce, at_hash.",
	} {
		if !strings.Contains(page, needle) {
			t.Fatalf("success page missing %q\n%s", needle, page)
		}
	}
}

func get(t *testing.T, rawURL string, jar map[string]string) (int, http.Header, []byte) {
	t.Helper()
	return do(t, http.MethodGet, rawURL, nil, "", jar)
}

func postForm(t *testing.T, rawURL, body string, jar map[string]string) (int, http.Header, []byte) {
	t.Helper()
	return do(t, http.MethodPost, rawURL, http.Header{
		"Content-Type": {"application/x-www-form-urlencoded"},
	}, body, jar)
}

func post(t *testing.T, rawURL string, hdr http.Header, body string, jar map[string]string) (int, http.Header, []byte) {
	t.Helper()
	return do(t, http.MethodPost, rawURL, hdr, body, jar)
}

func do(t *testing.T, method, rawURL string, hdr http.Header, body string, jar map[string]string) (int, http.Header, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, rdr)
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range hdr {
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
		if ok && jar != nil {
			jar[name] = value
		}
	}
	return resp.StatusCode, resp.Header, payload
}

func mustHidden(t *testing.T, html, name string) string {
	t.Helper()
	needle := `name="` + name + `" value="`
	i := strings.Index(html, needle)
	if i < 0 {
		t.Fatalf("field %s missing", name)
	}
	rest := html[i+len(needle):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		t.Fatalf("field %s unclosed", name)
	}
	return rest[:end]
}

func TestTamperedSignatureRejected(t *testing.T) {
	key, kid, jwk, err := oidc.NewRSA()
	if err != nil {
		t.Fatal(err)
	}
	token, err := oidc.SignJWT(key, kid, map[string]any{
		"iss": "http://op",
		"sub": "s",
		"aud": "c",
	})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := oidc.PublicKeyFromJWK(jwk)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	payload := []byte(parts[1])
	payload[len(payload)-1] ^= 1
	bad := parts[0] + "." + string(payload) + "." + parts[2]
	_, err = oidc.VerifyRS256(pub, bad)
	r, ok := err.(oidc.Rejected)
	if !ok || r.Check != "signature" {
		t.Fatalf("got %v", err)
	}
}
