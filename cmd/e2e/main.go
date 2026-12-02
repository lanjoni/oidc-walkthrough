// One local login, plus a tampered-token check.
//
// Starts the OP and the RP as child processes with a generated password and
// client secret. Those values stay in the child environments.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/lanjoni/oidc-walkthrough/internal/oidc"
)

const (
	opURL    = "http://127.0.0.1:8080"
	rpURL    = "http://127.0.0.1:8081"
	redirect = "http://127.0.0.1:8081/callback"
	user     = "jane"
)

type jar struct {
	values map[string]string
}

func newJar() *jar { return &jar{values: map[string]string{}} }

func (j *jar) store(h http.Header) {
	for _, c := range h.Values("Set-Cookie") {
		pair := strings.SplitN(c, ";", 2)[0]
		name, value, ok := strings.Cut(pair, "=")
		if ok {
			j.values[name] = value
		}
	}
}

func (j *jar) header() string {
	parts := make([]string, 0, len(j.values))
	for k, v := range j.values {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, "; ")
}

func request(method, rawURL string, j *jar, headers map[string]string, body []byte) (int, string, []byte, http.Header, error) {
	var rdr io.Reader
	if body != nil {
		rdr = strings.NewReader(string(body))
	}
	req, err := http.NewRequest(method, rawURL, rdr)
	if err != nil {
		return 0, "", nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if c := j.header(); c != "" {
		req.Header.Set("Cookie", c)
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", nil, nil, err
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "", nil, nil, err
	}
	j.store(resp.Header)
	return resp.StatusCode, resp.Header.Get("Location"), payload, resp.Header, nil
}

func hidden(html, name string) (string, error) {
	needle := `name="` + name + `" value="`
	i := strings.Index(html, needle)
	if i < 0 {
		return "", fmt.Errorf("form field %s not found", name)
	}
	rest := html[i+len(needle):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		return "", fmt.Errorf("form field %s unclosed", name)
	}
	return rest[:end], nil
}

func waitUntil(rawURL string, j *jar) error {
	var last error
	for i := 0; i < 100; i++ {
		status, _, body, _, err := request(http.MethodGet, rawURL, j, nil, nil)
		if err == nil && status == 200 {
			return nil
		}
		if err != nil {
			last = err
		} else {
			last = fmt.Errorf("HTTP %d %q", status, body[:min(120, len(body))])
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for %s: %v", rawURL, last)
}

func tamperCheck() error {
	key, kid, jwk, err := oidc.NewRSA()
	if err != nil {
		return err
	}
	token, err := oidc.SignJWT(key, kid, map[string]any{
		"iss":   "http://127.0.0.1:8080",
		"sub":   "248289761001",
		"aud":   "walkthrough-rp",
		"exp":   int64(4_000_000_000),
		"iat":   int64(1_700_000_000),
		"nonce": "n",
	})
	if err != nil {
		return err
	}
	pub, err := oidc.PublicKeyFromJWK(jwk)
	if err != nil {
		return err
	}
	if _, err := oidc.VerifyRS256(pub, token); err != nil {
		return err
	}
	parts := strings.Split(token, ".")
	payload := parts[1]
	flipped := "A"
	if payload[len(payload)-1] == 'A' {
		flipped = "B"
	}
	bad := parts[0] + "." + payload[:len(payload)-1] + flipped + "." + parts[2]
	_, err = oidc.VerifyRS256(pub, bad)
	r, ok := err.(oidc.Rejected)
	if !ok || r.Check != "signature" {
		return fmt.Errorf("tampered token failed %v, expected signature", err)
	}
	return nil
}

func login(password, clientSecret string) error {
	j := newJar()
	if err := waitUntil(opURL+"/.well-known/openid-configuration", j); err != nil {
		return err
	}
	if err := waitUntil(rpURL+"/", j); err != nil {
		return err
	}
	status, _, body, _, err := request(http.MethodGet, opURL+"/.well-known/openid-configuration", j, nil, nil)
	if err != nil {
		return err
	}
	var document map[string]any
	if err := json.Unmarshal(body, &document); err != nil {
		return err
	}
	if document["issuer"] != opURL {
		return fmt.Errorf("issuer %v", document["issuer"])
	}
	jwksURI, _ := document["jwks_uri"].(string)
	status, _, jwksBody, _, err := request(http.MethodGet, jwksURI, j, nil, nil)
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Errorf("jwks HTTP %d", status)
	}
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(jwksBody, &jwks); err != nil {
		return err
	}
	if jwks.Keys[0]["alg"] != "RS256" || jwks.Keys[0]["use"] != "sig" || jwks.Keys[0]["e"] != "AQAB" {
		return fmt.Errorf("unexpected jwk %v", jwks.Keys[0])
	}
	fmt.Println("e2e: discovery and jwks ok")

	status, location, _, _, err := request(http.MethodGet, rpURL+"/login", j, nil, nil)
	if err != nil {
		return err
	}
	if status != 302 || location == "" {
		return fmt.Errorf("rp /login -> %d %s", status, location)
	}
	fmt.Println("e2e: rp redirected to the authorization endpoint")

	status, _, body, _, err = request(http.MethodGet, location, j, nil, nil)
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Errorf("authorize -> %d", status)
	}
	html := string(body)
	fmt.Println("e2e: op showed the login form")

	reqID, err := hidden(html, "request_id")
	if err != nil {
		return err
	}
	csrf, err := hidden(html, "csrf")
	if err != nil {
		return err
	}
	posted := url.Values{
		"request_id": {reqID},
		"csrf":       {csrf},
		"username":   {user},
		"password":   {password},
	}.Encode()
	status, _, body, _, err = request(http.MethodPost, opURL+"/login", j, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}, []byte(posted))
	if err != nil {
		return err
	}
	if status != 200 || !strings.Contains(string(body), "Allow") {
		return fmt.Errorf("login -> %d %q", status, body[:min(200, len(body))])
	}
	html = string(body)
	fmt.Println("e2e: op showed consent")

	reqID, err = hidden(html, "request_id")
	if err != nil {
		return err
	}
	csrf, err = hidden(html, "csrf")
	if err != nil {
		return err
	}
	posted = url.Values{
		"request_id": {reqID},
		"csrf":       {csrf},
		"decision":   {"allow"},
	}.Encode()
	status, location, body, _, err = request(http.MethodPost, opURL+"/consent", j, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}, []byte(posted))
	if err != nil {
		return err
	}
	if status != 302 || !strings.HasPrefix(location, redirect) {
		return fmt.Errorf("consent -> %d %s %q", status, location, body[:min(200, len(body))])
	}
	fmt.Println("e2e: op redirected to the rp with a code")

	u, err := url.Parse(location)
	if err != nil {
		return err
	}
	code := u.Query().Get("code")
	bad := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirect},
		"client_id":     {"walkthrough-rp"},
		"code_verifier": {strings.Repeat("a", 43)},
	}.Encode()
	basic := base64Basic("walkthrough-rp", clientSecret)
	status, _, body, headers, err := request(http.MethodPost, opURL+"/token", j, map[string]string{
		"Content-Type":  "application/x-www-form-urlencoded",
		"Authorization": basic,
	}, []byte(bad))
	if err != nil {
		return err
	}
	var errDoc map[string]any
	_ = json.Unmarshal(body, &errDoc)
	if status != 400 || errDoc["error"] != "invalid_grant" {
		return fmt.Errorf("bad pkce -> %d %s", status, body)
	}
	if !strings.Contains(strings.ToLower(headers.Get("Cache-Control")), "no-store") {
		return fmt.Errorf("token error missed Cache-Control: no-store")
	}
	fmt.Println("e2e: wrong code_verifier rejected with invalid_grant, code not consumed")

	status, _, body, _, err = request(http.MethodGet, location, j, nil, nil)
	if err != nil {
		return err
	}
	page := string(body)
	if status != 200 {
		return fmt.Errorf("callback -> %d %s", status, page)
	}
	for _, needle := range []string{
		"248289761001",
		"Jane Doe",
		"janedoe@example.com",
		"true",
		opURL,
		"walkthrough-rp",
		"ID token checked: signature, iss, aud, exp, iat, nonce, at_hash.",
	} {
		if !strings.Contains(page, needle) {
			return fmt.Errorf("success page missing %q\n%s", needle, page)
		}
	}
	fmt.Println("e2e: rp accepted the ID token and UserInfo")
	fmt.Println(page)
	return nil
}

func base64Basic(clientID, secret string) string {
	raw := url.QueryEscape(clientID) + ":" + url.QueryEscape(secret)
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
}

func main() {
	if err := tamperCheck(); err != nil {
		fail(err)
	}
	fmt.Println("e2e: tampered signature rejected")

	password := oidc.RandomToken()[:24]
	clientSecret := oidc.RandomToken()
	root, err := os.Getwd()
	if err != nil {
		fail(err)
	}
	// If started from cmd/e2e, walk up to module root.
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(root)
		if parent == root {
			fail(fmt.Errorf("go.mod not found"))
		}
		root = parent
	}
	tmp, err := os.MkdirTemp("", "oidc-e2e-*")
	if err != nil {
		fail(err)
	}
	defer os.RemoveAll(tmp)

	env := append(os.Environ(),
		"TOY_USER="+user,
		"TOY_PASSWORD="+password,
		"TOY_CLIENT_SECRET="+clientSecret,
		"OP_ISSUER="+opURL,
		"CLIENT_ID=walkthrough-rp",
		"CLIENT_SECRET="+clientSecret,
		"REDIRECT_URI="+redirect,
	)
	opBin := filepath.Join(tmp, "op")
	rpBin := filepath.Join(tmp, "rp")
	build := func(out, pkg string) {
		cmd := exec.Command("go", "build", "-o", out, pkg)
		cmd.Dir = root
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fail(fmt.Errorf("go build %s: %w", pkg, err))
		}
	}
	build(opBin, "./cmd/op")
	build(rpBin, "./cmd/rp")

	opLogPath := filepath.Join(tmp, "op.log")
	rpLogPath := filepath.Join(tmp, "rp.log")
	opLog, err := os.Create(opLogPath)
	if err != nil {
		fail(err)
	}
	rpLog, err := os.Create(rpLogPath)
	if err != nil {
		fail(err)
	}

	opCmd := exec.Command(opBin)
	opCmd.Dir = root
	opCmd.Env = env
	opCmd.Stdout = opLog
	opCmd.Stderr = opLog
	rpCmd := exec.Command(rpBin)
	rpCmd.Dir = root
	rpCmd.Env = env
	rpCmd.Stdout = rpLog
	rpCmd.Stderr = rpLog

	if err := opCmd.Start(); err != nil {
		fail(err)
	}
	if err := rpCmd.Start(); err != nil {
		_ = opCmd.Process.Kill()
		fail(err)
	}
	defer func() {
		_ = opCmd.Process.Kill()
		_ = rpCmd.Process.Kill()
		_, _ = opCmd.Process.Wait()
		_, _ = rpCmd.Process.Wait()
		_ = opLog.Close()
		_ = rpLog.Close()
	}()

	// Wait until our children logged that they are listening. Avoids racing a
	// leftover process still bound to the same ports.
	if err := waitLog(opLogPath, "op listening on"); err != nil {
		fail(err)
	}
	if err := waitLog(rpLogPath, "rp listening on"); err != nil {
		fail(err)
	}

	if err := login(password, clientSecret); err != nil {
		_ = opLog.Sync()
		_ = rpLog.Sync()
		opBytes, _ := os.ReadFile(opLogPath)
		rpBytes, _ := os.ReadFile(rpLogPath)
		fmt.Fprintf(os.Stderr, "\n----- op log -----\n%s\n----- rp log -----\n%s\n", opBytes, rpBytes)
		fail(err)
	}
	_ = rpLog.Sync()
	rpBytes, _ := os.ReadFile(rpLogPath)
	if !strings.Contains(string(rpBytes), "rp: accepted iss=") {
		fmt.Fprintf(os.Stderr, "\n----- rp log -----\n%s\n", rpBytes)
		fail(fmt.Errorf("rp log did not record an accepted ID token"))
	}
}

func waitLog(path, needle string) error {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(path)
		if err == nil && strings.Contains(string(b), needle) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	b, _ := os.ReadFile(path)
	return fmt.Errorf("timed out waiting for %q in %s\n%s", needle, path, b)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
