package httpx

import (
	"html"
	"net/http"
	"net/url"
)

// CookieHeader builds Set-Cookie without Secure. The toy speaks http://127.0.0.1;
// a browser drops Secure cookies on an http origin. docs/02-login.md.
func CookieHeader(name, value string) string {
	return name + "=" + value + "; HttpOnly; SameSite=Lax; Path=/"
}

func FrameHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
}

func One(values url.Values, name string) (string, bool) {
	vs := values[name]
	if len(vs) != 1 {
		return "", false
	}
	return vs[0], true
}

func Write(w http.ResponseWriter, status int, contentType string, body []byte, extra http.Header) {
	if extra != nil {
		for k, vs := range extra {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
	}
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func Redirect(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusFound)
}

func Cookies(r *http.Request) map[string]string {
	out := map[string]string{}
	for _, c := range r.Cookies() {
		out[c.Name] = c.Value
	}
	return out
}

func EscapeHTML(s string) string {
	return html.EscapeString(s)
}
