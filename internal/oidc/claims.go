package oidc

import (
	"fmt"
	"unicode"
)

// Rejected names which ID-token check failed. docs/05-id-token.md.
type Rejected struct {
	Check string
}

func (e Rejected) Error() string { return e.Check }

// CheckJOSEHeader enforces this toy's header rules. docs/06-jwks.md.
func CheckJOSEHeader(header map[string]any) error {
	alg, _ := header["alg"].(string)
	if alg != "RS256" {
		return Rejected{Check: "alg"}
	}
	kid, _ := header["kid"].(string)
	if kid == "" {
		return Rejected{Check: "kid"}
	}
	if typ, ok := header["typ"]; ok {
		s, ok := typ.(string)
		if !ok || s != "JWT" {
			return Rejected{Check: "typ"}
		}
	}
	for _, name := range []string{"jku", "jwk", "x5u", "x5c", "crit"} {
		if _, ok := header[name]; ok {
			return Rejected{Check: "header-parameter"}
		}
	}
	return nil
}

// CheckIDTokenClaims compares claims to the RP transaction. Does not check
// at_hash, the signature, or auth_time. Returns sub.
func CheckIDTokenClaims(claims map[string]any, issuer, clientID, nonce string, now, skewSeconds int64) (string, error) {
	iss, _ := claims["iss"].(string)
	if !Eq(iss, issuer) {
		return "", Rejected{Check: "iss"}
	}

	audiences, err := audienceList(claims["aud"])
	if err != nil {
		return "", err
	}
	matched := false
	for _, a := range audiences {
		if Eq(a, clientID) {
			matched = true
		} else {
			return "", Rejected{Check: "aud"}
		}
	}
	if !matched {
		return "", Rejected{Check: "aud"}
	}

	if azp, ok := claims["azp"]; ok {
		s, ok := azp.(string)
		if !ok || !Eq(s, clientID) {
			return "", Rejected{Check: "azp"}
		}
	}

	exp, ok := asInt64(claims["exp"])
	if !ok || now >= exp+skewSeconds {
		return "", Rejected{Check: "exp"}
	}
	iat, ok := asInt64(claims["iat"])
	if !ok || iat > now+skewSeconds {
		return "", Rejected{Check: "iat"}
	}

	tokenNonce, _ := claims["nonce"].(string)
	if !Eq(tokenNonce, nonce) {
		return "", Rejected{Check: "nonce"}
	}

	sub, _ := claims["sub"].(string)
	if sub == "" || len(sub) > 255 || !isASCII(sub) {
		return "", Rejected{Check: "sub"}
	}
	return sub, nil
}

func audienceList(aud any) ([]string, error) {
	switch v := aud.(type) {
	case string:
		if v == "" {
			return nil, Rejected{Check: "aud"}
		}
		return []string{v}, nil
	case []any:
		if len(v) == 0 {
			return nil, Rejected{Check: "aud"}
		}
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, Rejected{Check: "aud"}
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, Rejected{Check: "aud"}
	}
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if n != float64(int64(n)) {
			return 0, false
		}
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

func isASCII(s string) bool {
	for _, r := range s {
		if r > unicode.MaxASCII {
			return false
		}
	}
	return true
}

func CheckAtHash(claims map[string]any, accessToken string) error {
	got, ok := claims["at_hash"].(string)
	if !ok || got == "" {
		return Rejected{Check: "at_hash"}
	}
	want := MustAtHash(accessToken)
	if !Eq(got, want) {
		return Rejected{Check: "at_hash"}
	}
	return nil
}

func FmtRejected(err error) string {
	if r, ok := err.(Rejected); ok {
		return r.Check
	}
	return fmt.Sprintf("%v", err)
}
