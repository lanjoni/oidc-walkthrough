package oidc

import "testing"

func TestS256AppendixB(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	want := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := S256CodeChallenge(verifier); got != want {
		t.Fatalf("challenge %q", got)
	}
}

func TestAtHash(t *testing.T) {
	token := "SlAV32hkKG"
	want := "rXH7QWVTZnXYCou_6Vdpfg"
	got := MustAtHash(token)
	if got != want {
		t.Fatalf("at_hash %q", got)
	}
	if len(got) != 22 {
		t.Fatalf("len %d", len(got))
	}
}

func TestClaims(t *testing.T) {
	good := map[string]any{
		"iss":   "https://op.example",
		"sub":   "248289761001",
		"aud":   "walkthrough-rp",
		"exp":   float64(1_700_000_600),
		"iat":   float64(1_700_000_000),
		"nonce": "nonce-value",
	}
	sub, err := CheckIDTokenClaims(good, "https://op.example", "walkthrough-rp", "nonce-value", 1_700_000_100, 60)
	if err != nil || sub != "248289761001" {
		t.Fatalf("good: %v %q", err, sub)
	}
	if err := CheckJOSEHeader(map[string]any{"alg": "RS256", "kid": "walkthrough-1", "typ": "JWT"}); err != nil {
		t.Fatal(err)
	}
	expectReject(t, "iss", func() error {
		c := copyMap(good)
		c["iss"] = "https://attacker.example"
		_, err := CheckIDTokenClaims(c, "https://op.example", "walkthrough-rp", "nonce-value", 1_700_000_100, 60)
		return err
	})
	expectReject(t, "aud", func() error {
		c := copyMap(good)
		c["aud"] = []any{"walkthrough-rp", "other-client"}
		_, err := CheckIDTokenClaims(c, "https://op.example", "walkthrough-rp", "nonce-value", 1_700_000_100, 60)
		return err
	})
	expectReject(t, "exp", func() error {
		_, err := CheckIDTokenClaims(good, "https://op.example", "walkthrough-rp", "nonce-value", 1_700_000_600+60, 60)
		return err
	})
	expectReject(t, "nonce", func() error {
		c := copyMap(good)
		c["nonce"] = "other"
		_, err := CheckIDTokenClaims(c, "https://op.example", "walkthrough-rp", "nonce-value", 1_700_000_100, 60)
		return err
	})
	expectReject(t, "alg", func() error {
		return CheckJOSEHeader(map[string]any{"alg": "none", "kid": "walkthrough-1"})
	})
	expectReject(t, "header-parameter", func() error {
		return CheckJOSEHeader(map[string]any{
			"alg": "RS256", "kid": "walkthrough-1", "jku": "https://attacker.example/jwks",
		})
	})
}

func expectReject(t *testing.T, check string, fn func() error) {
	t.Helper()
	err := fn()
	r, ok := err.(Rejected)
	if !ok || r.Check != check {
		t.Fatalf("expected %s, got %v", check, err)
	}
}

func copyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
