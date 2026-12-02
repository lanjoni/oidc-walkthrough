package oidc

import (
	"strings"
	"testing"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	key, kid, jwk, err := NewRSA()
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"iss": "https://op.example",
		"sub": "248289761001",
		"aud": "walkthrough-rp",
		"exp": int64(1_700_000_600),
		"iat": int64(1_700_000_000),
	}
	token, err := SignJWT(key, kid, claims)
	if err != nil {
		t.Fatal(err)
	}
	if parts := strings.Split(token, "."); len(parts) != 3 {
		t.Fatalf("segments %d", len(parts))
	}
	header, err := HeaderUntrusted(token)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckJOSEHeader(header); err != nil {
		t.Fatal(err)
	}
	if header["kid"] != kid || header["alg"] != "RS256" {
		t.Fatalf("header %#v", header)
	}
	pub, err := PublicKeyFromJWK(jwk)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyRS256(pub, token)
	if err != nil {
		t.Fatal(err)
	}
	if got["iss"] != "https://op.example" || got["sub"] != "248289761001" {
		t.Fatalf("claims %#v", got)
	}
}

func TestVerifyRejects(t *testing.T) {
	key, kid, jwk, err := NewRSA()
	if err != nil {
		t.Fatal(err)
	}
	other, _, otherJWK, err := NewRSA()
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"iss": "https://op.example", "sub": "s", "aud": "c"}
	token, err := SignJWT(key, kid, claims)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := PublicKeyFromJWK(jwk)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := PublicKeyFromJWK(otherJWK)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		check string
		fn    func() error
	}{
		{
			name:  "tampered payload",
			check: "signature",
			fn: func() error {
				p := strings.Split(token, ".")
				payload := []byte(p[1])
				payload[len(payload)-1] ^= 1
				_, err := VerifyRS256(pub, p[0]+"."+string(payload)+"."+p[2])
				return err
			},
		},
		{
			name:  "tampered signature",
			check: "signature",
			fn: func() error {
				p := strings.Split(token, ".")
				sig := []byte(p[2])
				sig[0] ^= 1
				_, err := VerifyRS256(pub, p[0]+"."+p[1]+"."+string(sig))
				return err
			},
		},
		{
			name:  "wrong key",
			check: "signature",
			fn: func() error {
				_, err := VerifyRS256(otherPub, token)
				return err
			},
		},
		{
			name:  "wrong kid key",
			check: "signature",
			fn: func() error {
				tok, err := SignJWT(other, kid, claims)
				if err != nil {
					return err
				}
				_, err = VerifyRS256(pub, tok)
				return err
			},
		},
		{
			name:  "alg none",
			check: "alg",
			fn: func() error {
				return CheckJOSEHeader(map[string]any{"alg": "none", "kid": kid})
			},
		},
		{
			name:  "unexpected alg",
			check: "alg",
			fn: func() error {
				return CheckJOSEHeader(map[string]any{"alg": "HS256", "kid": kid})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.fn()
			r, ok := err.(Rejected)
			if !ok || r.Check != tt.check {
				t.Fatalf("got %v, want %s", err, tt.check)
			}
		})
	}
}

func TestHeaderRejectsMissingKid(t *testing.T) {
	err := CheckJOSEHeader(map[string]any{"alg": "RS256"})
	r, ok := err.(Rejected)
	if !ok || r.Check != "kid" {
		t.Fatalf("got %v", err)
	}
}
