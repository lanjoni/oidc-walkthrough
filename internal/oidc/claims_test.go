package oidc

import "testing"

func TestCheckIDTokenClaims(t *testing.T) {
	const (
		issuer   = "https://op.example"
		clientID = "walkthrough-rp"
		nonce    = "nonce-value"
		now      = int64(1_700_000_100)
		skew     = int64(60)
	)
	good := map[string]any{
		"iss":   issuer,
		"sub":   "248289761001",
		"aud":   clientID,
		"exp":   float64(1_700_000_600),
		"iat":   float64(1_700_000_000),
		"nonce": nonce,
	}

	sub, err := CheckIDTokenClaims(good, issuer, clientID, nonce, now, skew)
	if err != nil || sub != "248289761001" {
		t.Fatalf("good: %v %q", err, sub)
	}

	tests := []struct {
		name  string
		check string
		mut   func(map[string]any) map[string]any
		now   int64
		nonce string
	}{
		{
			name:  "wrong iss",
			check: "iss",
			mut:   func(c map[string]any) map[string]any { c["iss"] = "https://attacker.example"; return c },
			now:   now, nonce: nonce,
		},
		{
			name:  "wrong aud",
			check: "aud",
			mut:   func(c map[string]any) map[string]any { c["aud"] = "other-client"; return c },
			now:   now, nonce: nonce,
		},
		{
			name:  "aud with extra audience",
			check: "aud",
			mut: func(c map[string]any) map[string]any {
				c["aud"] = []any{clientID, "other-client"}
				return c
			},
			now: now, nonce: nonce,
		},
		{
			name:  "missing aud",
			check: "aud",
			mut:   func(c map[string]any) map[string]any { delete(c, "aud"); return c },
			now:   now, nonce: nonce,
		},
		{
			name:  "empty aud",
			check: "aud",
			mut:   func(c map[string]any) map[string]any { c["aud"] = ""; return c },
			now:   now, nonce: nonce,
		},
		{
			name:  "expired exp",
			check: "exp",
			mut:   func(c map[string]any) map[string]any { return c },
			now:   1_700_000_600 + skew, nonce: nonce,
		},
		{
			name:  "future iat beyond skew",
			check: "iat",
			mut: func(c map[string]any) map[string]any {
				c["iat"] = float64(now + skew + 1)
				return c
			},
			now: now, nonce: nonce,
		},
		{
			name:  "wrong nonce",
			check: "nonce",
			mut:   func(c map[string]any) map[string]any { c["nonce"] = "other"; return c },
			now:   now, nonce: nonce,
		},
		{
			name:  "missing nonce",
			check: "nonce",
			mut:   func(c map[string]any) map[string]any { delete(c, "nonce"); return c },
			now:   now, nonce: nonce,
		},
		{
			name:  "nonce mismatch vs expected",
			check: "nonce",
			mut:   func(c map[string]any) map[string]any { return c },
			now:   now, nonce: "expected-other",
		},
		{
			name:  "wrong azp",
			check: "azp",
			mut: func(c map[string]any) map[string]any {
				c["azp"] = "other-client"
				return c
			},
			now: now, nonce: nonce,
		},
		{
			name:  "non-string azp",
			check: "azp",
			mut: func(c map[string]any) map[string]any {
				c["azp"] = 1
				return c
			},
			now: now, nonce: nonce,
		},
	}

	t.Run("matching azp accepted", func(t *testing.T) {
		c := copyMap(good)
		c["azp"] = clientID
		sub, err := CheckIDTokenClaims(c, issuer, clientID, nonce, now, skew)
		if err != nil || sub != "248289761001" {
			t.Fatalf("got %v %q", err, sub)
		}
	})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := CheckIDTokenClaims(tt.mut(copyMap(good)), issuer, clientID, tt.nonce, tt.now, skew)
			r, ok := err.(Rejected)
			if !ok || r.Check != tt.check {
				t.Fatalf("got %v, want %s", err, tt.check)
			}
		})
	}
}

func TestCheckAtHash(t *testing.T) {
	access := "SlAV32hkKG"
	good := map[string]any{"at_hash": MustAtHash(access)}
	if err := CheckAtHash(good, access); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		claims map[string]any
		token  string
	}{
		{"missing", map[string]any{}, access},
		{"wrong", map[string]any{"at_hash": "aaaaaaaaaaaaaaaaaaaaaa"}, access},
		{"empty", map[string]any{"at_hash": ""}, access},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckAtHash(tt.claims, tt.token)
			r, ok := err.(Rejected)
			if !ok || r.Check != "at_hash" {
				t.Fatalf("got %v", err)
			}
		})
	}
}
