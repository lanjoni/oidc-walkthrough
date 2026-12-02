package oidc

import (
	"crypto/sha256"
	"fmt"
	"regexp"
)

// Unreserved is the RFC 7636 ABNF for code_verifier / code_challenge.
var Unreserved = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// S256CodeChallenge is BASE64URL-ENCODE(SHA256(ASCII(code_verifier))).
// RFC 7636 section 4.2.
func S256CodeChallenge(codeVerifier string) string {
	sum := sha256.Sum256([]byte(codeVerifier))
	return B64URL(sum[:])
}

// AtHash is the left-most half of SHA-256 of the access token's ASCII octets,
// base64url without padding. Core section 3.1.3.6 (hash steps in 3.2.2.9).
// This toy only signs with RS256.
func AtHash(accessToken string) (string, error) {
	sum := sha256.Sum256([]byte(accessToken))
	return B64URL(sum[:len(sum)/2]), nil
}

// MustAtHash is AtHash for call sites that already know the token is ASCII.
func MustAtHash(accessToken string) string {
	h, err := AtHash(accessToken)
	if err != nil {
		panic(err)
	}
	return h
}

func CheckChallenge(verifier, challenge string) error {
	if !Unreserved.MatchString(verifier) {
		return fmt.Errorf("code_verifier")
	}
	got := S256CodeChallenge(verifier)
	if !Eq(got, challenge) {
		return fmt.Errorf("code_challenge")
	}
	return nil
}
