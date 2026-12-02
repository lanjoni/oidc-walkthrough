package oidc

import "encoding/base64"

// Base64url without padding, RFC 7515 section 2.
func B64URL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func B64URLDecode(text string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(text)
}
