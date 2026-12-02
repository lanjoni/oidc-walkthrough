package oidc

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"os"
)

// RandomToken returns 32 CSPRNG octets as base64url (43 unreserved characters).
func RandomToken() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return B64URL(buf)
}

func SHA256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// Eq reports whether left and right are equal. Digests are compared so a
// length mismatch cannot short-circuit before a constant-time step — needed
// for client_secret and password checks (docs/02, docs/04).
func Eq(left, right string) bool {
	sumL := sha256.Sum256([]byte(left))
	sumR := sha256.Sum256([]byte(right))
	return subtle.ConstantTimeCompare(sumL[:], sumR[:]) == 1
}

func Env(name string) (string, error) {
	value := os.Getenv(name)
	if value == "" {
		return "", fmt.Errorf("%s is required and empty", name)
	}
	return value, nil
}
