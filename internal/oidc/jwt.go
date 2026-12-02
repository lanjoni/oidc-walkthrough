package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
)

// JWK is the public half published at /jwks. docs/06-jwks.md.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// NewRSA generates a 2048-bit key kept in memory. kid is sha256 of JWK n.
func NewRSA() (*rsa.PrivateKey, string, JWK, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", JWK{}, err
	}
	n := B64URL(key.N.Bytes())
	e := B64URL(big.NewInt(int64(key.E)).Bytes())
	kid := B64URL(sha256SumASCII(n))
	jwk := JWK{Kty: "RSA", Use: "sig", Alg: "RS256", Kid: kid, N: n, E: e}
	return key, kid, jwk, nil
}

func sha256SumASCII(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func PublicKeyFromJWK(jwk JWK) (*rsa.PublicKey, error) {
	nBytes, err := B64URLDecode(jwk.N)
	if err != nil {
		return nil, err
	}
	eBytes, err := B64URLDecode(jwk.E)
	if err != nil {
		return nil, err
	}
	e := new(big.Int).SetBytes(eBytes).Int64()
	if e <= 0 || e > 1<<31-1 {
		return nil, fmt.Errorf("bad e")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(e)}, nil
}

// SignJWT builds a compact JWS with alg RS256. docs/05-id-token.md, docs/06-jwks.md.
func SignJWT(key *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	header := map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"}
	signingInput, err := signingInput(header, claims)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(signingInput)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return string(signingInput) + "." + B64URL(sig), nil
}

// HeaderUntrusted decodes the JOSE header. The signature has not been checked.
func HeaderUntrusted(token string) (map[string]any, error) {
	h, _, _, err := parts(token)
	if err != nil {
		return nil, err
	}
	raw, err := B64URLDecode(h)
	if err != nil {
		return nil, Rejected{Check: "header"}
	}
	var header map[string]any
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, Rejected{Check: "header"}
	}
	return header, nil
}

// VerifyRS256 verifies the signature and returns the claims JSON object.
// Call CheckJOSEHeader first.
func VerifyRS256(pub *rsa.PublicKey, token string) (map[string]any, error) {
	h, p, s, err := parts(token)
	if err != nil {
		return nil, err
	}
	sig, err := B64URLDecode(s)
	if err != nil {
		return nil, Rejected{Check: "signature"}
	}
	signingInput := []byte(h + "." + p)
	sum := sha256.Sum256(signingInput)
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return nil, Rejected{Check: "signature"}
	}
	raw, err := B64URLDecode(p)
	if err != nil {
		return nil, Rejected{Check: "claims"}
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, Rejected{Check: "claims"}
	}
	return claims, nil
}

func parts(token string) (string, string, string, error) {
	var segs [3]string
	start := 0
	n := 0
	for i := 0; i < len(token); i++ {
		if token[i] != '.' {
			continue
		}
		if n >= 2 {
			return "", "", "", Rejected{Check: "serialization"}
		}
		segs[n] = token[start:i]
		n++
		start = i + 1
	}
	if n != 2 {
		return "", "", "", Rejected{Check: "serialization"}
	}
	segs[2] = token[start:]
	if segs[0] == "" || segs[1] == "" || segs[2] == "" {
		return "", "", "", Rejected{Check: "serialization"}
	}
	return segs[0], segs[1], segs[2], nil
}

func signingInput(header, claims map[string]any) ([]byte, error) {
	hb, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	pb, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	return []byte(B64URL(hb) + "." + B64URL(pb)), nil
}
