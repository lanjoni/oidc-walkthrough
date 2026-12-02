# 06. JWKS and signature verification

Previous: [05 ID token](05-id-token.md) · next: [07 Access token and ID token](07-access-token-and-id-token.md)

The ID token's signature is what makes the claims the OP's statement. The key comes from the OP's JWK Set, which the RP fetches from `jwks_uri` in the discovery document. The token does not carry the key.

Core section 10.1: for an asymmetric signature the private key MUST correspond to a public key published in the sender's JWK Set. If that set has more than one key, the header MUST include `kid`. The key's use MUST support signing. Core section 2: ID tokens SHOULD NOT use the `x5u`, `x5c`, `jku`, or `jwk` header parameters. References to keys are communicated ahead of time, by discovery. This implementation rejects a token that carries those parameters, so the fetch URL cannot be replaced by the token under verification.

## The JWK Set

RFC 7517 section 5. A JSON object with a `keys` array. Discovery section 3: `jwks_uri` is REQUIRED, it is `https`, and the document MUST NOT contain private or symmetric keys. When a set contains both signing and encryption keys, every key MUST say `use`. This set contains one signing key, and it still says `use`, so a second key added later cannot be ambiguous.

```http
GET /jwks HTTP/1.1
Host: op.example
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: public, max-age=300

{
  "keys": [
    {
      "kty": "RSA",
      "use": "sig",
      "alg": "RS256",
      "kid": "walkthrough-1",
      "n": "BASE64URL_MODULUS",
      "e": "AQAB"
    }
  ]
}
```

`n` and `e` are the public modulus and exponent, base64url without padding (RFC 7518 section 6.3). `e` = `AQAB` is 65537, the usual RSA exponent. `n` is generated with the key. It is not a constant in this spec, and publishing a sample private key next to a sample `n` would be a key. Generate the pair at startup.

`kid` is a stable identifier for this public key, not a secret. This toy uses the base64url of the SHA-256 of `n`. Any unique string works, as long as it changes when the key changes and matches the `kid` header of tokens that key signs.

`Cache-Control` lets the RP cache the set. The value is an implementation choice. The rotation rule below is what makes a long cache safe.

## Signing

RS256 is RSASSA-PKCS1-v1_5 using SHA-256 (RFC 7518 section 3.3). The JWS signing input is the ASCII octets of

```text
BASE64URL(header) || "." || BASE64URL(payload)
```

with no padding on either segment (RFC 7515 section 2 and section 5.1). The third segment is the signature over that input, also base64url without padding.

The OP signs with the private key. The private key is not in the JWK Set, not in the token, and not on disk under this spec.

`alg` is taken from the header only after the RP has decided which algorithms it accepts. The accepted list is `RS256`. The RP does not switch to HMAC because the header said `HS256`. HS256 in OIDC is a MAC over the token using the octets of the UTF-8 client secret (Core 3.1.3.7 step 8 and section 10.1). A library that instead lets the token pick the algorithm will also accept a different forgery that needs no secret: the attacker sets `alg` to `HS256` and uses the OP's published RSA public key as the HMAC key, and the library verifies the MAC with the same key bytes it would have used for RS256. RFC 8725 section 3.1 is this class of failure. The fix this RP uses: the allow-list is fixed before the token is consulted for an algorithm, and the key type has to be RSA because the allow-list is RS256.

`none` is rejected the same way. Core permits `none` for the code flow only if the client registered it. This client did not. Discovery requires `id_token_signing_alg_values_supported` to include `RS256` and forbids using `none` unless no ID token is returned from the authorization endpoint. The code flow meets that second condition, which is why registration is the remaining gate. This toy's discovery document lists only `RS256`.

## Verification

1. Fetch the JWK Set from the `jwks_uri` discovered for the expected issuer, over TLS, if it is not cached. The fetch URL is the one from discovery. It is not read from the token.
2. Select the key whose `kid` equals the header `kid`, whose `kty` is `RSA`, whose `use` is absent or `sig`, and whose `alg` is absent or `RS256`. Zero matches or more than one match: reject. Do not try the other keys.
3. Verify RS256 over the JWS signing input. Failure rejects the token. The comparison of the signature is constant-time inside the cryptographic library; Core section 16.12 asks implementations not to return at the first mismatched octet of a MAC or a decrypted value. This toy verifies with `rsa.VerifyPKCS1v15` in `internal/oidc/jwt.go`. A production RP can use a maintained JWT library as long as the `alg` allow-list and `jwks_uri` key selection stay under the client's control.
4. Then, and only then, parse the payload as JSON and apply chapter 05.

If `kid` is not in the cached set, refetch `jwks_uri` once and select again. Core section 10.1.1: the verifier refetches when it sees an unfamiliar `kid`, and the publisher keeps a retired key in the set for a while so tokens still inside `exp` survive rotation. This OP has one key and rotates by restart, which drops the old key. Tokens from before the restart fail. That is acceptable for the toy and is not acceptable for an OP with users in the middle of a login. The refetch-once rule is what the RP already needs the day it talks to a real OP.

A second refetch inside the same request, after the first refetch missed, is a loop an attacker can aim at `jwks_uri`. One refetch per validation is the rule.

## What the RP does not do

- It does not verify with a key shipped inside the repository for `op.example`. The key is fetched from the issuer that survived chapter 09.
- It does not call a third-party "token debug" HTTP endpoint with the ID token as the validation step. That sends the user's token to whoever runs the endpoint. Local verification against `jwks_uri` is the whole check.
- It does not treat a matching `kid` as authentication. `kid` is a lookup hint. The signature is the check.

## Sources

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 2, 3.1.3.7, 10, 10.1, 10.1.1, 16.12
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html), section 3 (`jwks_uri`, `id_token_signing_alg_values_supported`)
- [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517), section 5
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), sections 2, 5.1
- [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518), sections 3.3, 6.3
- [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725), section 3.1
