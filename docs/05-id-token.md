# 05. ID token

Previous: [04 Token endpoint](04-token-endpoint.md) · next: [06 JWKS and signature verification](06-jwks.md)

The ID token is the authentication result. Core section 2: a security token that contains claims about the authentication of an end-user by an authorization server when using a client. It is a JWT (RFC 7519), specifically a JWS in compact serialization (RFC 7515 section 3.1). Three base64url segments separated by `.`:

```text
BASE64URL(header).BASE64URL(payload).BASE64URL(signature)
```

The payload is JSON claims. The signature covers the first two segments. Chapter 06 verifies it. This chapter is the claims and the order the RP checks them. The signature check is step 1 of that order even though the bytes are specified in the next chapter. Doing the rest first teaches a client to trust unsigned JSON.

Core 3.1.3.7 step 6 allows a code-flow client to skip the signature and rely on TLS to the token endpoint. This implementation does not. The allowance covers one hop, the token response. It does not cover the token once the RP has stored it, logged it, or passed it to another process. Chapter 00 records that as a deliberate difference from the spec.

## Header and claims this OP mints

Header:

```json
{"alg": "RS256", "kid": "walkthrough-1", "typ": "JWT"}
```

`kid` is whatever chapter 06 derived for the current key. `walkthrough-1` is a placeholder in this text.

Claims:

```json
{
  "iss": "https://op.example",
  "sub": "248289761001",
  "aud": "walkthrough-rp",
  "exp": 1700000600,
  "iat": 1700000000,
  "auth_time": 1700000000,
  "nonce": "NONCE",
  "at_hash": "rXH7QWVTZnXYCou_6Vdpfg"
}
```

`exp` and `iat` above are illustrations of the shape (Unix seconds, `exp` = `iat` + 600). They are already in the past relative to a clock in 2026, so a client that implements the `exp` check rejects this particular JSON. That is the check working. Core's own non-normative example in section 2 uses `exp` 1311281970 and `iat` 1311280970, which are also in the past. Do not relax `exp` to make a sample token validate.

`at_hash` in the JSON above is the real value for the access token string `SlAV32hkKG` from Core's non-normative token response (section 3.1.3.3), hashed as specified below. `go test ./internal/oidc` recomputes it. It is not a claim from that sample token; Core's sample is a different token, and its signature is not reused here.

## Claims

Core section 2 defines the set used for every flow. Times are NumericDate: a JSON number of seconds since 1970-01-01T00:00:00Z, not milliseconds and not a string. A comparison of millisecond clocks against a seconds `exp` rejects every token or accepts it for geological time, depending on the direction of the mistake.

| Claim | Core | This toy | What the RP checks |
| --- | --- | --- | --- |
| `iss` | REQUIRED. `https` URL, no query, no fragment, case-sensitive. | The discovery issuer, byte for byte. | Equals the issuer the RP sent the browser to. Chapter 10 for the attack. |
| `sub` | REQUIRED. Locally unique inside the issuer, never reassigned, at most 255 ASCII characters, case-sensitive. | `248289761001` | Present, a string, 1 to 255 ASCII characters. The RP does not know the value in advance. It becomes the account key together with `iss`. |
| `aud` | REQUIRED. MUST contain this RP's `client_id`. A single audience MAY be a string; otherwise an array of strings. | The string `walkthrough-rp` | Contains `client_id`. This RP trusts no additional audience, so any other element rejects the token (Core 3.1.3.7 step 3). |
| `exp` | REQUIRED. On or after this time the RP MUST NOT accept the token for authentication. A small leeway, usually no more than a few minutes, is allowed for clock skew. Unrelated to the RP session lifetime. | `iat` + 600 | `now < exp + skew`. This RP's skew is 60 seconds. |
| `iat` | REQUIRED. Time the JWT was issued. | Time of the token response | A number. This RP rejects `iat` more than the skew in the future. Core 3.1.3.7 step 10: the RP can also reject tokens issued too far in the past, so it does not store nonces forever. The acceptable range is client-specific. This RP stores the nonce only for the lifetime of the login transaction, so a separate `iat` window is not required for replay. |
| `auth_time` | REQUIRED if `max_age` was requested or `auth_time` was an essential claim. Otherwise OPTIONAL. | Always sent. Time of the password authentication, not of consent and not of the token request. | Not compared on the default path, because this client did not send `max_age`. Present so a later client can. |
| `nonce` | If the request sent one, the OP MUST include it unmodified, and the client MUST check equality. The client SHOULD detect replay. Case-sensitive. | Always sent, because this client always requests it. | Equals the nonce stored for this transaction. One use: delete the transaction as part of accepting it, so a second presentation of the same ID token finds no stored nonce. |
| `azp` | OPTIONAL. Authorized party. If present, MUST be the client id of that party. Core says it only occurs when extensions are used, and encourages implementations that do not use those extensions to ignore it. | Not sent. | If present, this RP requires it to equal `client_id` (Core 3.1.3.7 step 5, SHOULD). Keycloak sends `azp`. Ignoring an unexpected `azp` is what Core encourages; checking it when present is also conformant and is what this RP does. |
| `at_hash` | OPTIONAL on the code flow (Core 3.1.3.6). | Always sent. | Checked. See below. |

Other claims, if a future OP includes them, are ignored unless a chapter in this repo gives them a check. `email` inside an ID token would be a claim this OP does not mint; a client that starts trusting it has to treat it as unauthenticated profile data that skipped UserInfo. This client does not read profile claims from the ID token.

`acr` and `amr` are defined in Core section 2 and are not used here. `acr` values have no meaning until the RP and the OP agree on a vocabulary. Do not treat a string you do not have an agreement about as an authentication-strength decision.

## `at_hash`

Core 3.1.3.6. Hash the ASCII octets of the access token value with the hash paired with the ID token's `alg`. For RS256 that hash is SHA-256 (JWA). Take the left half of the digest (16 octets for SHA-256). Base64url-encode it, no padding.

```text
at_hash = BASE64URL( SHA-256(ASCII(access_token))[:16] )
```

For `access_token` = `SlAV32hkKG` the result is `rXH7QWVTZnXYCou_6Vdpfg`.

The RP computes that over the `access_token` in the same token response and compares it to the claim. A mismatch means the access token and the ID token are not one response. The RP discards both. Core 3.1.3.8 says the client MAY do this check on the code flow. This client does it on every response, and rejects the response when the claim is absent, because this profile's OP always sends it. A client pointed at a real OP in chapter 11 must accept a missing `at_hash`: the claim is optional in the spec, and an OP that omits it is conformant. The check, when the claim is present, stays.

## Validation order

The RP does this before creating a session and before calling UserInfo. Failure at any step stops the login and discards both tokens. `internal/oidc` implements the comparisons in steps 2 through 8 and the header rules; step 1 (signature) is in `internal/oidc/jwt.go`.

1. Read the header. `alg` is `RS256`. Anything else, including `none`, rejects. Verify the signature with the key from chapter 06. Do not accept a header that contains `jku`, `jwk`, `x5u`, `x5c`, or `crit`.
2. `iss` equals the expected issuer.
3. `aud` contains `client_id` and contains nothing else this client does not trust.
4. If `azp` is present, it equals `client_id`.
5. `exp` is in the future, plus the 60 second skew.
6. `iat` is a number and not more than the skew in the future.
7. `nonce` is present and equals the stored nonce.
8. `sub` is present and is 1 to 255 ASCII characters.
9. `at_hash` is present and matches the access token in this response.

Core's list is 3.1.3.7. The differences, all recorded in chapter 00: this client does not take the TLS shortcut in step 6 of that list, it requires `nonce` and `at_hash`, and it rejects extra audiences rather than keeping a trust list.

Decryption (Core 3.1.3.7 step 1) does not apply. This OP does not encrypt ID tokens, and this client did not register an encryption algorithm. An encrypted token (five JWE segments, or a nested JWT) is rejected.

## What the RP does with a token that passed

It records a session for (`iss`, `sub`) and deletes the login transaction, including the nonce and the verifier. The session lifetime is the RP's own: until the RP process exits, in this toy. It is not extended by presenting the same ID token again, because the nonce is gone.

The ID token is not put in a cookie, not sent to UserInfo, and not sent to any other API. Chapter 07.

## Sources

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 2, 3.1.3.6, 3.1.3.7, 3.1.3.8, 3.2.2.9, 5.7
- [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519), sections 2, 4.1
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), sections 2, 3.1
- [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518), section 3.3
