# 12. An OIDC ID token and a SPIFFE JWT-SVID

Previous: [11 A real OpenID Provider](11-real-idp.md)

Short on purpose. SPIFFE is the next spec to read, not a feature of this OP.

An ID token and a JWT-SVID are both JWS compact serialization. The same library can check a signature. They are not interchangeable, and a verifier written for one accepts the other only by skipping the checks that give each its meaning.

A JWT-SVID is a workload credential. The [JWT-SVID specification](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md) says `sub` MUST be the SPIFFE ID of the workload the token was issued to (`spiffe://trust-domain/path`). There is no end-user, no browser, no authorization code, no redirect, no `openid` scope, no PKCE, and no UserInfo. A workload asks its local Workload API for a token with an audience, and presents that token to another workload.

Claims the JWT-SVID spec requires the consumer to enforce:

| Field | Where | Rule |
| --- | --- | --- |
| `alg` | Header | One of the asymmetric algorithms in the spec's table. `none` and the HMAC algorithms are not in the table. `kid` and `typ` are the only other header parameters the spec allows (`typ`, if set, is `JWT` or `JOSE`). Any header parameter the spec does not describe MUST NOT be present. |
| `aud` | Claim | One or more values. Reject the token if the audience this verifier identifies as is not one of them. A single audience is the strong recommendation, because a token sent to one audience can be replayed to another audience on the same token. |
| `exp` | Claim | Required. Reject if it is in the past. The spec encourages a short lifetime and sets no numeric maximum. |

`iss` is not one of those required claims. The trust domain is in the SPIFFE ID and in the bundle the verifier already holds for that domain. Fetching keys by reading an issuer URL out of the token is the OIDC discovery pattern. It is not how a JWT-SVID selects keys.

Signing keys are JWK entries in the trust domain's SPIFFE bundle (RFC 7517), with `use` set to `jwt-svid` and `kid` set. The verifier uses only entries with that `use`. An OIDC JWK Set uses `use` = `sig`. A key published for one is not a key for the other, even when `kty` and `alg` match.

The OIDC checks that have no JWT-SVID counterpart are `nonce`, `at_hash`, `azp` = `client_id`, and discovery's issuer string compare. The JWT-SVID checks that have no OIDC counterpart are `sub` being a SPIFFE ID and `use` being `jwt-svid`. `aud` and `exp` are required in both, for the same structural reason (the token is a bearer assertion, so it names its recipient and its expiry) and for different contents of `aud`: a `client_id` in one, a target service in the other.

Validating a JWT-SVID with the chapter 05 function would look for an issuer URL, a client id, and a nonce, find none of them, and reject. Validating an ID token with a JWT-SVID validator would accept it only if `aud` and `exp` happened to satisfy the workload verifier and the signature key happened to be in that trust domain's bundle, which is the confused-deputy case both specs are written to prevent. Keep the two verifiers separate. The bundle and the audience for a JWT-SVID come from the trust domain configuration, the same way `jwks_uri` and `client_id` come from the OP configuration here.

## Sources

- [SPIFFE JWT-SVID](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md), sections 2, 3, 4, 6, 7
- [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)
- [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), section 2
