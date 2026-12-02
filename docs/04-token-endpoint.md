# 04. Token endpoint

Previous: [03 Authorization code](03-authorization-code.md) · next: [05 ID token](05-id-token.md)

The token request is the RP talking to the OP directly. The browser is not in this hop. Core 3.1.3: the RP sends the code and receives an ID token and an access token. The request is RFC 6749 section 4.1.3, plus `code_verifier` from RFC 7636 section 4.5, plus client authentication because this client is confidential (Core section 9, RFC 6749 section 2.3, section 3.2.1).

Two different proofs are on this request.

| Proof | What it demonstrates |
| --- | --- |
| `Authorization: Basic`, client secret | The caller is the registered confidential client. An attacker who stole a code from the browser cannot redeem it at the token endpoint without the secret. |
| `code_verifier` | The caller is the same client instance that sent `code_challenge` on this authorization request. Client authentication does not show that. The legitimate RP will redeem whatever code is delivered to its redirect URI, using its own secret. PKCE is what makes a code injected into that redirect fail. Chapter 10. |

RFC 9700 section 2.1.1: public clients MUST use PKCE. For confidential clients PKCE is RECOMMENDED, because client authentication alone does not stop code injection. This client is confidential and uses both.

## Request

```http
POST /token HTTP/1.1
Host: op.example
Content-Type: application/x-www-form-urlencoded
Authorization: Basic BASE64

grant_type=authorization_code&code=CODE&redirect_uri=https%3A%2F%2Frp.example%2Fcallback&client_id=walkthrough-rp&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
```

`BASE64` is the encoding from RFC 6749 section 2.3.1, not a sample you can reuse. The steps:

1. `application/x-www-form-urlencoded`-encode the `client_id`.
2. Encode the `client_secret` the same way.
3. Concatenate `encoded_id + ":" + encoded_secret`.
4. Base64-encode those octets (standard base64, this header is not base64url).

The encoding in steps 1 and 2 matters when either value contains `+`, `/`, `=`, or `:`. Skipping it produces a header the server parses as a different secret.

The body is form-encoded, not JSON. `POST` is required (RFC 6749 section 4.1.3). A `GET` would put the code and the verifier in a URL.

| Field | Requirement | What it is |
| --- | --- | --- |
| `grant_type` | REQUIRED. `authorization_code` | Which grant. |
| `code` | REQUIRED | The code from chapter 03. |
| `redirect_uri` | REQUIRED here, because the authorization request included it. The value MUST be identical to that request (RFC 6749 section 4.1.3, Core 3.1.3.2). | Stops a code issued for one redirect URI being redeemed with another. |
| `client_id` | REQUIRED if the client is not authenticating. This client is authenticating, so the body field is optional under RFC 6749. This RP sends it anyway. | The OP, if the field is present, checks that it equals the client authenticated by the Basic header. If it is absent, the authenticated client is used. |
| `code_verifier` | REQUIRED by RFC 7636 section 4.5 when the code was issued with a challenge. | The original verifier. The OP recomputes the challenge. The RP deletes it from the transaction after this call. |

## What the OP checks

Core 3.1.3.2, plus RFC 7636 section 4.6. Any failure is a token error (below), not a redirect. The browser is not here.

1. Authenticate the client from the Basic header. Unknown client, bad secret, or missing header: HTTP 401, `WWW-Authenticate: Basic realm="op"`, body error `invalid_client`. RFC 6749 section 5.2 requires 401 when the client attempted the `Authorization` header and it failed.
2. `grant_type` is `authorization_code`. Otherwise `unsupported_grant_type`.
3. The code exists, its hash matches, it is not expired, and it is not marked used. Otherwise `invalid_grant`.
4. The code was issued to this authenticated `client_id`. Otherwise `invalid_grant`.
5. `redirect_uri` is present and identical to the one stored with the code. Otherwise `invalid_grant`.
6. Recompute the challenge with the method stored with the code. For S256 that is `BASE64URL(SHA256(ASCII(code_verifier)))`, compared in constant time to the stored `code_challenge`. Missing verifier, or not equal: `invalid_grant` (RFC 7636 section 4.6).
7. A verifier is accepted only when the code was issued with a challenge (RFC 9700 section 2.1.1, the PKCE downgrade rule). This OP never issues a code without a challenge, so a request cannot shed PKCE by omitting it.
8. The code was issued for an OIDC request, meaning an ID token will be returned (Core 3.1.3.2). This OP's codes all were.

Mark the code used before writing the response. Two requests that arrive together both fail the used check except for one. The one that loses gets `invalid_grant` and no tokens.

If a code that is already used is presented again, the OP denies the request with `invalid_grant` (RFC 6749 section 4.1.2, MUST deny) and revokes the access token issued from the first redemption (the same section, SHOULD revoke). The code record holds the hash of that access token for this reason. The ID token cannot be revoked by this toy; it is a signed assertion that remains valid until `exp`. That is why `exp` is short and why the RP checks `nonce` rather than asking the OP whether the ID token is still good.

## Success response

Core 3.1.3.3. `token_type` MUST be `Bearer` unless some other type was negotiated. None was. The value is case-insensitive. `id_token` is required by OIDC on this response; it is not an RFC 6749 parameter.

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store
Pragma: no-cache

{
  "access_token": "ACCESS_TOKEN",
  "token_type": "Bearer",
  "expires_in": 3600,
  "id_token": "HEADER.PAYLOAD.SIGNATURE"
}
```

RFC 6749 section 5.1 requires `Cache-Control: no-store` and `Pragma: no-cache`. Core's table lists `Cache-Control: no-store`. Send both.

`expires_in` is the access token lifetime in seconds. It says nothing about the ID token. The ID token carries its own `exp`.

There is no `refresh_token`. Core's non-normative example includes one; the parameter is optional, and this toy does not issue it. A client MUST ignore parameters it does not recognize (RFC 6749), so a later OP that adds `refresh_token` does not break a client that follows that rule. This client ignores it and does not store it.

The access token is an opaque string, 32 CSPRNG octets, base64url. The OP stores its hash, `sub`, `client_id`, scope, and expiry. The ID token is built in chapter 05 and signed in chapter 06. `at_hash` is computed over this access token before the response is written, so the two values in the JSON are one pair.

## Error response

RFC 6749 section 5.2. HTTP 400, except 401 for failed client authentication as above. `Content-Type: application/json`, `Cache-Control: no-store`.

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json
Cache-Control: no-store

{"error": "invalid_grant"}
```

Codes this endpoint uses: `invalid_request`, `invalid_client`, `invalid_grant`, `unsupported_grant_type`. `unauthorized_client` and `invalid_scope` do not arise here; the client is fixed at registration and the scope was fixed when the code was issued.

The RP, on any status other than 200 or any body without both `access_token` and `id_token`, discards the body and does not create a session. It then validates the ID token (chapter 05) before it reads `sub` out of it and before it calls UserInfo.

## Sources

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 3.1.3, 3.1.3.1, 3.1.3.2, 3.1.3.3, 3.1.3.4, 9
- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), sections 2.3.1, 3.2.1, 4.1.3, 5.1, 5.2, 10.5
- [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), sections 4.5, 4.6
- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), section 2.1.1
