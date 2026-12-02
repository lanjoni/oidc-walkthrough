# 03. Authorization code

Previous: [02 Login and consent](02-login.md) · next: [04 Token endpoint](04-token-endpoint.md)

The authorization code is the OP's proof, to itself, that this browser completed chapters 01 and 02. It is not a token the RP can understand, and it is not an authentication result. The RP's only use for it is to hand it back at the token endpoint, once, with the verifier and the client authentication.

Core 3.1.2.5: on the code flow the successful authentication response is the OAuth 2 authorization response (RFC 6749 section 4.1.2), added to `redirect_uri` as query parameters in `application/x-www-form-urlencoded` form. No ID token and no access token are on this redirect. That is the point of the flow. The browser, its extensions, and its history do not receive either token.

## Success response

```http
HTTP/1.1 302 Found
Location: https://rp.example/callback?code=CODE&state=STATE
```

| Field | Requirement | What it is |
| --- | --- | --- |
| `code` | REQUIRED | The authorization code. Bound to this client, this redirect URI, this user, this `nonce`, and this PKCE challenge. |
| `state` | REQUIRED if `state` was on the request. It was. | The request's `state`, unmodified. The OP does not generate a new one. |

`state` missing from this response when it was on the request is a broken OP. The RP rejects the callback.

## What the OP puts in the code

RFC 6749 section 4.1.2: the code MUST expire shortly after it is issued, a maximum lifetime of 10 minutes is RECOMMENDED, and the client MUST NOT use the code more than once. If a code is used more than once, the authorization server MUST deny the request and SHOULD revoke, when possible, the tokens already issued from that code. This OP revokes the access token on reuse. Chapter 04 specifies the order.

This toy's lifetime is 60 seconds, which is inside that recommendation and is an implementation choice. The code is 32 CSPRNG octets, base64url. The OP stores the SHA-256 of it, together with:

- `client_id`
- `redirect_uri`, the exact string from the request
- `sub`, `auth_time`, the granted scope
- `nonce`
- `code_challenge` and `code_challenge_method`
- expiry and a used flag

Core section 15.5.1: some implementations encode that state into the code value, others use the code as a lookup key. This toy uses a lookup key. Either way the code is unguessable. A code that is a signed blob still needs the single-use store, because the revocation rule is about reuse, not about forgery.

The association of the PKCE challenge with the code is a MUST (RFC 7636 section 4.4). The challenge is not recoverable from the code by the client or by the browser.

## What the RP does with the callback

```http
GET /callback?code=CODE&state=STATE HTTP/1.1
Host: rp.example
```

In this order. The token endpoint is not called until step 4 passes.

1. If `error` is present, stop. Show the error. Delete the transaction. RFC 6749 section 4.1.2.1 says the RP must not proceed as if a code arrived.
2. Look up the transaction from the RP session cookie. No transaction means this browser did not start a login. Stop. Do not use the code.
3. `state` is present and equal to the stored `state`, compared in constant time. Anything else: stop, delete the transaction, do not use the code. The code in a mismatched callback may be the attacker's code (chapter 10).
4. `code` is present. Then, and only then, the RP calls the token endpoint (chapter 04), with the stored `code_verifier` and the stored redirect URI.

The RP does not inspect the code. It has no internal structure the RP is allowed to depend on.

If the callback also carries `iss` (RFC 9207), the RP compares it to the issuer it sent the browser to, before the token request. A mismatch stops the login. This toy's OP does not send `iss`; it has one issuer, and the ID token check covers the same fact one hop later. Google's discovery document sets `authorization_response_iss_parameter_supported` to true, so a client written for chapter 11 will see the parameter. RFC 9207 is the specification of that parameter. Comparing it when it is present is cheap and is the mix-up check that happens before a code is redeemed.

## What is not a successful response

A 302 to any host other than the registered redirect URI. A code in a fragment (`#code=`), which is the implicit response mode. A response that includes `access_token` or `id_token` on the query string: this flow does not return them here, and a client that accepts them from the query string has left the code flow. `response_mode` is how a client would ask for a different delivery. This client does not send it, and the default for `response_type=code` is the query string (Core 3.1.2.5).

## Sources

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 3.1.2.5, 15.5.1
- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), sections 4.1.2, 4.1.2.1, 10.5
- [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), section 4.4
- [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)
