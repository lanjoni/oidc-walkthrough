# 01. Authorization request

Previous: [00 The implementation](00-implementation.md) · next: [02 Login and consent](02-login.md)

The authorization request is an OAuth 2 authorization request (RFC 6749 section 4.1.1) with the parameters OIDC adds. Core calls it an authentication request when its job is to authenticate the end-user (Core section 1.2 and section 3.1.2.1).

The RP does not send this request itself. It responds to the browser with a redirect, and the browser requests the OP. That is why the parameters travel in the query string and why none of them may be a secret. `code_verifier` and `client_secret` are not on this request. `code_challenge` is.

## What the RP does first

For one login, the RP generates three values and stores them in the server-side transaction from chapter 00:

| Value | How |
| --- | --- |
| `state` | 32 octets from a CSPRNG, base64url. Opaque. The OP echoes it and does not interpret it. |
| `nonce` | 32 octets from a CSPRNG, base64url. Sufficient entropy is a MUST (Core 3.1.2.1). The OP copies it unmodified into the ID token and SHOULD do nothing else with it (Core section 2). |
| `code_verifier` | 32 octets from a CSPRNG, base64url, which is 43 characters. RFC 7636 section 4.1: 43 to 128 unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`). |

`code_challenge` is `BASE64URL(SHA256(ASCII(code_verifier)))` with no padding. RFC 7636 section 4.2. A client that can compute SHA-256 MUST use S256. `plain`, which sends the verifier itself as the challenge, is only for a client that cannot. This client can.

The test vector in RFC 7636 appendix B, which `go test ./internal/oidc` checks:

```text
code_verifier = dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
code_challenge = E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
code_challenge_method = S256
```

The RP then redirects the browser:

```http
HTTP/1.1 302 Found
Location: https://op.example/authorize?response_type=code&client_id=walkthrough-rp&redirect_uri=https%3A%2F%2Frp.example%2Fcallback&scope=openid%20profile%20email&state=STATE&nonce=NONCE&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
```

`STATE` and `NONCE` stand in for the generated values. The `Location` is a single line. Spaces in `scope` are `%20`. Core's own non-normative example is the same shape without `nonce` and without PKCE (Core 3.1.2.1).

The browser follows the redirect:

```http
GET /authorize?response_type=code&client_id=walkthrough-rp&redirect_uri=https%3A%2F%2Frp.example%2Fcallback&scope=openid%20profile%20email&state=STATE&nonce=NONCE&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256 HTTP/1.1
Host: op.example
```

Core requires the authorization endpoint to accept `GET` and `POST`. Query-string serialization on `GET`, form serialization on `POST` (Core section 13). This client uses `GET`.

## Fields

| Field | Requirement | What it is |
| --- | --- | --- |
| `response_type` | REQUIRED. `code` for this flow. | Selects the flow and therefore where tokens come back. `code` means the redirect carries an authorization code and nothing else. |
| `client_id` | REQUIRED | Which registered client. Public identifier. |
| `redirect_uri` | REQUIRED in this flow | Where the code (or the error) is sent. OAuth 2 allows omitting it when a single redirect URI is registered. OIDC code flow does not: Core 3.1.2.1 says REQUIRED, and the match is exact. |
| `scope` | REQUIRED, and it MUST contain `openid` | `openid` is the switch that makes this an authentication request. Further values request claim sets. `profile` and `email` are defined in Core section 5.4. This toy grants those two when asked and ignores scope values it does not know (Core 3.1.2.1: unknown scope values SHOULD be ignored). |
| `state` | RECOMMENDED by Core. Required here. | Binds the callback to this RP transaction. CSRF on the redirect endpoint. Chapter 10. |
| `nonce` | OPTIONAL on the code flow. Required here. | Binds the ID token to this RP transaction. Replay of an ID token, and code injection. Chapter 10. |
| `code_challenge` | REQUIRED by this implementation. RFC 7636: required when PKCE is used. | The S256 challenge. The OP stores it with the code. |
| `code_challenge_method` | OPTIONAL in RFC 7636, and it defaults to `plain` when omitted. Required here, and the only accepted value is `S256`. | Sending it explicitly is the point. The default is the method this OP rejects. |

Parameters this client does not send: `response_mode`, `display`, `prompt`, `max_age`, `ui_locales`, `id_token_hint`, `login_hint`, `acr_values`, `request`, `request_uri`, `claims`. Their definitions are Core 3.1.2.1. The OP's behavior when `prompt` or `max_age` shows up anyway is in chapter 02, because a conformant OP still has to honor them.

## What the OP checks before it shows a form

In this order. Any failure takes the error path below. The OP does not authenticate the user until the request is valid (Core 3.1.2.2, then 3.1.2.3).

1. `client_id` is the registered client. If it is not, there is no trusted redirect URI: respond 400 to the browser. Do not redirect.
2. `redirect_uri` is present and is an exact match for the registered value. If it is not, respond 400. Do not redirect. An open redirector here gives the code to whoever the attacker named.
3. `response_type` is `code`. Otherwise `unsupported_response_type`, redirected, with `state` if one was sent.
4. `scope` is present and contains `openid`. Otherwise `invalid_request`. A request without `openid` is not an OIDC request; Core says its behavior is unspecified. This OP does not serve a parallel plain-OAuth mode, so it refuses.
5. `state` and `nonce` are present and non-empty. Otherwise `invalid_request`. This is the toy's profile, not a Core MUST. Core says the OP SHOULD ignore unrecognized parameters; these two are recognized, and this OP requires them.
6. `code_challenge` is present, and `code_challenge_method` is `S256`. If the challenge is missing or the method is anything else, including omitted and including `plain`, `invalid_request`. RFC 7636 section 4.4.1 uses `invalid_request` for a missing challenge (when the server requires PKCE) and for an unsupported transformation.
7. The challenge matches the RFC 7636 ABNF (43 to 128 unreserved characters). Otherwise `invalid_request`.

On success the OP stores an authorization transaction (chapter 00) and continues with chapter 02. The transaction holds `state` so it can be echoed, and holds `code_challenge` and `code_challenge_method` so the token endpoint can check the verifier. RFC 7636 section 4.4: the server MUST associate both with the code, and MUST NOT hand the challenge back to the client in a form the client can read.

## Error response

When the redirect URI and the client are both valid, failure is an OAuth authorization error response (RFC 6749 section 4.1.2.1), redirected as query parameters. Core 3.1.2.6 adds OIDC error codes; the ones that can come out of the checks above are not those. `login_required` and `consent_required` come from chapter 02.

```http
HTTP/1.1 302 Found
Location: https://rp.example/callback?error=invalid_request&error_description=S256%20code_challenge%20required&state=STATE
```

`state` is included when the request had one (RFC 6749 section 4.1.2.1). `error` is a registered code, not a sentence. `error_description` is optional. It does not contain secrets, the code, or the verifier.

The codes this OP actually returns on this endpoint are `invalid_request`, `unsupported_response_type`, `access_denied` (the user denied consent, chapter 02), `login_required` or `consent_required` (chapter 02, `prompt=none`), and `request_not_supported` or `request_uri_not_supported` if a client sends `request` or `request_uri`. Those last two are defined in Core 3.1.2.6. This OP has no request-object support. The authorization endpoint accepts GET only (chapter 00). RFC 6749 section 4.1.2.1 also registers `unauthorized_client`, `invalid_scope`, `server_error`, and `temporarily_unavailable`. This OP does not need them: an unknown client is a 400 with no redirect, and an unrecognized scope value is ignored rather than rejected (Core 3.1.2.1).

The RP treats any callback with `error` as a finished, failed login. It does not send that callback's `code` anywhere. There is no code in an error response.

## Sources

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 1.2, 2, 3.1.2, 3.1.2.1, 3.1.2.2, 3.1.2.6, 5.4, 13
- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), sections 4.1.1, 4.1.2.1
- [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), sections 4.1, 4.2, 4.3, 4.4, 4.4.1, appendix B
- [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986), section 6.2.1
