# 00. The implementation

[README](../README.md) · next: [01 Authorization request](01-authorization-request.md)

One confidential server-side RP. One OP. One pre-registered client. One pre-provisioned end-user. Authorization code plus PKCE S256. No other grant.

The OP's issuer identifier in the examples is `https://op.example`. The RP's redirect URI is `https://rp.example/callback`. A conformant local process uses those names through local DNS or a hosts file, with TLS. Core section 2 requires `iss` to be an `https` URL with no query and no fragment. A `http://localhost` issuer is not that value. The redirect URI of a confidential client may be `http` (Core section 3.1.2.1); the examples still use `https` so the two sides look like the deployment they are specifying.

The Go code under `cmd/` and `internal/` is this design bound to `http://127.0.0.1` (OP port 8080, RP port 8081) so it starts without a certificate. That issuer is the local-study exception, not a conformant `iss`. The `Secure` cookie flag from chapter 02 is omitted there, because a browser will not store a `Secure` cookie on an `http` origin. `HttpOnly` and `SameSite=Lax` stay. Do not copy the `http` issuer into anything you deploy.

## Parties and endpoints

The RP learns the OP's URLs from discovery (chapter 09). The paths below are what this OP publishes. They are not universal. Keycloak and Google use different paths; the client that hardcodes these paths only works against this toy.

| Who | Method and path | What it is |
| --- | --- | --- |
| OP | `GET /.well-known/openid-configuration` | Discovery document |
| OP | `GET /jwks` | JWK Set. Signing keys only |
| OP | `GET /authorize` | OIDC authorization endpoint |
| OP | `POST /login` | Toy login form. Not an OIDC endpoint |
| OP | `POST /consent` | Toy consent form. Not an OIDC endpoint |
| OP | `POST /token` | Token endpoint |
| OP | `GET /userinfo` and `POST /userinfo` | UserInfo endpoint |
| RP | `GET /login` | Starts a transaction and redirects the browser |
| RP | `GET /callback` | Redirect URI registered for the client |

Every OP endpoint that Core or Discovery requires to use TLS uses TLS. That is the authorization endpoint (Core 3.1.2), the token endpoint (Core 3.1.3), UserInfo (Core 5.3), and the discovery and `jwks_uri` URLs (Discovery section 3).

## The registered client

Registration is a row the OP is configured with at startup. There is no registration endpoint.

| Field | Value | Source of the requirement |
| --- | --- | --- |
| `client_id` | `walkthrough-rp` | RFC 6749. An opaque string. Not a secret. |
| Client type | confidential | RFC 6749 section 2.1. The RP can hold a secret. |
| Token endpoint auth method | `client_secret_basic` | Core section 9 |
| `client_secret` | generated at startup, from the environment, never committed | RFC 6749 section 2.3.1 |
| Redirect URI | `https://rp.example/callback`, one value, exact string | Core 3.1.2.1, which points at RFC 3986 section 6.2.1 simple string comparison |
| `response_type` | `code` only | Core 3.1 |
| Grant type | `authorization_code` only | RFC 6749 section 4.1 |
| PKCE | S256 required. `plain` is rejected | RFC 7636; this toy's profile |
| Subject type | `public` | Core section 8. The same `sub` for this user at every client. There is one client. |

`https://rp.example/callback` and `https://rp.example:443/callback` are different strings under simple string comparison. So are a trailing slash and its absence. The OP does not normalize, and it does not accept a wildcard.

The RP is configured with the issuer URL, `client_id`, `client_secret`, and `redirect_uri`. It is not configured with the authorization, token, UserInfo, or JWKS URLs. Those come from the discovery document, after the issuer check in chapter 09.

Environment variables, read at startup, refused if empty: the OP takes `TOY_USER`, `TOY_PASSWORD`, `TOY_CLIENT_SECRET`, `REDIRECT_URI`. The RP takes `OP_ISSUER`, `CLIENT_ID`, `CLIENT_SECRET`, `REDIRECT_URI`. Nothing in this list has a default written down in the repo.

## The one user

| | Value | What it is |
| --- | --- | --- |
| Login username | `jane` | Used only on the OP login form. Not a claim. |
| `sub` | `248289761001` | Subject identifier. The non-normative value from Core's UserInfo example. Stable, never reassigned, at most 255 ASCII characters (Core section 2). |
| `name` | `Jane Doe` | Returned from UserInfo when `profile` was granted. |
| `email` | `janedoe@example.com` | Returned from UserInfo when `email` was granted. |
| `email_verified` | `true` | Boolean, not the string `"true"`. |

The account key at the RP is the pair (`iss`, `sub`). `sub` is only unique inside one issuer (Core section 5.7). `email` and `preferred_username` are not unique and are not account keys.

The password is compared with the environment value because this toy has one operator-provisioned user. That comparison is not a design for a user directory. A real OP stores a slow password verifier. OIDC does not specify password storage; Core 3.1.2.3 leaves the authentication method out of scope.

## Where this toy is stricter than the spec

| Item | The spec | This implementation |
| --- | --- | --- |
| `state` | RECOMMENDED (Core 3.1.2.1) | Required. Missing or mismatched `state` stops the RP before the token request. |
| `nonce` | OPTIONAL on the code flow. REQUIRED on the implicit flow (Core 3.2.2.10). If the request has it, the ID token MUST echo it and the client MUST check it (Core section 2 and 3.1.3.7 step 11). | Required on the request and in the ID token. |
| PKCE | Public clients MUST use it (RFC 9700 section 2.1.1). Confidential clients: RECOMMENDED. Servers MUST support it. | Required on every authorization request. `code_challenge_method` must be `S256`. `plain` is rejected. |
| `at_hash` | OPTIONAL when the ID token comes from the token endpoint (Core 3.1.3.6). If present, the client MAY check it (Core 3.1.3.8). | The OP always sends it. The RP always checks it. |
| ID token signature | For the code flow, because the ID token arrives on the TLS connection to the token endpoint, the client MAY treat that TLS server authentication as covering `iss` and skip the JWS check (Core 3.1.3.7 step 6). Every other delivery requires the signature. | The RP always verifies RS256 against `jwks_uri`. The token is useless the moment it is stored or handed to another component if the signature was never checked. |
| `alg` = `none` | Permitted for the code flow only when the client registered `none` (Core section 2, Discovery section 3). | Not registered. Rejected. |
| Signing alg | `RS256` MUST be in `id_token_signing_alg_values_supported`. The client SHOULD require `RS256` or the alg it registered. | RS256 only. |
| Authorization endpoint method | Core 3.1.2.1 allows GET and POST. | GET only. |
| Access token format | Unspecified. | Opaque. Deliberately not a JWT, so it cannot be confused with the ID token. |
| Refresh token | Optional in the token response. | Not issued. |
| UserInfo response | JSON, or a JWT if signing was registered. | JSON object. `application/json`. |
| Discovery | A feature OPs may support. | The OP publishes it. The RP refuses to continue if `issuer` in the document is not identical to the issuer URL it fetched. |

These rows are the whole delta. Everywhere else the chapters follow the cited spec.

## What each side stores

OP, server side, in memory is enough for the toy:

| Record | Contents | Lifetime |
| --- | --- | --- |
| Authorization transaction | `client_id`, `redirect_uri`, scope, `state`, `nonce`, `code_challenge`, `code_challenge_method` | Until consent, or `TxTTL` (5 minutes) |
| Form CSRF | CSRF secret keyed by the `op_form` cookie, separate from the authorization transaction | Rotated each time a login or consent form is rendered |
| OP browser session | session id cookie, `sub`, `auth_time` | Until the OP process exits. Implementation choice. Not an OIDC parameter. |
| Authorization code | SHA-256 of the code, `client_id`, `redirect_uri`, `sub`, scope, `nonce`, `auth_time`, `code_challenge`, `code_challenge_method`, expiry, used flag, hash of the access token issued from it | 60 seconds. RFC 6749 section 4.1.2 recommends a maximum of 10 minutes. |
| Access token | SHA-256 of the token, `sub`, `client_id`, scope, expiry | `expires_in` of 3600 seconds, the number in Core's non-normative token response. Implementation choice. |

The code and the access token are stored as hashes and looked up by hash. Client secret, password, `state`, `nonce`, PKCE, and similar string equality checks use `oidc.Eq` (SHA-256 then constant-time compare). The raw code and access token exist in the HTTP response that issues them and nowhere else in OP storage.

RP, server side, one transaction per login, keyed by an `HttpOnly` `SameSite=Lax` session cookie (`Secure` in the https design; omitted on the http://127.0.0.1 binding, same as chapter 02):

| Field | Why it is here |
| --- | --- |
| `state` | Compared to the callback before the token request |
| `nonce` | Compared to the ID token before a session is created |
| `code_verifier` | Sent once, to the token endpoint. Never put on a URL. The RP derives `code_challenge` from it when building the authorization request; the challenge itself is not stored on the RP. |
| `issuer` | The issuer this browser was sent to. Compared to `iss`. |

The cookie value is a session id. The fields above stay on the server. Core section 15.5.2 describes an alternative for `nonce`: store a random cookie value and send a hash of it as `nonce`. This toy stores the nonce server-side and sends the nonce itself, which is the same construction with the browser holding less.

After the ID token validates, the transaction record is deleted and replaced by an RP session: `iss`, `sub`, and any UserInfo claims that survived the `sub` check. This toy's RP session lasts until the RP process exits. That lifetime is not `exp`. Core section 2 says the ID token expiration is unrelated to the lifetime of the authenticated session between the RP and the OP.

## ID token the OP mints

Header:

```json
{"alg": "RS256", "kid": "<kid of the current signing key>", "typ": "JWT"}
```

Claims, and only these, in this toy:

| Claim | Value |
| --- | --- |
| `iss` | `https://op.example`, exactly the discovery `issuer` |
| `sub` | `248289761001` |
| `aud` | `walkthrough-rp` (a string; an array of one element is also legal) |
| `exp` | `iat` + 600 seconds |
| `iat` | time of issue, Unix seconds |
| `auth_time` | time the end-user actually authenticated |
| `nonce` | the request's `nonce`, unmodified |
| `at_hash` | chapter 05 |

Profile and email claims are not copied into the ID token. They are returned from UserInfo when the corresponding scope was granted. Core section 5.1 allows either place. Putting them only at UserInfo keeps the ID token an authentication assertion and the access token the thing that releases profile data.

## Signing key

At startup the OP generates a 2048-bit RSA key and keeps the private half in memory. The JWK Set contains the public half, `use` = `sig`, `alg` = `RS256`, `kid` derived from the public key so a restart that generates a new key changes `kid`. Tokens from before the restart then fail verification, which is the correct outcome. The private key is not written to a file by this spec. If an implementation writes one, that file stays out of the repo (`.gitignore` covers `*.pem` and `*.key`).

## Error handling, both sides

The OP redirects the browser to `redirect_uri` with `error` and `state` only when the client is known and the redirect URI matched exactly. Otherwise it returns 400 to the browser and does not redirect. Core 3.1.2.6: if the redirection URI is invalid, the OP MUST NOT redirect the user agent to it.

The RP, once validation fails at any step in chapters 03 through 08, does not create a session. It discards the code and both tokens. RFC 9700 section 4.5.3.2 is written about `nonce` and applies here to the whole check: tokens are not used for any purpose until the checks have succeeded.

Unrecognized parameters are ignored, on the request and on the token response (RFC 6749, and Core 3.1.2.2). Unrecognized claims in the ID token are ignored (Core section 2). Ignored means ignored, not copied into an authorization decision.

## Sources

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 1.2, 2, 3.1, 3.1.2.1, 3.1.3.6, 3.1.3.7, 3.1.3.8, 5.1, 5.7, 8, 9, 15.5.2
- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), sections 2.1, 2.3.1, 4.1, 4.1.2, 10.5
- [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)
- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), section 2.1.1
- [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986), section 6.2.1
