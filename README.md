# OIDC walkthrough

[![test](https://github.com/lanjoni/oidc-walkthrough/actions/workflows/test.yml/badge.svg)](https://github.com/lanjoni/oidc-walkthrough/actions/workflows/test.yml)

A spec of one small OpenID Connect implementation, and a small runnable implementation of that spec. It is not a production identity provider.

The implementation is one confidential client (the relying party) and one toy OpenID Provider. They speak the authorization code flow with PKCE, S256 only. Implicit and hybrid are out of scope. The chapters are the spec. `cmd/` and `internal/` are that spec running on localhost.

## How to read this

Read in order. Each chapter is one part of the same login, with the HTTP message, the fields, why the field exists, and what that side must do before it continues.

1. This file. Roles, and where OIDC sits on top of OAuth 2.
2. [docs/00-implementation.md](docs/00-implementation.md). The toy: endpoints, the client registration, what is stored, and the few places this toy is stricter than the spec.
3. The flow, one hop at a time:
   - [01 Authorization request](docs/01-authorization-request.md)
   - [02 Login and consent](docs/02-login.md)
   - [03 Authorization code](docs/03-authorization-code.md)
   - [04 Token endpoint](docs/04-token-endpoint.md)
   - [05 ID token](docs/05-id-token.md)
   - [06 JWKS and signature verification](docs/06-jwks.md)
   - [07 Access token and ID token](docs/07-access-token-and-id-token.md)
   - [08 UserInfo](docs/08-userinfo.md)
   - [09 Discovery](docs/09-discovery.md)
4. [10 What breaks](docs/10-what-breaks.md). Read this before dropping `state`, `nonce`, `aud`, `iss`, `exp`, or PKCE.
5. [11 A real OpenID Provider](docs/11-real-idp.md). The same client, pointed at Keycloak or at Google's published endpoints.
6. [12 JWT-SVID, briefly](docs/12-spiffe.md). The next study topic. Short on purpose.

Words in RFC 2119 (`MUST`, `SHOULD`, `MAY`) mean the requirement level of the cited spec. Sentences that say "this implementation" are requirements of the toy, and they are stricter than the spec in the places [chapter 00 lists](docs/00-implementation.md#where-this-toy-is-stricter-than-the-spec).

Example hostnames (`op.example`, `rp.example`) and example parameter values are illustrations. They are not credentials. Entropy requirements in the chapters override the short example strings.

`internal/oidc` holds the S256 challenge (RFC 7636 appendix B), `at_hash`, the JOSE header rules, and the claim comparisons. Signature verification is next to them in `jwt.go`.

## The four roles

| Role | OAuth 2 name | What it does in this flow |
| --- | --- | --- |
| End-User | Resource owner | The person. Authenticates at the OP. The browser is their user agent. |
| Relying party (RP) | Client | The application that wants the user signed in. Sends the user to the OP, takes the authorization code at its redirect URI, exchanges the code at the token endpoint, validates the ID token. |
| OpenID Provider (OP) | Authorization server | Authenticates the user, obtains consent, issues the code, and later the ID token and the access token. Publishes its signing keys and a discovery document. |
| UserInfo endpoint | Protected resource | Returns claims about the user when presented with the access token. In this toy it is part of the OP. It is still a resource server, not a second copy of the ID token. |

OIDC also uses these names interchangeably with the OAuth 2 names. Core section 1.2 is the glossary. This repo says RP and OP from here on.

## Where OIDC sits on OAuth 2

OAuth 2 ([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)) is delegated authorization. A client gets an access token and calls a resource server with it. RFC 6749 does not define a token whose meaning is "this user authenticated, and this assertion is for this client." The access token's format is unspecified. A client that treats an access token as an identity document is outside the protocol.

OpenID Connect Core 1.0 is an identity layer on that grant. The thing it adds is the ID token: a signed JWT about the authentication of the end-user, with the RP's `client_id` as its audience. The request becomes an OIDC authentication request when `scope` contains `openid`. Without that value, Core says the behavior is unspecified: the server may still treat the request as OAuth 2 and return no ID token.

The grant used here is the authorization code grant, RFC 6749 section 4.1, which Core profiles in section 3.1. All tokens come back from the token endpoint, over a direct client-to-OP request, not through the browser. PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)) binds that code to the client instance that started the request. The OAuth 2.0 Security Best Current Practice ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)) requires PKCE for public clients and recommends it for confidential clients. This toy does both PKCE and client authentication. They are not substitutes. Chapter 04 and chapter 10 say why.

Three flows exist in Core (section 3). This repo specifies one.

| Flow | `response_type` | Where the tokens come from | In this repo |
| --- | --- | --- | --- |
| Authorization code | `code` | Token endpoint only | Specified |
| Implicit | `id_token` or `id_token token` | Authorization endpoint, via the browser fragment | Not used. RFC 9700 tells clients not to use the implicit grant. |
| Hybrid | `code id_token`, and the other mixed values | Split between the redirect and the token endpoint | Not used |

## Happy path

```mermaid
sequenceDiagram
    participant UA as Browser
    participant RP as RP (client)
    participant OP as OP (toy IdP)

    Note over RP: mint state, nonce, code_verifier<br/>code_challenge = BASE64URL(SHA256(code_verifier))<br/>store all three in the RP session
    RP->>UA: 302 Location: OP authorization endpoint
    UA->>OP: GET /authorize<br/>response_type=code, client_id, redirect_uri,<br/>scope=openid profile email,<br/>state, nonce, code_challenge, code_challenge_method=S256
    Note over OP: validate the request against the registered client<br/>authenticate the end-user (login is outside OIDC)<br/>obtain consent
    OP->>UA: 302 Location: redirect_uri?code=...&state=...
    UA->>RP: GET /callback?code&state
    Note over RP: state must match this session<br/>otherwise stop, do not call the token endpoint
    RP->>OP: POST /token<br/>grant_type=authorization_code, code, redirect_uri, code_verifier<br/>Authorization: Basic (client_id, client_secret)
    OP->>RP: 200 application/json<br/>id_token, access_token, token_type=Bearer, expires_in<br/>Cache-Control: no-store
    Note over RP: verify the ID token before creating a session<br/>signature via JWKS, iss, aud, exp, iat, nonce, at_hash
    RP->>OP: GET /userinfo<br/>Authorization: Bearer access_token
    OP->>RP: 200 application/json claims, including sub
    Note over RP: UserInfo sub must equal ID token sub<br/>then create the RP session for (iss, sub)
```

The login form and the consent form are between the browser and the OP. They are not OIDC messages. Core section 3.1.2.3 leaves the authentication method to the OP. Chapter 02 specifies the toy's method because otherwise there is nothing to build.

## Runnable implementation

Read the chapters first. Then read the code next to the chapter it implements. The language is Go, standard library only (`net/http`, `crypto/rsa`, `crypto/sha256`, `encoding/json`). No third-party JWT library: RS256 is signed and verified with `rsa.SignPKCS1v15` / `VerifyPKCS1v15` so the compact JWS construction stays visible.

| Code | Chapter |
| --- | --- |
| `internal/op` discovery | [09](docs/09-discovery.md) |
| `internal/op` `/authorize` | [01](docs/01-authorization-request.md) |
| `internal/op` `/login`, `/consent` | [02](docs/02-login.md) |
| `internal/op` code redirect | [03](docs/03-authorization-code.md) |
| `internal/op` `/token` | [04](docs/04-token-endpoint.md) |
| `internal/op` claims, `internal/oidc` JWT | [05](docs/05-id-token.md), [06](docs/06-jwks.md) |
| `internal/op` `/userinfo` | [08](docs/08-userinfo.md) |
| `internal/rp` `/login` | [01](docs/01-authorization-request.md) |
| `internal/rp` `/callback` state, then token POST | [03](docs/03-authorization-code.md), [04](docs/04-token-endpoint.md) |
| `internal/rp` ID token checks | [05](docs/05-id-token.md), [06](docs/06-jwks.md) |
| `internal/rp` UserInfo | [07](docs/07-access-token-and-id-token.md), [08](docs/08-userinfo.md) |

The processes bind `http://127.0.0.1` (OP `:8080`, RP `:8081`). Core section 2 requires an `https` issuer. This issuer is not that value. It exists so the flow starts without a certificate. [Chapter 00](docs/00-implementation.md) records the deviation. The chapters keep `https://op.example`. The `Secure` cookie flag is omitted for the same reason: a browser will not store it on an `http` origin. Cookie names differ (`op_session`, `op_form`, `rp_session`) because a browser does not scope cookies by port, and both processes share `127.0.0.1`.

The signing key is generated in memory when the OP starts. It is not written to disk. The password and the client secret come from the environment. They are not in this repository.

```bash
# Go 1.22+
export TOY_USER=jane
export TOY_PASSWORD='choose-a-password'
export TOY_CLIENT_SECRET='choose-a-secret'
export OP_ISSUER=http://127.0.0.1:8080
export CLIENT_ID=walkthrough-rp
export CLIENT_SECRET="$TOY_CLIENT_SECRET"
export REDIRECT_URI=http://127.0.0.1:8081/callback
```

Terminal A: `go run ./cmd/op`. Terminal B: `go run ./cmd/rp`. Open `http://127.0.0.1:8081/login`, sign in as `jane` with `TOY_PASSWORD`, and allow the consent screen. The RP page shows `sub` `248289761001` after it has checked the ID token and called UserInfo. Each process logs the hop (`op: issued code`, `op: token ok`, `rp: accepted`).

`go run ./cmd/e2e` starts both on the fixed localhost ports, generates a password and a client secret for that run, and performs one login. A wrong `code_verifier` is rejected with `invalid_grant` before the RP redeems the code. A tampered signature is rejected by the same verifier the RP uses. Prefer `go test` for the same coverage without binding `:8080` / `:8081`.

## Tests

Standard-library only (`testing`, `net/http/httptest`). No third-party test deps.

```bash
go vet ./...
go test ./...
go test -race ./...
```

| Package | What it covers |
| --- | --- |
| `internal/oidc` | PKCE / `at_hash` vectors; JWT sign/verify round trip; tampered payload/signature; wrong key; `alg` none / unexpected; ID token claim rejects (`iss`, `aud`, missing `aud`, `exp`, future `iat`, `nonce`, `azp`, `at_hash`) |
| `internal/op` | Discovery fields; `/authorize` rejects (including `request` / `request_uri`); `/token` rejects (secret, client id, verifier, reuse+revoke, expiry, `redirect_uri`, other client); JWKS publishes the signing key; `/userinfo` auth + `sub` |
| `internal/rp` | Callback rejects missing/wrong `state`; ID token check failures (including `azp`); UserInfo `sub` mismatch discarded |
| `internal/e2e` | Full authorization-code + PKCE login over `httptest` (same path as `cmd/e2e`) |

Not in the toy: dynamic client registration, refresh tokens, logout, session management, request objects, encrypted ID tokens, pairwise subjects, implicit, hybrid, or a user directory. Chapter 11 is the same protocol pointed at an OP you run yourself.

## Sources

- [OpenID Connect Core 1.0 incorporating errata set 2](https://openid.net/specs/openid-connect-core-1_0.html)
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)
- [RFC 6749, The OAuth 2.0 Authorization Framework](https://www.rfc-editor.org/rfc/rfc6749)
- [RFC 6750, The OAuth 2.0 Authorization Framework: Bearer Token Usage](https://www.rfc-editor.org/rfc/rfc6750)
- [RFC 7636, Proof Key for Code Exchange (PKCE)](https://www.rfc-editor.org/rfc/rfc7636)
- [RFC 7519, JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 7517, JSON Web Key (JWK)](https://www.rfc-editor.org/rfc/rfc7517)
- [RFC 7515, JSON Web Signature (JWS)](https://www.rfc-editor.org/rfc/rfc7515)
- [RFC 7518, JSON Web Algorithms (JWA)](https://www.rfc-editor.org/rfc/rfc7518)
- [RFC 9700, OAuth 2.0 Security Best Current Practice](https://www.rfc-editor.org/rfc/rfc9700)
- [RFC 8725, JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [RFC 8414, OAuth 2.0 Authorization Server Metadata](https://www.rfc-editor.org/rfc/rfc8414) (`code_challenge_methods_supported`)
- [RFC 9207, OAuth 2.0 Authorization Server Issuer Identification](https://www.rfc-editor.org/rfc/rfc9207)
- [SPIFFE JWT-SVID](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md)
