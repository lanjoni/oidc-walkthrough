# 11. A real OpenID Provider

Previous: [10 What breaks](10-what-breaks.md) · next: [12 JWT-SVID](12-spiffe.md)

The client from the earlier chapters is already an OIDC client. Pointing it at another OP is a configuration change: a new issuer URL, a `client_id` and secret registered at that OP, and a redirect URI that OP has stored byte for byte. The client still fetches discovery, still requires `code` plus S256, and still runs the chapter 05 checks. It does not grow a second code path full of vendor conditionals.

Two things change when the issuer is not the toy:

- `at_hash` is optional on the code flow (Core 3.1.3.6). This RP still requires it today (`CheckAtHash`), matching the toy OP which always sends it. Against an OP that omits the claim, relax that check to "verify when present" before you point the client there. Chapter 05.
- `azp`, extra claims, and a JWT-formatted access token show up. Unknown claims are ignored (Core section 2). The access token is still not validated as an ID token (chapter 07). If `azp` is present it must equal `client_id`.

No client secret for a public provider belongs in this repository. Register the client in the provider's console, put the secret in the RP's environment, and leave it there.

## What you compare

Run one login and read the messages off the wire, or out of the RP's logs with the tokens redacted. The sequence is the diagram in the README. The things that should match this spec:

| Hop | What is the same |
| --- | --- |
| Discovery | `issuer` in the document equals the URL prefix you fetched. `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri` are then used as published, even when the hosts differ. |
| Authorization request | `response_type=code`, `scope` contains `openid`, the registered `redirect_uri`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`. |
| Redirect back | `code` and the same `state`. No access token on the query string. |
| Token request | `grant_type=authorization_code`, the same `redirect_uri`, `code_verifier`, client authentication. |
| Token response | `token_type` of `Bearer`, an `id_token`, an `access_token`, `Cache-Control: no-store`. |
| ID token | Signed with a `kid` that is in `jwks_uri`. `iss`, `aud`, `exp`, `iat`, `nonce` validate under chapter 05. |
| UserInfo | Bearer access token. `sub` equals the ID token `sub`. |

A provider that rejects the request names the reason with an OAuth error code (`invalid_request`, `invalid_scope`, `unauthorized_client`). Fix the registration or the parameter. Do not remove a validation step to make the provider happy.

## Keycloak

Run a Keycloak you control. Nothing here depends on a hosted one.

Register a client with these protocol properties. The admin-console labels move between releases; match the properties, not a menu path.

| Property | Value |
| --- | --- |
| Client authentication | on (confidential client) |
| Authorization code / standard flow | on |
| Implicit flow | off |
| Redirect URI | one exact URI, the RP's callback. No `*` |
| PKCE method | S256 |
| A user | one user in that realm, so you can log in |

The issuer is `https://<host>/realms/<realm>`. Discovery is that issuer with `/.well-known/openid-configuration` appended (Discovery section 4.1). Fetching `https://<host>/.well-known/openid-configuration` misses the realm. Fetching RFC 8414's inserted path misses it too. Read `jwks_uri` from the document. Do not hardcode a certs path you remember from a previous version; the document is the contract.

What you will see that the toy does not do:

- The access token is often itself a JWT. Leave it opaque from the RP's point of view. Authenticate the user from the ID token only.
- `azp` is typically present and equal to `client_id`. The chapter 05 rule accepts that and rejects any other value.
- The JWKS has more than one key. Select by `kid`. If `kid` misses the cache, refetch once (Core 10.1.1). Keycloak rotates keys; a client with a single baked-in key fails after the next rotation.
- Claims you did not ask this spec to interpret (`sid`, `session_state`, a roles claim) are present. Ignore them.
- `iss` contains a path. The string compare is still exact, path included.

Create the RP session only after the same checks as against the toy. Then call UserInfo at the discovered endpoint and compare `sub`.

## A public provider

Google's published OpenID Connect configuration is the concrete example, fetched from `https://accounts.google.com/.well-known/openid-configuration`. As of this writing that document's `issuer` is `https://accounts.google.com`, its authorization endpoint is on `accounts.google.com`, its token endpoint is on `oauth2.googleapis.com`, its UserInfo endpoint is on `openidconnect.googleapis.com`, and its `jwks_uri` is on `www.googleapis.com`. A client that assumes one host fails. The discovery check from chapter 09 does not assume one host. It assumes the `issuer` string matches, and then it uses the URLs.

Google's own OpenID Connect documentation is the authority for the two places they diverge from a literal reading of Core, and a client pointed at them has to follow their document:

- They mark `nonce` required on the authentication request. This client already sends it.
- They tell the RP to accept `iss` of `https://accounts.google.com` or `accounts.google.com`. Core requires `iss` to equal the issuer identifier, which in their discovery document is the `https` URL. A strict compare against only the discovery value rejects a token that uses the bare host. Accept the second value only for this issuer, because Google's validation instructions say to, not because issuer comparison is fuzzy in general.
- Their server-flow documentation says `at_hash` is always present when the ID token is issued together with an access token. That matches this RP's current required check. An OP that omits `at_hash` would still be Core-conformant on the code flow; this client would need the chapter-05 relaxation first.
- Their discovery document lists `client_secret_basic` and `client_secret_post`. Either satisfies a confidential client. This client keeps using Basic. Their sample code shows the secret in the POST body; that is `client_secret_post`, and it is not a reason to stop sending Basic.
- `code_challenge_methods_supported` includes `plain` and `S256`. This client keeps sending S256 and would refuse to fall back to `plain`.

Their documentation also describes a tokeninfo HTTP endpoint for debugging a token. That is not the validation step. Validation is the signature against `jwks_uri` and the claim checks, locally. Sending the ID token to a debug endpoint discloses it.

`email` may be absent even when `email` was in `scope`. Core 5.3.2: not returning a requested claim is not an error. The account key remains (`iss`, `sub`).

The same client structure talks to any other conformant OP. The registration step is the vendor's. The wire protocol is the one this repo specifies. When a provider's published documentation adds an issuer-specific acceptance rule, keep it next to that issuer's configuration. Do not fold it into the checks the toy OP goes through.

## Sources

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 2, 3.1, 10.1.1
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html), section 4.1
- [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414), section 3.1
- [Google's OpenID Connect documentation](https://developers.google.com/identity/openid-connect/openid-connect), for the issuer values and the claim-validation steps quoted above
- [Google's discovery document](https://accounts.google.com/.well-known/openid-configuration)
