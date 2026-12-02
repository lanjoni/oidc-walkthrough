# 09. Discovery

Previous: [08 UserInfo](08-userinfo.md) · next: [10 What breaks](10-what-breaks.md)

Discovery is how the RP turns one configured URL, the issuer, into the authorization endpoint, the token endpoint, the UserInfo endpoint, and the JWKS URL. It is also the first issuer check. An RP that is configured with four URLs independently can be pointed at an attacker's token endpoint while still fetching keys from the honest OP, or the reverse. Fetching all four from one document, and requiring that document's `issuer` to be the URL the RP already decided to trust, closes that.

OpenID Connect Discovery 1.0 is a separate spec from Core. Core works without it if the RP is configured with the endpoints out of band. This toy publishes discovery and the RP requires it. That is the profile in chapter 00.

Issuer discovery via WebFinger (Discovery section 2), where the user types an email address and the RP finds the issuer, is not used. The issuer URL is configured.

## Fetch

Discovery section 4. The document is at the issuer URL plus `/.well-known/openid-configuration`. If the issuer has a path, one terminating slash is removed before appending (Discovery section 4.1). The well-known path is appended, not inserted at the root of the host.

```http
GET /.well-known/openid-configuration HTTP/1.1
Host: op.example
```

An issuer with a path, `https://op.example/issuer1`, is fetched as:

```http
GET /issuer1/.well-known/openid-configuration HTTP/1.1
Host: op.example
```

That path form is what Keycloak uses (`/realms/<realm>/.well-known/openid-configuration`). It is a different rule from OAuth 2.0 Authorization Server Metadata, RFC 8414, which inserts `/.well-known/oauth-authorization-server` before the path. An RP that applies the RFC 8414 rule to an OIDC issuer fetches the wrong URL. This RP uses the OIDC rule. The content type is `application/json`. The response is HTTP 200 (Discovery section 4.2).

## The check before any URL is used

Discovery section 4.3. The `issuer` value in the document MUST be identical to the issuer URL that was the prefix of the fetch, and identical to `iss` in ID tokens this OP issues. No normalization: `https://op.example` and `https://op.example/` are not the same string. A document fetched from `https://op.example` whose `issuer` is `https://attacker.example` is discarded, and so is every URL inside it. The RP aborts the login.

TLS server authentication on this fetch has to match the host in the issuer URL. The RP does not follow a redirect that changes the host and then trust the redirected document under the original issuer.

## Document this OP publishes

Required metadata is marked REQUIRED by Discovery section 3. `token_endpoint` is required unless the OP supports only the implicit flow. This OP supports the code flow, so it is required. `userinfo_endpoint` is RECOMMENDED by Discovery and present here.

```json
{
  "issuer": "https://op.example",
  "authorization_endpoint": "https://op.example/authorize",
  "token_endpoint": "https://op.example/token",
  "userinfo_endpoint": "https://op.example/userinfo",
  "jwks_uri": "https://op.example/jwks",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic"],
  "scopes_supported": ["openid", "profile", "email"],
  "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "name", "email", "email_verified"],
  "code_challenge_methods_supported": ["S256"]
}
```

`code_challenge_methods_supported` is not an OIDC Discovery field. It is OAuth authorization server metadata, RFC 8414, which RFC 9700 recommends publishing so a client can see that the server supports PKCE and which methods. Discovery section 3 allows additional metadata. The value here is `S256` only, matching the OP's behavior. A client that treats a missing field as "PKCE is unsupported" will refuse this OP if the field is dropped; RFC 9700 says servers MUST provide a way to detect PKCE support, and the metadata field is the recommended way, not the only way.

`id_token_signing_alg_values_supported` includes `RS256` because Discovery says it MUST. `none` is absent.

`response_types_supported` is only `code`. A Dynamic OpenID Provider, as Discovery uses the term, MUST support `code`, `id_token`, and `id_token token`. This OP is not a Dynamic OP. It is a static toy with one pre-registered client. An RP that requires the implicit response types before it will talk to an OP is implementing a different profile.

Every URL in the document is `https` and has no credentials embedded in it. The RP uses these URLs and not URLs it was separately configured with. Endpoints may be on other hosts than the issuer. Google's document is the example in chapter 11: the issuer host, the token host, and the JWKS host are three different hosts. The RP does not "correct" them back onto the issuer host.

## What the RP caches

This RP fetches discovery once at process startup (`rp.New`) and keeps the endpoints and the first JWKS load in memory for the life of the process. It does not re-fetch the document on a later login. The `issuer` check runs on that startup fetch; a document that fails the check aborts startup. JWKS may still be refetched once on an unknown `kid` (chapter 06). A production client would honor `Cache-Control` and refresh; this toy does not.

`jwks_uri` from this document is the only JWKS URL chapter 06 fetches, for this issuer.

## Sources

- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html), sections 3, 4, 4.1, 4.2, 4.3
- [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414), section 2 (`code_challenge_methods_supported`), section 3.1 (where `.well-known` is inserted, which is the other rule)
- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), section 2.1.1
