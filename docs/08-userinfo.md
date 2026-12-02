# 08. UserInfo

Previous: [07 Access token and ID token](07-access-token-and-id-token.md) · next: [09 Discovery](09-discovery.md)

UserInfo is a protected resource. Core section 5.3: the client presents the access token and receives claims about the end-user the grant was for. It is how `profile` and `email` are delivered in this toy. The ID token already authenticated the user before this call happens. A failed UserInfo call does not undo that authentication. A UserInfo response whose `sub` does not match the ID token is discarded, and so is the access token.

## Request

Core 5.3.1. `GET` or `POST`. The access token is a bearer token (RFC 6750 section 2). The RECOMMENDED form, and the one this client uses, is `GET` with the header.

```http
GET /userinfo HTTP/1.1
Host: op.example
Authorization: Bearer ACCESS_TOKEN
Accept: application/json
```

The OP accepts `POST` with the same header, because Core says the endpoint MUST support both methods. It rejects the token in the query string (chapter 07). It rejects an ID token presented here. The lookup is on the access-token store.

TLS is required (Core 5.3). The endpoint SHOULD send CORS headers if browser-based clients will call it. This client is server-side and does not need them. The discovery document and `jwks_uri` are the endpoints a browser-based client would have to read; Core and Discovery say those SHOULD support CORS. The authorization endpoint SHOULD NOT be fetched with CORS; the browser is redirected to it.

## What the OP returns

Core 5.3.2. A JSON object, `Content-Type: application/json`, UTF-8. `sub` MUST be present. Claims the scope does not grant are omitted, not returned as `null` or `""`. Omitting a claim the client asked for is not an error. The OP may omit a granted claim for a privacy reason; that is also not an error.

This toy's grant of `openid profile email` returns:

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "sub": "248289761001",
  "name": "Jane Doe",
  "email": "janedoe@example.com",
  "email_verified": true
}
```

`name` is one of the claims `profile` requests (Core 5.4). This toy returns `name` and not the rest of the profile set (`family_name`, `picture`, and the others listed in that section). A partial profile is conformant. `email` and `email_verified` are the `email` scope. `email_verified` is the JSON boolean `true`.

`sub` here is the same identifier as `sub` in the ID token, because the subject type is `public` (Core section 8). A pairwise subject identifier is a different `sub` per client, derived so two clients cannot correlate the user. This OP does not issue pairwise identifiers. An RP that compares UserInfo `sub` to the ID token `sub` still works with pairwise identifiers, because both values are the pairwise value for this client. An RP that compares either of them to a `sub` it received as a different client does not.

The response is not a JWT. A signed UserInfo response is a JWT with `iss` and `aud` (Core 5.3.2) and `Content-Type: application/jwt`, and it has to be negotiated at registration. This client did not negotiate it. If a real OP returns `application/jwt` anyway, this client rejects the response rather than parsing a JWT with the JSON parser. Chapter 11's client has to look at the content type.

## The check that makes the response usable

Core 5.3.2, the note on token substitution (Core section 16.11):

> The `sub` Claim in the UserInfo Response MUST be verified to exactly match the `sub` Claim in the ID Token; if they do not match, the UserInfo Response values MUST NOT be used.

The ID token is signed and audience-restricted. The UserInfo response in this toy is not signed. Its only link to the authentication is the access token, and access tokens can be substituted: the RP could be holding an ID token for user A and an access token for user B if it skipped `at_hash` or mixed up two in-flight logins. The `sub` comparison catches that. On a mismatch the RP uses none of the UserInfo claims and discards the access token. It does not replace the session's `sub` with the UserInfo `sub`. The session was established from the ID token.

Core 5.3.4 adds: verify, through the TLS server certificate, that the OP that responded is the OP the RP called. The URL called is the `userinfo_endpoint` from the discovery document of the issuer the RP already checked. This client does not follow a redirect. A redirect would carry the bearer token to whatever URL the OP named.

## Errors

RFC 6750 section 3. An expired, revoked, or unknown token:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="invalid_token", error_description="The access token expired"
```

The RP does not retry with the ID token. It does not treat 401 as a failed login. The user is already authenticated. The profile claims are simply unavailable. A new access token requires a new grant; this toy has no refresh token, so the path is a new authorization request.

`insufficient_scope` would be 403 with a `WWW-Authenticate` error of `insufficient_scope` (RFC 6750 section 3.1). This endpoint does not use it. A token without the `email` scope gets a response that omits email, rather than an error, matching Core's rule that a missing claim is not an error.

## Sources

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 5.3, 5.3.1, 5.3.2, 5.3.3, 5.3.4, 5.4, 8, 16.11
- [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750), sections 2, 3, 3.1
