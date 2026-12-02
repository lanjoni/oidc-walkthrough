# 07. Access token and ID token

Previous: [06 JWKS and signature verification](06-jwks.md) · next: [08 UserInfo](08-userinfo.md)

The token response contains two credentials that answer two different questions. Mixing them up is how an RP turns an identity assertion into an API credential, or turns an API credential into a login.

| | ID token | Access token |
| --- | --- | --- |
| Question it answers | Who authenticated, at which OP, for which client, at what time? | May this client call this resource server, for the grant the user approved? |
| Spec | Core section 2. A JWT. | RFC 6749 section 1.4. Format unspecified. OIDC does not make it a JWT. |
| Audience | The RP. `aud` contains `client_id`. | The resource server that will receive it. In this toy, the UserInfo endpoint. Not the RP. |
| Who validates it | The RP, with the OP's signing keys. | The resource server, by looking it up (this toy) or by validating it under that server's own rules. The RP checks `at_hash` against the access token string; it does not interpret `expires_in`. Lifetime is enforced when the OP's UserInfo looks the token up. |
| How it is presented | It stays at the RP. It is the input to creating a session. | `Authorization: Bearer`, to UserInfo. RFC 6750. |
| Lifetime in this toy | `exp`, 600 seconds | `expires_in`, 3600 seconds |
| Reuse | One login. The nonce binds it to one transaction. | Until it expires, against the resource it was issued for, or until the OP revokes it because the code was replayed. |

`at_hash` is the join between them. It is inside the signed ID token so the RP can see that the access token in the same response is the one the OP issued with that authentication. Chapter 05 specifies the bytes.

## What the RP does with each

The ID token, after chapter 05 passes, has been consumed. The RP keeps (`iss`, `sub`) in its session. It does not forward the ID token to UserInfo, to a reverse proxy, or to an API as a bearer credential.

The access token is stored with the session only so the RP can call UserInfo and, later, whatever resource the granted scope covers. It is not written to the browser. The browser already has an RP session cookie; giving it the access token as well creates a second credential the cookie was supposed to avoid. This client is a server-side confidential client, which is why that sentence is easy to satisfy. A browser-based client cannot keep the token out of the browser. That client is a different profile (public client, no secret) and is not this one.

The RP does not read claims out of the access token. There are none. The toy issues an opaque value on purpose. An OP that issues a JWT access token (Keycloak often does; chapter 11) has not changed the rule. A JWT access token is still an access token. Its audience is the resource server, its `typ` may say so, and the RP validates the ID token to authenticate the user.

## The failure when a resource server accepts an ID token

An ID token's audience is the client. Any component that accepts it as a bearer credential for an API is treating "the user logged in at this RP" as "the user authorized a call to this API." Every RP the user has logged into with that OP can replay the ID token at that API for as long as `exp` allows. Core section 16.8 says the same thing about access tokens used at the wrong resource: restrict the audience. The ID token is already audience-restricted, to the RP. The resource server's check is to reject a token whose audience is a client.

RFC 9068 defines one JWT profile for access tokens, with `typ` of `at+jwt` and an `aud` that is the resource. This toy does not use it. It is mentioned so a JWT-shaped access token from a real OP has a name. It is not an ID token and it is not validated with the ID token checklist. In particular, `nonce` and `at_hash` are ID token claims, and an access token's `aud` is not `client_id`.

## The failure when the RP treats the access token as the login

An opaque access token has no `iss`, no `aud`, and no `nonce`. The RP cannot tell who it is about without calling a resource, and a resource's answer is only as trustworthy as the binding in chapter 08. An access token stolen from a resource server's log authorizes calls. It does not, by itself, authenticate a browser session at the RP. The ID token is the authentication. The access token is the grant.

`token_type` being `Bearer` means the same thing for the access token that it means in RFC 6750: possession of the string is sufficient for the resource server. That is why it lives in the RP's server-side session and is sent only to the OP's UserInfo URL, over TLS, in the header. Not in a query parameter. RFC 6750 section 2.3 allows the query form and tells resource servers they SHOULD NOT support it, because URLs end up in logs and in `Referer`. This UserInfo endpoint rejects a token in the query string.

## Sources

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 2, 3.1.3.3, 3.1.3.6, 16.8
- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), section 1.4
- [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750), sections 2, 2.3
- [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068), JWT profile for access tokens. Not used by this toy. Named so a JWT access token from another OP is recognizable.
