# 10. What breaks

Previous: [09 Discovery](09-discovery.md) · next: [11 A real OpenID Provider](11-real-idp.md)

Each row is one check this RP performs, what it binds, and the attack that succeeds if that check is removed and nothing else is added. Where another check already stops the same attack, the row says so. The requirement levels are the spec's, not this toy's. This toy requires all six. The spec does not, and the difference matters when you read someone else's client.

| Check | Binds | If it is skipped |
| --- | --- | --- |
| `state` | The browser callback to the RP transaction that started the request | Login CSRF, unless `nonce` or a user-agent-bound PKCE verifier is checked before a session exists |
| `nonce` | The ID token to that same transaction | ID token replay. Code injection goes undetected at the client. A stolen code redeemed directly at the token endpoint is not stopped by `nonce` |
| PKCE S256 | The authorization code to the client instance that created the verifier | A stolen code is redeemed by whoever holds it, for a public client. For a confidential client, code injection into the legitimate redirect still works if `nonce` is also unchecked |
| `aud` | The ID token to this `client_id` | An ID token minted for a different client of the same OP is accepted as a login here |
| `iss` | The ID token to this OP | (`iss`, `sub`) collapses across issuers. A client that lets the token choose the JWKS follows an attacker's issuer. Mix-up, once this client has a second OP |
| `exp` | The ID token to a time window | An old ID token is still a login. The RP session lifetime is a separate number and does not fill in for this |

## `state`

Core 3.1.2.1: RECOMMENDED. An opaque value the client uses to maintain state between the request and the callback. The text says CSRF mitigation is typically done by binding that value to a browser cookie. RFC 6749 section 10.12: the client MUST protect its redirect URI against CSRF, typically with a value bound to the user agent, and the client SHOULD use `state` to deliver that value.

The attack, with no `state`, no `nonce` check, and no user-agent-bound verifier: the attacker starts a login at the RP with their own account at the OP, stops at the redirect, and gets the victim's browser to request the RP's callback with the attacker's code. The RP redeems the code and opens a session as the attacker. The victim then uses the RP as the attacker. That is login CSRF. It is the opposite of "the attacker becomes the victim." The victim becomes logged in as the attacker, and types data into the attacker's account.

RFC 9700 section 2.1: a client that has established the server supports PKCE MAY rely on PKCE for this CSRF protection, and in OIDC the `nonce` parameter provides CSRF protection. Both of those sentences assume the value is bound to the user agent and is checked before any token is used. A PKCE verifier that lives in the RP's server-side session is that binding. A `nonce` checked against the same session is that binding. `state` is the check that fails at the callback, before the token request. The other two fail later, at the token endpoint and at the ID token. This RP does all three so a bug in one is still caught by the others, and so the failure shows up at the earliest hop.

Dropping `state` while keeping a checked, session-bound `nonce` does not by itself reopen login CSRF. Dropping all three does.

## `nonce`

Core section 2 and section 3.1.2.1. OPTIONAL on the code flow, REQUIRED on the implicit flow. If the authentication request includes it, the OP MUST copy it into the ID token unmodified, and the client MUST verify equality. The client SHOULD detect replay. Entropy is a MUST.

Two different failures:

ID token replay. The attacker obtains an ID token from a previous login (a log, a trace, a token the RP accepted and then echoed into a debug tool) and presents it to an RP that treats "a structurally valid ID token" as a login. With `nonce`, the RP only accepts an ID token whose `nonce` is the one stored for a login that is in progress, and it deletes that stored value when the login succeeds. A captured token matches nothing. This matters most for a client that receives ID tokens from somewhere other than its own token-endpoint call. Core's signature shortcut in section 3.1.3.7 step 6 is specifically about the token endpoint's TLS, and it does not extend to an ID token that arrives any other way.

Code injection. RFC 9700 section 4.5.3.2. The attacker has a code for their own account. They deliver it to the victim's callback in place of the victim's code. The victim's RP redeems it, because the RP holds the client secret. The ID token that comes back contains the attacker's `nonce`, not the `nonce` stored in the victim's session. The RP rejects it, provided it checks `nonce` before using either token. RFC 9700 is explicit that the tokens are disregarded until that check succeeds. A client that creates the session from the access token first, and checks `nonce` later, has already lost.

`nonce` does not protect a public client from a stolen code. The attacker redeems the code at the token endpoint themselves. The legitimate RP never sees the ID token, so it never compares `nonce`. PKCE is what stops that redemption. RFC 9700 section 4.5.3.2 says this directly.

## PKCE

RFC 7636. The authorization request carries `BASE64URL(SHA256(code_verifier))`. The token request carries `code_verifier`. The OP recomputes and compares. A party that can see the authorization request, which includes the browser, still cannot produce the verifier.

Public client. There is no client secret. Anyone who obtains the code can POST it to the token endpoint. Codes leak through the places RFC 6749 and Core already worry about: the redirect in the browser history, a custom URI scheme on a device where another app registered the same scheme (RFC 7636 section 1), an open redirector, a `Referer`. Core section 16.10 notes that a code stolen from the user agent is not useful if client authentication or an encrypted response is in place. A public client has neither. RFC 9700 section 2.1.1 therefore says public clients MUST use PKCE. S256 specifically: `plain` puts the verifier on the authorization request, which is the request the attacker can already see, so `plain` does not hold against an attacker who can read that request (RFC 9700 section 2.1.1: clients SHOULD use a method that does not expose the verifier; S256 is the only such method).

Confidential client. The secret stops the attacker from redeeming a stolen code themselves. It does not stop them from injecting that code into the legitimate client's redirect and letting the legitimate client redeem it with its own secret. The redeemed ID token is the attacker's if it was the attacker's code, or the victim's if the attacker is replaying a stolen victim code into their own session. PKCE fails the token request because the verifier in the client that redeems the code is not the verifier that produced the challenge stored with the code. RFC 9700 RECOMMENDS PKCE for confidential clients for this reason, and allows `nonce`, with the conditions in section 4.5.3.2, as the OIDC alternative. This client uses both. Removing PKCE and keeping `nonce` still detects injection at the ID token, and does not stop a public-client redemption. This client is confidential. The next client someone builds from this spec, a native app or a SPA, will not be.

Downgrade. If the OP honors `code_verifier` only when it feels like it, the attacker strips `code_challenge` from the authorization request (a modified request, or a client tricked into not sending one) and the code is unbound. RFC 9700 section 2.1.1: if the client sent a `code_challenge`, the server MUST enforce `code_verifier`, and a token request containing `code_verifier` is accepted only when the authorization request had a `code_challenge`. This OP requires the challenge on every authorization, so there is no request to downgrade to.

## `aud`

Core section 2: `aud` MUST contain the RP's `client_id`. Core 3.1.3.7 step 3: the RP MUST reject a token that does not list it as an audience, and MUST reject additional audiences it does not trust.

The attack: the victim authenticates at the same OP through a client the attacker controls. That client can be a second RP the attacker registered. The OP issues an ID token whose `sub` is the victim and whose `aud` is the attacker's `client_id`. The attacker presents that token to your RP. Signature, `iss`, `exp`, and `sub` are all valid. The token is a true statement, for a different audience. Without the `aud` check the RP accepts it and opens a session as the victim.

This is the token-substitution case Core section 16.11 describes, specialized to audience. `at_hash` does not catch it. The access token, if one is attached, hashes correctly; it is just not a token your RP was issued.

A token with `aud` of `[your-client, attacker-client]` is the same hole in the other direction. The attacker, as the extra audience, can replay the token wherever that other audience is accepted. This RP trusts one audience, itself, and rejects the rest.

## `iss`

Core section 2 and Core 3.1.3.7 step 2: `iss` MUST exactly equal the issuer identifier of the OP. Discovery section 4.3: the `issuer` in the discovery document MUST be identical to the URL the document was fetched from, and identical to `iss` in the tokens.

`sub` is unique per issuer, not globally (Core section 5.7). Two OPs can both issue `sub` = `248289761001` for two different people. The account key is (`iss`, `sub`). An RP that keys its user table on `sub` alone merges those people the moment it trusts a second issuer. Chapter 11 is that moment.

Signature verification with a pinned JWKS does not make the `iss` check redundant. It does make one specific forgery fail: an attacker who signs their own token with their own key will fail the signature check against the honest JWKS. The checks that `iss` is still doing:

- The RP fetches the JWK Set from the issuer it started with, not from an issuer string inside the unverified token. A client that does the opposite, "read `iss`, fetch that issuer's JWKS, verify," verifies the attacker's signature with the attacker's key and has checked nothing. Core section 10.1 says the client uses the keys provided by the issuer. The issuer has to be the one the client intended, chosen before the token is trusted.
- Mix-up, when the client talks to more than one OP. RFC 9700 section 4.4. The user is sent to OP A, and the client is tricked into redeeming the code at OP B, or into associating the result with the wrong server. The `iss` claim (or the RFC 9207 `iss` response parameter, checked at the callback) tells the client which OP actually issued the result. With one OP configured, there is nothing to mix. The check is in the client now so that adding the second issuer in chapter 11 does not require remembering this paragraph.
- Discovery substitution. A document whose `issuer` does not match the URL the RP fetched is how an RP is handed an attacker's `authorization_endpoint` under an honest name. Chapter 09.

## `exp`

Core section 2: on or after `exp` the RP MUST NOT accept the ID token for authentication. Leeway of a few minutes is permitted. The same paragraph says this time is unrelated to the session between the RP and the OP.

Without the check, an ID token stolen from a log is a login forever. `iat` being present does not expire the token. `nonce` limits replay only while the RP still has the login transaction. A client that later grows an endpoint for "here is an ID token, please start a session," and that does not check `exp`, accepts every token it has ever issued that still has a signature.

Skipping `exp` does not extend the access token. The access token has its own lifetime, enforced by the OP at UserInfo. Skipping `exp` does not extend the authorization code. Those are separate stores.

A clock skew allowance that is hours long is the same bug with a delay. This RP uses 60 seconds.

## Checks this list assumes are still there

Removing any of these fails the login even if the six above are perfect.

| Check | What goes wrong without it |
| --- | --- |
| Exact `redirect_uri` match, no wildcards | The code is delivered to the attacker's URL. RFC 6749 section 10.6, Core 3.1.2.1, RFC 9700 section 2.1. The OP must not redirect at all when the URI does not match. |
| Authorization code single use, and revoke on reuse | A code seen once on the wire is redeemed twice. RFC 6749 sections 4.1.2 and 10.5. |
| `alg` allow-list, keys only from `jwks_uri` | `alg=none`, or HMAC with a secret the attacker knows, or a key fetched from `jku` inside the token. Core section 2, section 10.1, RFC 8725. |
| UserInfo `sub` equals ID token `sub` | The profile the RP displays belongs to a different grant than the user it authenticated. Core 5.3.2, section 16.11. |
| TLS on the authorization, token, UserInfo, discovery, and JWKS endpoints | The code, the verifier, the tokens, and the keys are readable on the path. Core 3.1.2, 3.1.3, 5.3, Discovery section 3. |
| Form CSRF and framing controls on the OP login page | Login CSRF and clickjacking at the OP, which issue a code for the attacker's account before `state` ever gets a chance. RFC 6749 sections 10.12 and 10.13. |

## Sources

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 2, 3.1.2.1, 3.1.3.7, 5.3.2, 5.7, 10.1, 16.8, 16.10, 16.11
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html), section 4.3
- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), sections 4.1.2, 10.5, 10.6, 10.12, 10.13
- [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), sections 1, 4
- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), sections 2.1, 2.1.1, 4.4, 4.5.3.1, 4.5.3.2
- [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725)
- [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)
