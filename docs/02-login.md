# 02. Login and consent

Previous: [01 Authorization request](01-authorization-request.md) · next: [03 Authorization code](03-authorization-code.md)

Once the authorization request is valid, the OP authenticates the end-user and obtains an authorization decision. Core 3.1.2.3: the method of authentication is outside the spec. Core 3.1.2.4: the OP MUST obtain an authorization decision before it releases information to the RP. The decision may be an interactive consent screen or a pre-established grant. This toy uses a screen, so the step is visible.

Nothing in this chapter is an OIDC HTTP message. A capture of a working login shows an HTML form, then a 302 back to the RP. The protocol resumes in chapter 03 at that 302.

## When the OP must, and must not, interact

Core 3.1.2.3:

- No OP session: the OP authenticates the end-user. This toy shows the login form.
- `prompt=login`: the OP authenticates the end-user again even if a session exists, and `auth_time` becomes the time of that authentication.
- `prompt=none`: the OP MUST NOT show a page. If it cannot complete from an existing session and an existing grant, it redirects back with `login_required`, `interaction_required`, or `consent_required` as appropriate (Core 3.1.2.6).
- `prompt=none` together with any other `prompt` value: `invalid_request`.
- `max_age` is present and the session's `auth_time` is older than that many seconds: the OP re-authenticates. `max_age=0` is the same requirement as `prompt=login`. When `max_age` was on the request, the ID token MUST include `auth_time`. This OP includes `auth_time` on every ID token anyway.

This toy's client sends none of those parameters. The OP still implements the three bullets that change control flow (`prompt=login`, `prompt=none`, `max_age`), because ignoring them would issue a code Core forbids issuing.

Unknown `prompt` values: Core allows the OP to return an error or to ignore the value. This OP ignores a single unrecognized `prompt` value. It does not ignore `none`.

## Login form

`GET /authorize` responds 200 with a form. The form posts to the OP.

```html
<form method="post" action="https://op.example/login">
  <input type="hidden" name="request_id" value="TRANSACTION">
  <input type="hidden" name="csrf" value="CSRF">
  <input type="text" name="username" autocomplete="username">
  <input type="password" name="password" autocomplete="current-password">
  <button type="submit">Sign in</button>
</form>
```

`request_id` identifies the authorization transaction from chapter 01. `csrf` is a second CSPRNG value. Storing it only in the transaction is not enough: the attacker can open `/authorize` themselves, read the form, and replay `request_id` and `csrf` from a page they control. The OP also sets a cookie when it renders the form.

| Attribute | Value |
| --- | --- |
| Name | `op_form` |
| Flags | `HttpOnly`, `Secure`, `SameSite=Lax` |
| Value | a new random id, if the browser did not already present one |

The server stores `csrf` under that cookie id. `POST /login` is accepted only when the cookie is present and the hidden field matches the stored value. A post that does not is rejected with 400 and creates no session. The consent post in the next section uses the same cookie and the same check.

That pair is there because of RFC 6749 section 10.12: the authorization server MUST prevent CSRF on its own endpoints. The attack on this form is login CSRF against the OP. The attacker submits their own credentials in the victim's browser, the victim's browser receives an OP session for the attacker, and a later code issued from that session authenticates the RP as the attacker. A cross-site POST does not include a `SameSite=Lax` cookie, so the attacker's form cannot complete the check even when the attacker knows `request_id`.

The response also carries:

```http
Content-Security-Policy: frame-ancestors 'none'
X-Frame-Options: DENY
```

RFC 6749 section 10.13: the authorization server MUST prevent clickjacking on the authorization page. Framing the login and consent pages is how that attack is carried out.

The OP session cookie, set only after a successful password check:

| Attribute | Value |
| --- | --- |
| Name | `op_session` |
| Flags | `HttpOnly`, `Secure`, `SameSite=Lax` |
| Value | new session id, generated at login. A session id that existed before the password check is not reused. |

The Go processes omit `Secure`, because they listen on `http://127.0.0.1`. See chapter 00. `HttpOnly` and `SameSite=Lax` are set.

Wrong password: the form is shown again. The OP does not redirect to the RP, and does not issue a code. A deny happens on the consent screen, not here.

Password check: both the posted username and password are compared with `oidc.Eq` against `TOY_USER` and `TOY_PASSWORD` (no short-circuit on the username). Either mismatch is a failed login. The failure response is the form again, the same response for a wrong username or a wrong password. This is one configured user, not a directory. The username is not a secret; it is written in chapter 00.

## Consent

After authentication, `POST /login` responds 200 with a consent page, or the existing session skips straight to it.

The page shows the `client_id`, the host of the redirect URI, and the scopes in words: sign-in (`openid`), profile, email. The user can allow or deny. Both buttons post to `/consent` with `request_id` and `csrf`.

Deny is an authorization decision. The OP redirects:

```http
HTTP/1.1 302 Found
Location: https://rp.example/callback?error=access_denied&state=STATE
```

Allow binds the transaction to `sub` and `auth_time` and continues with chapter 03.

The OP does not skip consent on a later login in this toy. Core permits a previously stored grant. Showing the screen every time keeps the step on the path you are studying. A stored grant is still an authorization decision; omitting the screen is not the same thing as forgetting the check.

## What this step produces

A transaction that now has `sub` and `auth_time`, plus a valid OP session cookie. No token exists yet. No redirect to the RP has happened yet on the success path. The next response is the 302 in chapter 03.

## Sources

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), sections 3.1.2.3, 3.1.2.4, 3.1.2.6
- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), sections 10.12, 10.13
