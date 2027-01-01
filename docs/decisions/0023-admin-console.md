# 0023: The admin console and signing in to it

Status: accepted. The maintainer chose how the console is built
("React app inside the binary", 2026-12-30) and accepted the sign-in
rules, with the console on by default (2026-12-31).

## Decided: how the console is built

1. The console is a single-page app in TypeScript and React, built with
   Vite to static files. Tailscale's console is a single-page app
   too, and its open-source device web interface is React and Vite,
   embedded in the client binary.
2. Its source is in this repository, under the same licence.
3. A crate of its own embeds the built files and serves them under
   `/admin` on `listen_addr`. It knows nothing of the tailnet. The server
   takes it behind a feature.
4. `cargo build` never runs npm. CI and release jobs build the console
   first; a build without it says so at `/admin`. Release builds name
   the built files with `RUSTSCALE_WEB_DIST`, which makes a missing
   console a build error.
5. The console loads nothing from anywhere but the server: its page's
   content security policy allows scripts, styles, images and requests
   from its own origin only, and no inline script.
6. The console holds no rights. Every action is a call to the API,
   which authorizes the signed-in person by their role (note 0011's
   table). The console only hides what would be refused.
7. Where the Tailscale API v2 has an endpoint the console uses it.
   `/admin/api/` holds what the API v2 lacks: who is signed in, and
   actions only rustscale has. It is private to the console and may
   change without notice.

The alternatives were pages rendered by the server in Rust (one
toolchain, but the pages would run inside the server instead of being
an API client, and the policy editor needs a JavaScript component
anyway) and a Rust app compiled to WebAssembly (young frameworks, few
ready components).

## Decided: who may sign in, and for how long

1. **Every role but `member` opens the console**, as on Tailscale. A
   member is told the console is for administrators.
2. **Sign-in is through the identity provider that logs devices in.**
   The user's name, e-mail and role are refreshed as at a device login,
   including a role taken away by `role_groups`.
3. **Someone the tailnet has never seen becomes a user only with a role
   that opens the console.** An administrator's first sign-in needs no
   device. Anyone else who can log in at the provider leaves no user
   behind.
4. **A session lasts 30 days**, as on Tailscale. `[web]
   session_lifetime` changes it. `session_idle_timeout`, off by default,
   ends a session that goes unused, as Tailscale's optional setting
   does (5 minutes at least). Tailscale does not document what counts
   as use. Here it is what a person does: requests they cause, and
   typing or moving the pointer, of which the console tells the server
   once a minute at most. An open page that refreshes itself does not
   count.
5. **The role is read at every request.** A session records who, never
   what they may do. Losing the role or being removed ends the session
   at the next request, and regaining the role does not bring it back.
6. **Without an identity provider, a one-time link.** `rustscale web
   login --user LOGIN` prints a link that signs a browser in as that
   user, once, within ten minutes. It is made on the admin socket,
   which is already the root of authority (note 0011), so there is
   still no password store. Opening the link shows a button; only the
   button spends it, so a link preview does not.
7. **Nobody gains a role by signing in first.** The first Owner still
   comes from the socket or from `role_groups`.
8. **`rustscale web sessions list` and `revoke`** show and end
   sessions.
9. **The console is on by default**, also on a server that is upgraded.
   `[web] enabled = false` turns it off.

## How a session is protected

- The browser holds a random token in a cookie. The store keeps its
  SHA-256, so reading the database opens no session.
- The cookie is `HttpOnly`, `SameSite=Strict` and, over HTTPS, `Secure`
  with the `__Host-` prefix: scripts cannot read it, other sites'
  requests do not carry it, and no other host can set it.
- A request that changes something must carry an anti-forgery token in
  the `x-rustscale-csrf` header. The token is derived from the session
  token, and the console reads it from `/admin/api/session`.
- Where the browser names the origin of such a request (`Origin`,
  `Sec-Fetch-Site`), it must be the server's own.
- These checks are made where the session is read, so a handler cannot
  leave them out.
- `/api/v2` takes the session as it takes an access token, under the
  same checks, and the person may do what their role allows at the time
  of the request. A request that presents an access token is judged by
  the token alone. With `[api] enabled = false` programs get no answer
  there, and the console goes on working; with the console turned off a
  session opens nothing.
- Sign-in pages may not be framed or cached and load nothing.
- Starting a sign-in needs no credential, and the provider's table of
  logins in progress is shared with devices joining and SSH checks. The
  console keeps to 1,000 of them: past that, a new sign-in takes the
  place of the oldest one still waiting, at the provider too. One
  address keeps to 100 of them in the same way (note 0034), so a flood
  from one address delays only sign-ins from there. One from many
  addresses can delay other console sign-ins, never a device.
- Sign-ins, refusals and sign-outs are logged with the user and the
  session's number, never a token.

- `/admin` is also where clients send a person whose device waits for
  approval (note 0019), who may be nobody the console admits. So the
  page says how a device is approved before anyone signs in, and still
  does with the console turned off.

## Trade-offs

- 30 days is long for a session that can rewrite the policy. It follows
  Tailscale, and signing in again costs one click at the provider.
  Sites that want less set `session_lifetime` or an idle timeout.
- A provider's `role_groups` are read at sign-in only, as for devices.
  A group removed at the provider takes effect at the next sign-in, or
  at once with `users set-role` or `web sessions revoke`.
- A sign-in link is a bearer secret for ten minutes and appears in the
  address bar and in a reverse proxy's access log. It works once.
- Members cannot manage their own devices in the console. Tailscale
  gives them no console either; this can be added later.

## Changes to the plugin traits

- `Store` gains console sessions: `create_web_session`,
  `web_session_by_token_hash`, `list_web_sessions`,
  `touch_web_session`, `delete_web_session` and
  `delete_web_sessions_expiring_by`. Deleting a user deletes their
  sessions, and so does `set_user_role` with a role that does not open
  the console: the sessions end with the change, wherever it comes
  from, not at the browser's next request.
- `InteractiveAuth` has no new method. A console sign-in is a login
  with `LoginPurpose::Join`: who the person is matters, and a session
  the provider already has with the browser will do.
- Starting a login again for a registration ends the login started
  before. The console's bound on its sign-ins in progress rests on it,
  since it takes a waiting sign-in's place by reusing its registration.
  The server keeps the rule for every provider (note 0033).
- SQLite: one migration adding `web_sessions`.

## How it is checked

- The store's rules run against both backends in the shared suite.
- The core's rules (who is admitted, what ends a session) are tested on
  the core.
- The server's pages are driven as a browser would, with a stand-in
  provider: cookie attributes, refusals of members and strangers, every
  forgery check, the link's single use and its ten minutes.
- Against Dex, a real OpenID Connect provider, in the Docker tests: an
  administrator by the provider's groups signs in, a member is refused,
  a session is revoked from the command line, and a link signs a local
  user in.
- The console itself runs in Chromium against the `rustscale` binary
  serving HTTPS: a person signs in with a link, sees who they are, and
  signs out. That is where the browser's own behaviour is checked: the
  cookie's attributes as the browser stores them, the anti-forgery
  header and `Origin` on the sign-out request, and that the page's
  content security policy refuses nothing the console needs.
- What the console does to a machine is checked where it counts, on
  official Tailscale clients: one approved in the browser starts
  running, and sees its peer renamed, with the route that was enabled,
  and gone once it is removed. A policy file saved in the browser takes
  their peers away, and an auth key made there joins one.

Headscale has no console, so there is nothing to compare against
there.
