# 0034: Limits per client address, behind a reverse proxy

Status: accepted. The maintainer chose to have the limits on by default,
and to read `X-Forwarded-For` only from trusted proxies (2027-01-01).
Point 9 was added later: the maintainer chose to have it always on
(2027-01-02).

## The problem

Three things can be asked of the server by anyone, with no credential:

- a connection, to the control protocol (`/ts2021`) or the built-in relay
  (`/derp`);
- a login page for a new device, which waits 15 minutes for someone;
- a sign-in to the admin console, which waits as long.

Logins and sign-ins were limited in all, so one client could use up what
there is for everyone. Connections were not limited.

A limit per address solves this, but most servers stand behind a reverse
proxy, where every client has the proxy's address. Limited as one client,
they would all be locked out by the first that misbehaves.

## Decision

1. **`trusted_proxies` lists the reverse proxies**, as addresses or
   ranges. It is empty by default. The name and meaning are Headscale's.
2. **Only those are believed about a client's address**, and only in
   `X-Forwarded-For`. It is read from the end, past the trusted proxies.
   What a client put there itself comes before that and is not used.
3. **A proxy nobody listed is not taken for one client.** While the list
   is empty, a request counts as from an unknown address when it comes
   from this machine, or from a private network with a proxy's header.
   Only the limits in all apply, and the log says once which address to
   add. From a public address the header changes nothing.
4. **The limits are always on and fixed.** One address (one /64 for IPv6)
   can hold:

   | | One address | In all |
   | --- | --- | --- |
   | Connections that are not upgraded | 500 | 5,000 |
   | Connections of machines not in the tailnet | 500 | 5,000 |
   | Devices waiting for a login | 200 | 10,000 |
   | Relay connections that have not proven their key | 200 | 2,000 |
   | Console sign-ins | 100 | 1,000 |

5. **Devices of the tailnet always get in.** The Noise handshake names the
   machine, and when the limit is reached the store is asked whether it is
   in the tailnet. But anyone who saw a handshake can send it again, and
   only the first request shows that it is the device. So a connection
   counts as a stranger's until the first request of a machine in the
   tailnet, or until its machine joins. Those let in past the limit have
   as many places again until they ask for something, and a new one takes
   the place of the oldest.
6. **A refusal says when to come back.** A device over the limit on logins
   gets `429` with `Retry-After`. Tailscale's clients know that answer to
   a registration: since 1.98 they tell the user that it is rate limited,
   and wait. An auth key needs no login page, so it works meanwhile.
7. **Relay connections and console sign-ins are not refused.** A new one
   takes the place of the oldest from the same address, or of the oldest
   of all. The relay cannot know a device of the tailnet before its
   handshake is over. That takes a moment, so a device that connects is
   not the oldest, however many connections others hold open.
8. **A control connection on which nothing is asked for 30 seconds after
   it opened is closed.**
9. **Every connection has to ask for something**, from the moment it
   opens. The first request has to come within 30 seconds, and each
   later one within 3 minutes of the one before, or the connection is
   closed. Over the limit, a new one takes the place of the one whose
   last request is the longest ago. This ends when the connection is
   upgraded, to the control protocol or the relay, which have the limits
   above. What may be a reverse proxy's connection counts only in all.

## What Tailscale and Headscale do

Tailscale does not document its limits. Its client shows that the service
answers registrations with `429` and `Retry-After`, and its relay can
limit how fast it accepts connections, though not by address. Headscale
has `trusted_proxies`, and limits requests to its API by address, but
none of the three things above.

## Trade-offs

- A limit on how many are held, not on how fast they come. It needs no
  tuning, and no one is refused for being quick. It does not limit the
  work a fast client causes.
- Someone with many addresses still gets past the limit per address and
  can reach those in all. New devices and console sign-ins then suffer,
  devices of the tailnet do not.
- People who share an address share its limits. 200 devices waiting for a
  login at once behind one address is far more than an office needs.
- On a private network with no proxy listed, a client can send the header
  to escape the limit per address. It then gains what every client had
  before.
- A proxy on another machine that is not listed and sends no such header
  cannot be told from a client, and its clients share one address's limits.
- Three minutes between two requests is long for a client that means
  harm. But proxies keep connections to use them again (nginx for one
  minute by default, Caddy for two), and one that the server closes just
  as the proxy sends a request on it is an error for a client.
- While no proxy is listed, a connection from a private network may be a
  proxy's, and nothing tells before its first request. So clients that
  connect from one directly share the limit in all. Listing a proxy, or
  any address where there is none, ends that.
- Point 9 could be left to the reverse proxy. A server that clients reach
  directly would then stay open to such connections.
- An answer that takes longer than three minutes to send is cut off. The
  largest are the console's files, of a few hundred kilobytes.
