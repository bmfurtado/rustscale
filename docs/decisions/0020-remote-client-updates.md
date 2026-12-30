# 0020: Remote client updates

Status: proposed. The first section follows Tailscale's own service and
is built. The second is a choice for the maintainer and is not built.

## What Tailscale's own service does

The admin console has a **Start update** button for a device. It is
there only when the device has auto-updates enabled and is online. The
control server then asks the client to update itself; the client runs
`tailscale update`. The console also marks devices for which a newer
client exists ("Update available").
(https://tailscale.com/docs/features/client/update)

Headscale's development branch has the same as
`headscale nodes update-client`, and reads which client is newest from
Tailscale's package server.

## Asking a device to update: as Tailscale

1. `rustscale nodes update-client <id>` asks one node.
2. A node is asked only if both hold, as for Tailscale's button:
   - the device said it allows remote updates
     (`tailscale set --auto-update` on the device), and
   - the device is connected.
   Otherwise the command says which of the two is missing, and the
   device is sent nothing.
3. The request reaches the client on its map stream. The client answers
   on its own encrypted connection to the server. The server takes the
   answer only from the machine it asked: another device that learns
   where to answer cannot answer for it.
4. The command ends when the client says it started the update. It does
   not wait for the update to finish. If the client refuses, the command
   prints the client's reason. If nothing comes within 10 seconds, it
   says so.
5. `nodes list` shows the client version of each node. A node is shown
   as updating from the moment its client started until it reports
   another version, for 10 minutes at most. A client says nothing when
   an update fails, so after 10 minutes the mark is dropped.
6. A node is asked once at a time. Asking again while the first request
   waits gives the same answer and sends nothing more.
7. Nothing is stored. After a restart of the server no node is shown as
   updating, even if one still is.

The core operation is `Tailnet::update_client`, so the Tailscale API
can offer it too.

### Trade-offs

- The 10 minutes are Headscale's number. What Tailscale's service uses
  is not documented.
- The text of a client's refusal comes from the device, so its owner
  controls it. It is cut to 256 bytes and stripped of characters that
  could rewrite a terminal before it is printed or logged.
- The update itself is Tailscale's: the client downloads it from
  Tailscale's package server. rustscale only passes the request on, and
  cannot make a device install a client of the server's choosing.

## "Update available": the maintainer's choice

Tailscale's service knows which client is newest because it publishes
them. A server of our own has to ask. The list is public, at
`https://pkgs.tailscale.com/stable/?mode=json`.

1. **Fetch the list by default, with a switch to turn it off.**
   Recommended. This is what Headscale does (at start and every six
   hours). `nodes list` then says for each node whether a newer client
   exists. The server calls Tailscale's package server, which learns
   the server's address and nothing about the tailnet. rustscale
   already fetches Tailscale's relay list by default
   (`0008-derp-relays.md`).
2. **The same, but off until the operator turns it on.** The server
   calls nobody unless told to. Out of the box nothing says a client is
   out of date.
3. **Do not build it.** `nodes list` shows versions; the operator
   compares them with Tailscale's releases by hand.
