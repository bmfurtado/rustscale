# 0020: Remote client updates

Status: accepted (2026-12-30). Asking a device to update follows
Tailscale's own service. For "update available" the maintainer chose
"fetch by default, with an off switch".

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

## "Update available": fetch the list by default

Tailscale's service knows which client is newest because it publishes
them. A server of our own has to ask. The maintainer chose, of three
options: fetch the list by default, with a switch to turn it off.

1. The server reads Tailscale's public list of its newest stable
   clients, `https://pkgs.tailscale.com/stable/?mode=json`, when it
   starts and every six hours. Headscale does the same.
2. `nodes list` marks a device whose client is older than the newest
   for its kind: Linux, Windows, macOS, Synology. Phones are updated by
   their app stores and are never marked.
3. A device is marked only when the server knows. It does not know when
   the list could not be read yet, when the device reports no version,
   or when the list names no client for that kind of device.
4. `[auto_update] check_client_versions = false` turns the reading off.
   The server then never calls the package server, and no device is
   marked.
5. `client_versions_url` names another place to read the list from, for
   a copy kept on one's own network. Only `https`, or `http` on the
   same machine.
6. The server starts whether or not the list can be read. A read that
   fails keeps the last list that was read.

### Trade-offs

- Tailscale's package server sees the address of the rustscale server
  four times a day. Nothing about the tailnet or its devices is sent.
  rustscale already fetches Tailscale's relay list by default
  (`0008-derp-relays.md`).
- The other options were to fetch only when the operator turns it on,
  which shows nothing out of the box, and not to build it.
- The list says which client is newest, not which fixes a security
  problem. Tailscale's console tells the two apart; rustscale cannot.
- The list is kept in memory. After a restart no device is marked until
  the first read, a moment later.
