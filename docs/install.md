# Installing rustscale

rustscale is one program, `rustscale`. It runs the control server
(`rustscale serve`) and is also the admin tool that talks to a running
server. It needs a config file, a directory to keep its state in, and a
reverse proxy in front of it that terminates TLS.

There are four ways to get it:

- [a container image](#container-image),
- [a Debian package](#debian-and-ubuntu-package), for Debian and Ubuntu,
- [a release archive](#release-archive-with-systemd) with a statically
  linked Linux binary and a systemd unit, for other distributions,
- [building from source](#from-source).

> **No release has been published yet.** Until the first one, the image
> the packages and the archives below do not exist: build the image yourself with
> `docker build -t rustscale .` in a checkout, or build from source.
> rustscale is pre-alpha; see the [README](../README.md) for what works.

## Configuration

Copy [`config-example.toml`](../config-example.toml), which shows every
key with its default, and set `server_url` to the `https://` address
clients will use. The defaults for everything else fit both the image and
the systemd unit:

| What | Default |
| --- | --- |
| Config file | `/etc/rustscale/config.toml` (`-c` to change) |
| Database and Noise key | `/var/lib/rustscale/` |
| Admin socket | `/var/run/rustscale/rustscale.sock` |
| Listens on | `0.0.0.0:8080`, plain HTTP |

`rustscale configtest` checks a config file without starting anything. It
also reads the files the config names, such as certificates and secrets,
so run it as root or as the server's user. It contacts nobody: whether an
identity provider answers shows when the server starts.

Back up `/var/lib/rustscale`. It holds the database and the server's
Noise key; without the key every node has to log in again.

## Container image

Images are published for `linux/amd64` and `linux/arm64`:

```sh
docker pull ghcr.io/bmfurtado/rustscale:latest
```

Tags are `latest`, the version (`1.2.3`) and its minor series (`1.2`).
The image holds the binary, CA certificates and nothing else: no shell.
It runs as an unprivileged user (uid and gid 65532).

```sh
docker run -d --name rustscale --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v ./config.toml:/etc/rustscale/config.toml:ro \
  -v rustscale-data:/var/lib/rustscale \
  ghcr.io/bmfurtado/rustscale:latest
```

Or with Compose:

```yaml
services:
  rustscale:
    image: ghcr.io/bmfurtado/rustscale:latest
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - ./config.toml:/etc/rustscale/config.toml:ro
      - rustscale-data:/var/lib/rustscale

volumes:
  rustscale-data:
```

The port is bound to this machine only, for a reverse proxy on the same
host. If the proxy runs in another container, put both on one network and
leave `ports` out.

A named volume, as above, is writable by the image's user from the start.
A directory of the host mounted on `/var/lib/rustscale` must be owned by
uid 65532 (`chown 65532:65532 <dir>`).

The config file must be readable by that user too. If it holds a secret,
such as an inline OIDC client secret, give it to that user alone instead
of making it readable by everyone: `chown 65532 config.toml && chmod 0600
config.toml`.

Admin commands run inside the container, where the admin socket is:

```sh
docker exec rustscale rustscale users create alice
docker exec rustscale rustscale preauthkeys create --user alice
```

A command that reads a file, such as `policy set --file`, needs the file
inside the container: mount it, or copy it in with `docker cp`.

## When the server refuses its stored policy

A server that cannot enforce the policy in its database does not start,
which can happen after moving to another version. The log says what is
wrong with it. Stop the server, so that it is not restarted in between,
and mend the policy:

```sh
sudo systemctl stop rustscale
sudo rustscale policy get --offline > policy.hujson
# edit policy.hujson
sudo rustscale policy set --offline --file policy.hujson
sudo systemctl start rustscale
```

With Docker, run the commands in a container of their own, with the
server's volumes and its own image: another version could take a policy
the server refuses, and would move the database to its own version.

```sh
docker stop rustscale
image=$(docker inspect -f '{{.Image}}' rustscale)
docker run --rm --volumes-from rustscale "$image" \
  policy get --offline > policy.hujson
# edit policy.hujson
docker run --rm --volumes-from rustscale \
  -v ./policy.hujson:/policy.hujson:ro "$image" \
  policy set --offline --file /policy.hujson
docker start rustscale
```

Both commands refuse to work while a server runs on the database, in
whichever container.

## Debian and Ubuntu package

Each release has a package per architecture, `rustscale_<version>_amd64.deb`
and `…_arm64.deb`, on the
[releases page](https://github.com/bmfurtado/rustscale/releases). It
installs the binary as `/usr/bin/rustscale`, the systemd unit, and the
example config as `/etc/rustscale/config.toml`, and creates the
`rustscale` user the server runs as.

```sh
sudo dpkg -i rustscale_<version>_amd64.deb
sudoedit /etc/rustscale/config.toml     # set server_url
sudo systemctl start rustscale
```

The server is enabled at boot but not started by the installation, since
it needs `server_url` first. Installing a newer package restarts it and
keeps your config.

Admin commands need access to the admin socket: run them with `sudo`, or
add your user to the `rustscale` group. Members of that group can read
the config file, so keep secrets out of it, as described
[below](#release-archive-with-systemd).

```sh
sudo rustscale users create alice
journalctl -u rustscale -f              # the server's log
```

Removing the package, even with `--purge`, leaves `/var/lib/rustscale`
in place: delete it yourself if the database and the Noise key are no
longer wanted.

[Checking a download](#checking-a-download) applies to the packages too.

## Release archive with systemd

Each release has an archive per architecture,
`rustscale-<version>-linux-amd64.tar.gz` and `…-linux-arm64.tar.gz`, on
the [releases page](https://github.com/bmfurtado/rustscale/releases). The
binary in it is statically linked, so it runs on any Linux distribution.
The archive also holds the example config and the systemd unit.
[Check the download](#checking-a-download) before installing it.

Install as root:

```sh
tar -xzf rustscale-<version>-linux-amd64.tar.gz
cd rustscale-<version>-linux-amd64

install -m 0755 rustscale /usr/local/bin/rustscale
useradd --system --user-group --home-dir /var/lib/rustscale --shell /usr/sbin/nologin rustscale
install -d /etc/rustscale
install -m 0640 -g rustscale config-example.toml /etc/rustscale/config.toml
install -m 0644 rustscale.service /etc/systemd/system/rustscale.service

$EDITOR /etc/rustscale/config.toml      # set server_url
rustscale configtest

systemctl daemon-reload
systemctl enable --now rustscale
```

systemd creates `/var/lib/rustscale` and the directory of the admin
socket, owned by the `rustscale` user. The unit confines the server to
those two directories and the network. To listen on a port below 1024,
see the comment in the unit.

Admin commands need access to the admin socket: run them as root, or add
your user to the `rustscale` group.

Members of that group can read the config file, which the admin tool
needs for the socket's path. Keep secrets out of it: put the OIDC client
secret in a file only the server reads and name it with
`client_secret_path` instead of writing `client_secret` in the config.

```sh
install -m 0600 -o rustscale secret.txt /etc/rustscale/oidc_client_secret
```

```sh
rustscale users create alice
journalctl -u rustscale -f              # the server's log
```

To upgrade, replace `/usr/local/bin/rustscale` and run
`systemctl restart rustscale`.

## Checking a download

Check an archive or a package against `SHA256SUMS` from the same release:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Both also carry a build provenance attestation, which shows they
were built by this repository's release workflow:

```sh
gh attestation verify rustscale-<version>-linux-amd64.tar.gz --repo bmfurtado/rustscale
```

## From source

With the Rust toolchain named in `rust-toolchain.toml` (rustup installs
it on its own), a C compiler for the bundled SQLite, and Node 22 or
newer for the admin console:

```sh
(cd web && npm ci && npm run build)
cargo build --release --locked
./target/release/rustscale --version
```

The server embeds the console's files as they are when cargo builds
it. Built without that first line it works all the same, and says at
`/admin` that it has no console.

The result links against the system's C library. For the same static
binary the releases carry, build it in Docker:

```sh
docker build --target binary --output type=local,dest=out .
```

## Reverse proxy

Clients need to reach the server over HTTPS with a certificate their
devices trust. rustscale itself speaks plain HTTP only and leaves HTTPS
and its certificate to a reverse proxy in front. The proxy must pass HTTP
`Upgrade` requests through unchanged (clients upgrade `/ts2021` to
Tailscale's own protocol, not to WebSocket) and must not cut connections
that stay open for a long time.

[Caddy](https://caddyserver.com) does both by default and gets the
certificate by itself:

```
rustscale.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

nginx needs to be told:

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name rustscale.example.com;
    ssl_certificate     /etc/ssl/rustscale.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/rustscale.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_buffering off;
        proxy_read_timeout 1d;
    }
}
```

Then tell rustscale the address the proxy connects from:

```toml
trusted_proxies = ["127.0.0.1", "::1"]
```

To rustscale every client behind a proxy has the proxy's address, and the
proxy names the real one in `X-Forwarded-For`. Anyone can send that
header, so rustscale reads it only from the addresses listed here. List
the proxies alone: a client at a listed address can claim any other.
rustscale needs to know because it limits what one address can hold of it,
and one client could otherwise use up what there is for all. Without the
setting the server works. The log says that there seems to be a proxy when
requests come from the same machine, or carry a proxy's header from a
private network.

- Caddy and the nginx configuration above send the header. Another proxy
  must set it or add to it. One that passes on what a client sent lets
  clients choose their own address.
- Do not list a proxy that only passes on TCP connections. It adds no
  header, so the one a client wrote would be believed. Not listed, a proxy
  on the same machine leaves only the limits in all, and the clients of one
  elsewhere share what one address can hold.
- A proxy in a container or on another machine connects from an address of
  its own, which the log names. A range such as `172.18.0.0/16` works too;
  list only networks where nobody but the proxy can reach rustscale.

What one address (for IPv6, one /64) can hold at once:

| | One address | In all | Past that |
| --- | --- | --- | --- |
| Connections of machines that are not in the tailnet | 500 | 5,000 | refused; devices of the tailnet still get in |
| Devices waiting for someone to log them in | 200 | 10,000 | told to ask again after a minute; auth keys still work |
| Connections to the built-in relay that have not proven their key | 200 | 2,000 | the oldest one gives way |
| Sign-ins to the admin console | 100 | 1,000 | the oldest one gives way |

Proxies and tunnels that only pass WebSocket upgrades, Cloudflare's among
them, do not work.

`GET /health` answers `ok`, for a proxy's or an orchestrator's health
check. It answers 503 instead while the database fails or does not
answer within 5 seconds: the server can do nothing for its clients then.

The work the server does on its own (probing routers, following the
extra records file and the like) does not change
the status: clients stay connected without it. A piece of it that has
ended is started again by itself, after a second at first and after up
to a minute if it keeps ending. Until then `/health` names it on a line
after `ok`, the log says why it ended, and
`rustscale_background_task_restarts_total` counts it (see
[metrics.md](metrics.md)), which is what to alert on. The work of a plugin
that failed, such as reading `derp.urls`, is named the same way while
it waits to be run again.

## HTTPS certificates for nodes

`tailscale cert` and `tailscale serve` over HTTPS get a node a Let's
Encrypt certificate for its own name, such as
`laptop.tailnet.example.com`. The node does that itself. rustscale's
part is to publish the DNS record that proves to Let's Encrypt that the
node holds the name. For that:

- `dns.base_domain` is a subdomain of a public domain you control, used
  for the tailnet and nothing else: `tailnet.example.com`, not
  `example.com`. A private name such as the default
  `rustscale.internal` cannot get certificates.
- The zone it lies in takes dynamic updates (RFC 2136) signed with a
  TSIG key, as BIND, Knot and PowerDNS do. If your domain is at a
  provider that does not, delegate the subdomain to a nameserver of
  your own that does.
- `server_url` is an `https://` URL.

```toml
[dns]
base_domain = "tailnet.example.com"

[dns.certificates]
enabled = true
# The zone the records go into, if the base domain is not one itself.
zone = "example.com"

[dns.certificates.provider]
name = "rfc2136"
server = "ns1.example.com"
key_name = "rustscale"
key_algorithm = "hmac-sha256"
key_path = "/etc/rustscale/tsig.key"
```

The key file holds the key in base64, as `tsig-keygen` prints it after
`secret`. Give the key the right to change TXT records under the base
domain and nothing else. In BIND:

```
zone "example.com" {
    type primary;
    file "example.com.zone";
    update-policy { grant rustscale. subdomain tailnet.example.com. TXT; };
};
```

**Node names become public.** Every certificate is listed in public
Certificate Transparency logs, with the name it is for. Tailscale's own
service gives the same warning when HTTPS is turned on.

**Keep the base domain for the tailnet alone.** A device picks its own
name. If the base domain were `example.com`, a device named `www` would
ask for a certificate for `www.example.com`. rustscale refuses when the
name already exists in the public DNS, with records of its own or with
names below it. That is a safety net and not a fence: a name you start
using later is not protected from a device that already has it. It also
means a node gets no certificate if you put its tailnet address in the
public DNS yourself.

What to expect:

- A node can get a certificate for its own name only. It is told that
  name, and a request to publish a record for anything else is refused.
- A node whose name is also one of `dns.extra_records`, or has such
  records below it, gets no certificate. Nor does one whose name is in
  use in the public DNS, as above; its `tailscale cert` fails with 403,
  and with 502 when the zone's nameservers cannot be asked.
- rustscale answers a node once every nameserver of the zone serves the
  record, for at most `propagation_timeout` (`2m` by default). It finds
  the nameservers through the resolvers of the machine it runs on;
  `resolvers = ["9.9.9.9"]` names others. Name them if the machine is
  itself a device of this tailnet, whose own resolver answers for the
  base domain.
- A record is removed ten minutes after a node last asked for it, and
  when the server stops. Should the server be killed, or the
  nameserver refuse the removal (the log says so), a few
  `_acme-challenge` TXT records stay in the zone. Delete them: they
  are of no use to anyone, and a node whose name holds one that this
  server does not know of, as after a restart, is taken for a name in
  use and refused.

The decisions behind this are in
[`decisions/0018-node-certificates.md`](decisions/0018-node-certificates.md).

## A relay of your own

Nodes need a DERP relay to come up and to reach each other when no
direct path exists. By default rustscale announces the public relays
Tailscale runs. To depend on nobody else, turn on the relay and STUN
server built into rustscale:

```toml
[derp.server]
enabled = true
```

- Nodes reach the relay at the host and port of `server_url`, over HTTPS
  only, so the proxy in front has to pass `Upgrade` requests through
  (clients upgrade `/derp` too).
- STUN listens on UDP port 3478 (`stun_listen_addr`); open it to the
  nodes. In a container, publish it: `-p 3478:3478/udp`.
- Only this server's nodes can use the relay.
- Tailscale's relays are no longer announced once the relay is on. To
  keep them as a fallback, also set
  `urls = ["https://controlplane.tailscale.com/derpmap/default"]` under
  `[derp]`.

### Relays in the policy

The policy file can change the relays as well, in its `derpMap` section,
the way a Tailscale policy does. It starts from the relays the
configuration yields: a region set to `null` is removed, a region under
an id from 900 to 999 is added (and replaces a configured region with
that id), and `OmitDefaultRegions` leaves only the regions the policy
adds. Connected nodes are told as soon as the policy is set.

```json
{
  "derpMap": {
    "Regions": {
      // Do not use Tailscale's New York relays.
      "1": null,
      "900": {
        "RegionID": 900,
        "RegionCode": "own",
        "RegionName": "Our own relay",
        "Nodes": [{"Name": "900a", "RegionID": 900, "HostName": "relay.example.com"}]
      }
    }
  }
}
```

A node whose relay is removed while it is connected can take a few
minutes to settle on another.

## DNS zones

Devices can be grouped under subdomains of `dns.base_domain`, for example
one per site. Each zone has its own names, so there can be a `nas` in
both:

```sh
rustscale zones create lisbon
rustscale zones create porto
rustscale nodes set-zone --identifier 3 lisbon   # nas.lisbon.<base domain>
rustscale nodes set-zone --identifier 7 porto    # nas.porto.<base domain>
```

Devices find those in their own zone, and those in none, by the bare
name. Use the full name for a device in another zone, and always with
`tailscale ssh`: given a bare name, that command can pick a device of the
same name in another zone. `nodes set-zone --none` takes a device out of
its zone.

A key can place the devices that join with it:

```sh
rustscale preauthkeys create --user alice --zone lisbon
```

The policy can name a zone as a source or a destination:

```json
{"action": "accept", "src": ["zone:lisbon"], "dst": ["zone:lisbon:445"]}
```

`autogroup:self-zone` is the zone of whoever connects. This one rule lets
each zone reach its own devices, and gives those in no zone nothing:

```json
{"action": "accept", "src": ["*"], "dst": ["autogroup:self-zone:*"]}
```

In an SSH rule a zone as the destination means its tagged devices. A
person's own device there opens to nobody but that person.

The admin console has all of this too, for Owners, Admins and Network
admins: zones are on the DNS page, and each machine's page changes its
zone.

## Who changed what

Every change an administrator makes, at the command line, in the admin
console or through the API, is recorded with who made it and kept for
90 days:

```sh
rustscale audit                      # the last day
rustscale audit --since 30d --actor '~alice'
rustscale audit --event NODE.UPDATE.ACL_TAGS --output json
```

The same is served as Tailscale's configuration audit log is, at
`/api/v2/tailnet/-/logging/configuration?start=...&end=...`, to every
role but Member and to OAuth clients with the scope
`logs:configuration:read`. Each record is also a line in the server's
log under the target `rustscale::audit`. What devices and the server do
by themselves, such as a device joining, is not recorded.

## First node

```sh
rustscale users create alice
rustscale preauthkeys create --user alice
tailscale up --login-server https://rustscale.example.com --authkey <key>
rustscale nodes list
```

The [README](../README.md#trying-it) goes on from here: policies and
logging in through an OpenID Connect provider.
