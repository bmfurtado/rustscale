# 0039: DNS zones

Status: accepted. The maintainer chose zones that are set on each device
(2027-01-01), from a proposal in which auth keys can carry a zone and the
roles that may change the DNS settings define zones and place devices. On
the same day the maintainer confirmed the rules for such keys, 10 to 12,
chose to have zones in SSH rules too, and `autogroup:self-zone`, and chose
the scope `devices:zones` in 9.

## Context

Every device is named directly under the base domain, so a tailnet with a
`nas` at each site has a `nas` and a `nas-1`. A zone is a subdomain of the
base domain that devices are placed in, such as one per site:
`nas.lisbon.ts.example.com` and `nas.porto.ts.example.com`.

Tailscale has nothing like it. Its machine names are flat and unique
across the tailnet. The nearest thing it has is a custom posture
attribute, a value set on a device that the policy can test. Zones follow
that split: the zone is kept with the device, and the policy may read it.

## Decided

1. An administrator defines the zones and places devices in them. A
   device never chooses its own.
2. A device is in one zone or in none. Those in none stay directly under
   the base domain, and a tailnet without zones changes in nothing.
3. Names are unique within a zone, and among the devices in none.
4. A device that is moved gets its name made from its hostname again, for
   where it now is: `nas-1` becomes `nas` in a zone without one. A name an
   administrator chose is kept, and the move is refused if it is taken.
5. A zone's name is one DNS label. There are no zones inside zones.
6. No device directly under the base domain is named like a zone, and a
   zone is not created under the name of such a device.
7. A zone with devices in it cannot be deleted.
8. A pre-auth key can have a zone, and places the devices that join with
   it there, as it gives them its tags.
9. Whoever may change the DNS settings defines zones: Owners, Admins,
   Network admins, and OAuth clients with the scope `dns`. The same people
   place devices. An IT admin makes keys, but none with a zone. The policy
   can name a zone, so placing a device can widen what it reaches, and a
   client needs a scope of its own for it, `devices:zones`. Tailscale does
   so for posture attributes, which its policy can test. A client with the
   scope places any device, whatever tags the device or the client has.
10. A key with a zone also moves a device the tailnet already has, when
   the device logs in anew with it, as with the key's tags. A restart is no
   new login, and a key without a zone moves nothing. The login is refused
   if the zone has another device of the name an administrator chose for
   this one.
11. The key's creator is asked for the zone again at each use, as for its
   tags: the key of a creator who lost the role lets no device in.
12. A zone is not deleted while a key that still works names it. The key
   has to be revoked first.
13. MagicDNS answers for zones as it does for the base domain, so a zone
   cannot be given nameservers.
14. The policy can name a zone as `zone:lisbon`. One that is not defined is
   refused there, so a zone the policy names is not deleted either.

## How clients are told

Official clients support this unmodified. They answer for a peer by its
full name, whatever that is. Two settings depend on the zone of the
device they are sent to:

- **Its zone is the first search domain, the base domain the second.** So
  `nas` means the one at the same site.
- **It is told to answer for the base domain itself.** A client takes
  over lookups only for the domain its own name is in. Without the extra
  route, one in a zone asks a nameserver for names elsewhere in the
  tailnet that nobody has.

## In the policy

`zone:lisbon` stands for the devices in a zone, tagged or not. It can be a
source or a destination of `acls` and `grants`, a target of `nodeAttrs`,
and part of the policy's `tests`. Tailscale has no such selector, so a
policy that uses it is not portable to Tailscale.

A zone that is not defined is refused, like a tag without an owner. With
`autogroup:self` a zone is refused as a source: that is about people.

Only the server knows which devices are in a zone. So `policy check`, which
needs no server, does not run the tests of a policy whose rules or tests
name one, and says so; `policy set` runs them.

In `ssh` and `sshTests` a zone is held to what Tailscale's SSH rules hold
everyone to:

- **As a destination** it opens its tagged devices to every source of the
  rule, and a person's device in it to that person alone. Tailscale has no
  rule that opens someone's device to another person.
- **As a source** it is all its devices, but for a `check` rule, which
  passes over the tagged ones: a check asks the person behind the source,
  and they have none.
- It is no source for a user's own devices, named by the user or as
  `autogroup:self`.

`autogroup:self-zone` is the zone of the source, so that one rule lets
every site reach its own devices, those of zones to come included:

```json
{"action": "accept", "src": ["*"], "dst": ["autogroup:self-zone:*"]}
```

- It is the same as a rule for each zone, from the sources in it to all of
  it. Any source can stand beside it, tagged devices included.
- It is a destination only, of `acls`, `grants` and `ssh`.
- **Devices in no zone get nothing from it.** They are not a zone of their
  own: otherwise every device nobody placed yet could reach the others.

## In the API and the console

Tailscale's API has no zones, so these are additions. A tailnet without
zones gets the same answers as before.

- `GET` and `POST /api/v2/tailnet/{tailnet}/dns/zones`, and `DELETE` with
  the zone's name at the end. The answer lists the zones twice: their
  names in `zones`, and in `details` each one's `name`, its `domain`
  and `devices`, how many are in it. The count is given only to a
  caller that may read devices, who could count them in the device
  list; to others the field is left out.
- `POST /api/v2/device/{id}/zone` with `{"zone": "lisbon"}`, or `null` for
  none. A device in a zone has the field `zone`.
- `capabilities.devices.create.zone` of a key.

The console manages zones on its DNS page and places a machine on the
machine's own page.

## What follows

- **A device in another zone is best named in full.** Whether
  `nas.lisbon` is tried under the search domains depends on the operating
  system. glibc does so, musl does not.
- **Clients show other zones' devices by their full name.** They cut off
  only the domain they are in themselves.
- **`tailscale ssh nas` can pick the wrong `nas`.** The command takes any
  peer whose first label matches, in no fixed order. Plain `ssh nas` looks
  the name up and is not affected. This is the price of names that repeat.
  An administrator who minds can keep them distinct.
- **Moving a device changes its full name**, and with it the name it gets
  a certificate for.
- **Extra DNS records can be in a zone** under their full name. As
  directly under the base domain, no device there gets a record's name.
- **A Tailscale Service would have to share the zone of its hosts.** A
  host makes the service's name from the domain its own name is in.

## Alternatives

- **Zones in the policy file**, through `nodeAttrs`. Nothing new would be
  stored, but an edit to the policy would rename devices, two entries
  could claim one device, and a person's laptop could only be placed by
  its address or by taking it from its user with a tag.
- **Zones from tags.** The same trouble with people's laptops, and a
  device with the tags of two zones would be in neither.
- **Names unique across the tailnet.** The second `nas` would be
  `nas-1.porto`, which is what zones are there to avoid.
