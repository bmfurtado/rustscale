# 0036: Changes are sent at once, without a batching delay

Status: accepted, by the maintainer's rule to do what Tailscale's own
service does where that is clear.

## Context

Every change to the tailnet wakes every open map stream, and each builds
its device's map to find out what to send. With 1,000 connected devices
that is 1,000 maps of 1,000 peers for one change, and a burst of changes
pays it again for each.

Headscale holds changes back and sends what has gathered every 800 ms
(`tuning.batch_change_delay`). That bounds the work of a burst, and makes
every change that much later for everyone.

Tailscale does not document what its service does. Recordings of the live
service in Headscale's test data (`hscontrol/servertest/testdata/steps`)
carry the time the service wrote each map, and show no delay:

- After an approval, a tag change or a key expiry through the API, the
  other devices' maps are written within about 10 ms of the request.
- While devices join, one device is sent several maps in a row, each
  with one change, as little as 19 ms apart.

They are of small tailnets, so they do not show what the service does
when it has much to do.

## Decided

1. A change is sent as soon as its map is built. There is no delay, and
   no setting for one.
2. The work of a change is made small instead. What does not depend on
   the device a map is for is done once and shared by all streams: the
   nodes as they are told to others, and each peer as it is written.

## What follows

- **Bursts still merge where it matters.** Changes that come while a
  stream builds or sends a map are all in its next one. A server that
  cannot keep up therefore sends fewer, larger updates by itself.
- **One change costs far less.** To work out what each of 1,000
  connected devices is to be sent when one device's endpoints change, on
  one core and with everybody seeing everybody:

  | | Before | Now |
  | --- | --- | --- |
  | No policy | 3.0 s | 0.14 s |
  | A policy naming every device | 3.3 s | 0.43 s |

- **The tailnet is not read again for a change.** The snapshot the maps
  are built from is made from the last one and the rows that changed
  ([0007](0007-transactions.md), "The snapshot follows the changes").
  That part was outside the figures above, which were taken on the
  in-memory store: with SQLite it was 31 ms for each change at 1,000
  devices, and is 0.65 ms.
- **The cost still grows with the square of the tailnet.** Every stream
  still goes through its list of peers after each change. Most of what is
  left with a policy is the packet filter, which is copied and compared
  for each device.
- **A peer that devices see differently is written for each.** That is
  so where a policy gives devices different routes through one router.

## Alternatives

- **Headscale's 800 ms, or a shorter delay.** It saves work only in
  bursts, and the work saved is now small.
- **A setting that is off by default.** It can be added if a large
  tailnet turns out to need it.
- **Telling streams what kind of change happened**, so that those it
  cannot concern build nothing. Every kind of change would have to name
  all whom it concerns, and one forgotten leaves clients with a stale
  map. Not worth that risk at the present cost.
