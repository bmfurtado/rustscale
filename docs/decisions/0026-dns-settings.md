# 0026: DNS settings in the file and in the database

Status: accepted. The maintainer chose "File wins, console sets the
rest" (2026-12-31).

## Context

The DNS settings clients are sent (note 0006) were all in the
configuration file. On Tailscale an administrator changes them in the
console, and the change reaches clients at once. The console and the API
(notes 0023 and 0017) cannot do that with a file they do not write.

## Decided

1. Five settings can be given in either place: MagicDNS
   (`dns.magic_dns`), the global nameservers (`dns.nameservers.global`),
   whether they replace a device's own (`dns.override_local_dns`), split
   DNS (`dns.nameservers.split`) and the search domains
   (`dns.search_domains`).
2. One that is in the file has the file's value. The console shows it as
   fixed, and the API refuses to give it another.
3. One that the file leaves out is changed in the console or through the
   API while the server runs. It is kept in the database, holds across
   restarts, and reaches connected clients at once. Until someone
   chooses, it has its default: MagicDNS on, no nameservers, no split
   DNS, no search domains, and nameservers replace a device's own.
4. Each of the five is one unit. A file that lists split domains fixes
   all of split DNS; the console does not add to them.
5. An empty value in the file is a value: `search_domains = []` means
   none, and nobody adds one in the console.

The base domain, extra records and certificates stay in the file alone.
The base domain is part of every device's name, and the server's own
address and its certificates are checked against it at start.

## What follows

- **The database keeps what was chosen.** A setting later added to the
  file takes over at the next start. Taken out again, the value last
  chosen in the console is back.
- **Certificates fix MagicDNS on.** `[dns.certificates] enabled` needs
  it, so the file then counts as having set it.
- **What depends on MagicDNS being off has to say so in the file.** A
  `server_url` inside the base domain, or a base domain under split DNS,
  is refused at start unless the file has `magic_dns = false`.
  Otherwise someone could turn MagicDNS on in the console and cut every
  device off from the server.
- **The base domain has no nameservers while MagicDNS is on.** The API
  refuses the change that would make it so, whichever of the two it is.
  If the file turns MagicDNS on over such a setting, that domain is
  passed over, and forgotten at the next change.
- **A change is made whole or not at all.** Settings are checked and
  stored in one transaction. A request that names a fixed setting with
  the value it has is not refused for that, so a program can send back
  what it read.
- **A nameserver can be marked for use with an exit node**, in the file
  (`use_with_exit_node`), the console and the API (`useWithExitNode`). A
  device that uses an exit node asks the exit node for every name but
  those a marked nameserver is there for. Clients follow the mark of a
  global nameserver only where those replace the device's own
  (`override_local_dns`), which the console says. As on Tailscale, only
  the API's `/configuration` knows the mark. A nameserver that stays on
  a list set through `/nameservers` or `/split-dns` keeps its own;
  Tailscale's documentation does not say what its service does there.
- **The console sets the mark through `/configuration`**, which takes all
  DNS settings at once. It sends the others as they are at that moment,
  so of two people who save at the same moment, one can undo the other's
  change.
- **Those who manage the network change DNS**: Owners, Admins and
  Network admins, as on Tailscale. IT admins, Billing admins and
  Auditors see it. The API scope is `dns`.

## Where this differs from Tailscale

- Tailscale turns MagicDNS off when the last nameserver goes, and does
  not turn it on without one. Here the two are independent, as in
  Headscale: clients answer for the tailnet's names without any
  nameserver.

## Alternatives

- **The file only gives first values, and the database rules from then
  on.** The console could change everything, but an edit to the file
  would silently do nothing after the first start.
- **Everything stays in the file.** The console would show DNS settings
  and change none.
- **`/nameservers` and `/split-dns` also take a nameserver with its
  mark**, so that the console changes one list in one request. The
  maintainer chose the same API as Tailscale's instead (2027-01-02).

Headscale keeps all of them in its file.
