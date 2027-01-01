import PolicySpec.Policy

/-! What a policy means: which packets it lets through. -/

namespace PolicySpec

/-! ## Devices -/

namespace Device

def isTagged (d : Device) : Bool := !d.tags.isEmpty

/-- A tagged device belongs to its tags and to no user. -/
def owner (d : Device) : Option Nat := if d.isTagged then none else d.user

def isExitNode (d : Device) : Bool := d.routes.any (·.isExit)

/-- The device routes a subnet that has this address. -/
def routesSubnet (d : Device) (a : Addr) : Bool :=
  d.routes.any fun r => !r.isExit && r.contains a

def routesAddr (d : Device) (a : Addr) : Bool := d.routes.any (·.contains a)

/-- Packets to this address arrive at the device: it is its own, or one
it routes. -/
def receives (d : Device) (a : Addr) : Bool := d.ips.contains a || d.routesAddr a

end Device

/-! ## Names -/

/-- The one user a list holds; a name that fits two names neither. -/
def theOnly : List User → Option Nat
  | [u] => some u.id
  | _ => none

/-- Whom a user name stands for. Names come before e-mail addresses. -/
def userNamed (t : Tailnet) (name : String) : Option Nat :=
  let byName := t.users.filter fun u =>
    u.name == name || (u.isLocal && u.name ++ "@local" == name)
  if byName.isEmpty then theOnly (t.users.filter (·.email == some name))
  else theOnly byName

/-- The device belongs to the user of this name. -/
def belongsTo (t : Tailnet) (d : Device) (name : String) : Bool :=
  d.owner.isSome && d.owner == userNamed t name

def inDomain (u : User) (domain : String) : Bool :=
  if u.isLocal then domain.toLower == "local"
  else match u.email with
    | some e => ((e.splitOn "@").getLast?.getD "").toLower == domain.toLower
    | none => false

/-- Owners are administrators too. -/
def holdsRole (u : User) (role : String) : Bool :=
  u.role == role || (role == "admin" && u.role == "owner")

def ownerIs (t : Tailnet) (d : Device) (test : User → Bool) : Bool :=
  t.users.any fun u => d.owner == some u.id && test u

/-- Whether a selector names the device itself. Selectors that speak of
addresses name no device. -/
def names (p : Policy) (t : Tailnet) (s : Selector) (d : Device) : Bool :=
  match s with
  | .user n => belongsTo t d n
  | .domain n => ownerIs t d (inDomain · n)
  | .group g => ((p.groups.lookup g).getD []).any (belongsTo t d)
  | .tag n => d.tags.contains n
  | .zone z => d.zone == some z
  | .member => !d.isTagged
  | .tagged => d.isTagged
  | .role r => ownerIs t d (holdsRole · r)
  | _ => false

/-- Addresses of devices a selector names. -/
def deviceAddr (p : Policy) (t : Tailnet) (s : Selector) (a : Addr) : Bool :=
  t.devices.any fun d => names p t s d && d.ips.contains a

/-! ## Sources and destinations -/

/-- Whether a packet from `a` comes from the source `s`. -/
def isSource (p : Policy) (t : Tailnet) (s : Selector) (a : Addr) : Bool :=
  match s with
  | .wildcard => isTailnet a || t.devices.any (·.routesSubnet a)
  | .dangerAll => true
  | .host h => ((p.hosts.lookup h).map (·.contains a)).getD false
  | .range r => r.contains a
  | .internet | .self | .selfZone => false
  | s => deviceAddr p t s a

/-- Whether a packet to `a` goes to the destination `s`. Who sent it
matters to `autogroup:self` and `autogroup:self-zone` alone, which are not
decided here. -/
def isDestination (p : Policy) (t : Tailnet) (s : Selector) (a : Addr) : Bool :=
  match s with
  | .wildcard => true
  | .internet => isInternet a
  | .host h => ((p.hosts.lookup h).map (·.contains a)).getD false
  | .range r => r.contains a
  | .self | .selfZone | .dangerAll => false
  | s => deviceAddr p t s a

/-- `autogroup:self`: both addresses are of untagged devices of one user,
and the sending one is a source of the rule. -/
def toSelf (p : Policy) (t : Tailnet) (sources : List Selector) (src dst : Addr) : Bool :=
  t.devices.any fun a => a.ips.contains src && a.owner.isSome &&
    sources.any (fun s => a.ips.any (isSource p t s)) &&
    t.devices.any fun b => b.ips.contains dst && b.owner == a.owner

/-- `autogroup:self-zone`: both addresses are of devices in one DNS zone,
and the sending one is a source of the rule. It is the same as a rule for
each zone, from the sources in it to all of it. -/
def toSelfZone (p : Policy) (t : Tailnet) (sources : List Selector) (src dst : Addr) : Bool :=
  sources.any (isSource p t · src) &&
    t.devices.any fun a => a.ips.contains src && a.zone.isSome &&
      t.devices.any fun b => b.ips.contains dst && b.zone == a.zone

/-- Traffic that has to go through certain routers arrives at a device
only if it carries one of their tags and routes the address. Traffic to
the internet needs an exit node. -/
def carries (d : Device) (r : Rule) (dst : Addr) : Bool :=
  r.via.isEmpty ||
    (r.via.any d.tags.contains &&
      if r.destination = .internet then d.isExitNode else d.routesAddr dst)

/-- Whether `r` lets packets from `src` to `dst` in at the device `at_`,
on the services it lists. -/
def Rule.connects (p : Policy) (t : Tailnet) (r : Rule) (at_ : Device) (src dst : Addr) : Bool :=
  carries at_ r dst &&
    if r.destination = .self then toSelf p t r.sources src dst
    else if r.destination = .selfZone then toSelfZone p t r.sources src dst
    else r.sources.any (isSource p t · src) && isDestination p t r.destination dst

/-! ## The decision -/

/-- What a rule without a protocol stands for: ICMP, TCP, UDP, ICMPv6. -/
def usualProtocols : List Nat := [1, 6, 17, 58]

/-- A packet that starts something: a connection, or a ping. Answers are
always let in, and so is TSMP (protocol 99), which Tailscale's own
software speaks. Neither is described here. -/
structure Packet where
  src : Addr
  dst : Addr
  proto : Nat
  /-- Means nothing for a protocol without ports. -/
  port : Nat
deriving Repr

/-- An ICMP or ICMPv6 echo request. -/
def Packet.isPing (k : Packet) : Bool := k.proto == if k.dst.v6 then 58 else 1

/-- TCP, UDP and SCTP. -/
def hasPorts (proto : Nat) : Bool := [6, 17, 132].contains proto

/-- Whether a packet between addresses a rule connects may use what the
rule opens: ports from `first` to `last`, of protocols among which the
packet's is or is not. This is how Tailscale's client applies any filter
(`wgengine/filter`). Whoever may use anything of a device may ping it,
and a protocol without ports needs all of them open. -/
def Packet.fits (k : Packet) (protoListed : Bool) (first last : Nat) : Bool :=
  k.isPing || protoListed &&
    if hasPorts k.proto then first ≤ k.port && k.port ≤ last
    else first == 0 && last == 65535

def Service.has (s : Service) (k : Packet) : Bool :=
  k.fits (match s.proto with
    | some n => n == k.proto
    | none => usualProtocols.contains k.proto) s.first s.last

/-- The rules in force. A policy that states none has one: everything in
the tailnet may reach everything. -/
def Policy.inForce (p : Policy) : List Rule :=
  p.rules.getD [{ sources := [.wildcard], destination := .wildcard,
                  services := [⟨none, 0, 65535⟩], via := [] }]

/-- **The specification.** The device `at_` lets the packet in exactly if
it receives packets for that address and some rule allows it. -/
def allows (p : Policy) (t : Tailnet) (at_ : Device) (k : Packet) : Bool :=
  at_.receives k.dst &&
    p.inForce.any fun r =>
      r.connects p t at_ k.src k.dst && r.services.any (·.has k)

end PolicySpec
