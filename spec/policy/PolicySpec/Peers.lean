import PolicySpec.Filter

/-! Which devices are told about each other. -/

namespace PolicySpec

/-- Whether the device speaks for an address: it is its own, or in a
subnet it routes. An exit node does not speak for all it forwards. -/
def Device.speaksFor (d : Device) (a : Addr) : Bool := d.ips.contains a || d.routesSubnet a

/-- Whether what goes to an address may be for this device: it speaks for
the address, or is an exit node and the address is on the internet. -/
def Device.reachedAt (d : Device) (a : Addr) : Bool :=
  d.speaksFor a || (d.isExitNode && isInternet a)

/-- One user's devices: none of them is tagged. -/
def sameUser (a b : Device) : Bool := a.owner.isSome && a.owner == b.owner

/-- The rules that let packets through. -/
def Policy.forTraffic (p : Policy) : List Rule := p.inForce.filter (!·.services.isEmpty)

/-- The rules that give capabilities. What is granted does not go through
routers, so `via` has no say in it. -/
def Policy.forCapabilities (p : Policy) : List Rule :=
  (p.inForce.filter (·.capable)).map ({ · with via := [] })

/-- Every address at which the answer to a question about the policy can
change. -/
def points (p : Policy) (t : Tailnet) : List Addr :=
  let known := knownRanges p t
  cuts known false ++ cuts known true

section
variable (p : Policy) (t : Tailnet) (points : List Addr)

/-- `a` may send to `b`: a rule connects an address `a` speaks for with
one `b` is reached at. Or `a` holds a capability towards `b`. -/
def maySend (a b : Device) : Bool :=
  (points.filter a.speaksFor).any fun src => points.any fun dst =>
    (b.reachedAt dst && p.forTraffic.any (·.connects p t b src dst)) ||
    (b.speaksFor dst && p.forCapabilities.any (·.connects p t b src dst))

/-! ## Told without being told about

In three cases Tailscale tells a device about another that is not told
about it. The captures show them and nothing says what they are for. -/

/-- An exit node is told who holds a capability towards an address on the
internet. -/
def exitToldOfHolder (viewer peer : Device) : Bool :=
  viewer.isExitNode &&
    (points.filter peer.speaksFor).any fun src => (points.filter isInternet).any fun dst =>
      p.forCapabilities.any (·.connects p t viewer src dst)

/-- A router that carries traffic for a `via` rule is told of a device
that is an exit node for one address family only, if the rule's sources
have an address of that family. -/
def carrierToldOfHalfExit (viewer peer : Device) : Bool :=
  let exits := peer.routes.filter (·.isExit)
  exits.length == 1 &&
    (p.forTraffic.filter (!·.via.isEmpty)).any fun r =>
      (points.filter viewer.reachedAt).any (fun dst =>
        carries viewer r dst && isDestination p t r.destination dst) &&
      points.any fun src =>
        exits.any (·.contains src) && r.sources.any (isSource p t · src)

/-- Where one of a user's devices routes the address of another user's
device, all devices of the router's user are told of that device, if an
`autogroup:self` rule has it as a source. -/
def toldOfRoutedDevice (viewer peer : Device) : Bool :=
  viewer.owner.isSome && peer.owner.isSome && viewer.owner != peer.owner &&
    (t.devices.any fun router =>
      router.owner == viewer.owner && peer.ips.any router.routesSubnet) &&
    p.inForce.any fun r =>
      r.destination == .self && peer.ips.any fun a => r.sources.any (isSource p t · a)

/-- Whether `a` is told about `b`. -/
def sees (a b : Device) : Bool :=
  a.id != b.id &&
    (sameUser a b || maySend p t points a b || maySend p t points b a ||
      exitToldOfHolder p t points a b || carrierToldOfHalfExit p t points a b ||
      toldOfRoutedDevice p t a b)

end

end PolicySpec
