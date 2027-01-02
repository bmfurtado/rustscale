import PolicySpec.Peers

/-! Which routes a device is told its peers carry. A route it is not told
of is one it never sends to. -/

namespace PolicySpec

/-- What a router can hand out now. Which of several routers serves a
subnet is settled elsewhere. -/
structure Router where
  device : Device
  /-- The subnets it was chosen to serve, and its exit routes. -/
  serving : List Prefix
  /-- The subnets it could serve as well as the router chosen. -/
  standby : List Prefix
deriving Repr

def Router.canServe (r : Router) (route : Prefix) : Bool :=
  r.serving.contains route || r.standby.contains route

section
variable (p : Policy) (t : Tailnet) (points : List Addr)

/-- The tailnet as far as `autogroup:self` shows it to a device: the
devices of its user. -/
def Tailnet.ofUser (t : Tailnet) (d : Device) : Tailnet :=
  { t with devices := t.devices.filter (sameUser d) }

/-- The rule connects two addresses, as far as it concerns `viewer`. -/
def concerns (viewer : Device) (r : Rule) (src dst : Addr) : Bool :=
  if r.destination = .self then toSelf p (t.ofUser viewer) r.sources src dst
  else if r.destination = .selfZone then toSelfZone p t r.sources src dst
  else r.sources.any (isSource p t · src) && isDestination p t r.destination dst

/-- The rules for traffic that does not have to go through routers. -/
def Policy.direct (p : Policy) : List Rule := p.forTraffic.filter (·.via.isEmpty)

def Policy.steered (p : Policy) : List Rule := p.forTraffic.filter (!·.via.isEmpty)

/-- The device carries traffic for the rule: it has one of its tags and a
route with some of its destination. -/
def carriesFor (d : Device) (r : Rule) : Bool :=
  r.via.any d.tags.contains &&
    if r.destination = .internet then d.isExitNode
    else points.any fun a => d.routesAddr a && isDestination p t r.destination a

/-- A rule lets the device send to an address of this kind. -/
def sendsTo (rules : List Rule) (viewer : Device) (to : Addr → Bool) : Bool :=
  rules.any fun r => (points.filter viewer.speaksFor).any fun src =>
    (points.filter to).any (concerns p t viewer r src ·)

/-- A rule lets an address of this kind send to the device. -/
def hearsFrom (rules : List Rule) (viewer : Device) (from_ : Addr → Bool) : Bool :=
  rules.any fun r => (points.filter from_).any fun src =>
    points.any fun dst =>
      (viewer.speaksFor dst ||
        (!r.services.isEmpty && viewer.isExitNode && isInternet dst)) &&
      concerns p t viewer r src dst

/-- The device has a use for the route: it may send there, or be sent to
from there, or it routes the same subnet and has to know who serves it.
An exit route is of use to a device that may send to the internet. -/
def hasUseFor (viewer : Device) (route : Prefix) : Bool :=
  let traffic := p.direct ++ p.steered.filter (carriesFor p t points viewer)
  if route.isExit then sendsTo p t points traffic viewer isInternet
  else
    let rules := traffic ++ p.forCapabilities
    viewer.routes.contains route ||
      sendsTo p t points rules viewer route.contains ||
      hearsFrom p t points rules viewer route.contains

/-- A rule with `via` speaks of the route: some of its destination is
there. For an exit route that means the internet. -/
def speaksOf (r : Rule) (route : Prefix) : Bool :=
  points.any fun a =>
    (if route.isExit then isInternet a else route.contains a) &&
      isDestination p t r.destination a

/-- The rules with `via` that have the device as a source and speak of
the route. -/
def steering (viewer : Device) (route : Prefix) : List Rule :=
  p.steered.filter fun r =>
    speaksOf p t points r route &&
      points.any fun a => viewer.speaksFor a && r.sources.any (isSource p t · a)

/-- The router a subnet is given on, of those the rules send the device
to: the one serving it for everyone if it is among them, or the first. -/
def chosen (routers : List Router) (rules : List Rule) (route : Prefix) : Option Nat :=
  let able := routers.filter fun r =>
    r.canServe route && rules.any (·.via.any r.device.tags.contains)
  ((able.find? (·.serving.contains route)).or able.head?).map (·.device.id)

/-- The rules lead `viewer` to `router` for `route`, if the two are told
about each other at all. -/
def leadsTo (routers : List Router) (viewer : Device) (router : Router) (route : Prefix) : Bool :=
  let rules := steering p t points viewer route
  -- The rules send the device to this router for the route.
  let sent := rules.any (·.via.any router.device.tags.contains) &&
    (route.isExit || chosen routers rules route == some router.device.id)
  -- They send it elsewhere.
  let elsewhere := !rules.isEmpty && !(sent && rules.all (·.via.any router.device.tags.contains))
  -- It may also go there without being sent through any router, or holds
  -- the other half of a paired capability towards an address there. No
  -- capture shows the second; it is as on Headscale.
  let freely :=
    if route.isExit then sendsTo p t points p.direct viewer isInternet
    else sendsTo p t points (p.direct ++ p.forCapabilities) viewer route.contains ||
      hearsFrom p t points (p.forCapabilities.filter (·.paired)) viewer route.contains
  if router.serving.contains route then
    sent || (!route.isExit && viewer.routes.contains route) ||
      ((freely || !elsewhere) && hasUseFor p t points viewer route)
  else
    router.standby.contains route && !route.isExit && sent && !freely

/-- **Whether `viewer` is told that `router` carries `route`.** Nobody is
told of the routes of a device it is not told about, not even a router of
who serves its subnet. -/
def toldOf (routers : List Router) (viewer : Device) (router : Router) (route : Prefix) : Bool :=
  leadsTo p t points routers viewer router route && sees p t points viewer router.device

end

end PolicySpec
