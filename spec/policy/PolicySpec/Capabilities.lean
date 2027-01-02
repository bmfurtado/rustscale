import PolicySpec.Filter

/-! Which capabilities a device is told a sender holds towards it: what
`app` in a grant gives. They let no packet in. The software on the device
decides what they are good for. -/

namespace PolicySpec

/-- Holding a capability, or one of the values given with it. -/
structure Holding where
  name : String
  value : Option String := none
deriving DecidableEq, Repr

def Capability.holdings (c : Capability) : List Holding :=
  ⟨c.name, none⟩ :: c.values.map (⟨c.name, some ·⟩)

/-- The rule gives what it gives to `src` towards `dst`. That does not
take a router, so `via` has no say in it. -/
def Rule.grants (p : Policy) (t : Tailnet) (r : Rule) (src dst : Addr) : Bool :=
  if r.destination = .self then toSelf p t r.sources src dst
  else if r.destination = .selfZone then toSelfZone p t r.sources src dst
  else r.sources.any (isSource p t · src) && isDestination p t r.destination dst

/-- The rule gives something to `dst` towards `src`, so that `src` may
hold the other half of a pair in return. With `*` as its destination
those who hold it are the tailnet, as if it were a source. -/
def Rule.grantsInReturn (p : Policy) (t : Tailnet) (r : Rule) (src dst : Addr) : Bool :=
  r.grants p t dst src && (r.destination != .wildcard || isSource p t .wildcard src)

/-- **What `src` holds towards `dst`**, an address of a device. Where a
rule gives a paired capability, whoever it is held towards holds the
other one in return. -/
def held (p : Policy) (t : Tailnet) (src dst : Addr) : List Holding :=
  p.inForce.flatMap fun r =>
    (if r.grants p t src dst then r.capabilities.flatMap (·.holdings) else []) ++
    (if r.grantsInReturn p t src dst then
      r.capabilities.filterMap fun c => (companion c.name).map (⟨·, none⟩)
    else [])

/-! ## What a filter says -/

/-- One rule of a filter that is about capabilities. -/
structure SentGrants where
  sources : List Entry
  grants : List (List Entry × List Capability)
deriving Repr, Inhabited

def SentGrants.held (g : SentGrants) (src dst : Addr) : List Holding :=
  if g.sources.any (·.contains src) then
    g.grants.flatMap fun (to, capabilities) =>
      if to.any (·.contains dst) then capabilities.flatMap (·.holdings) else []
  else []

/-- A sender, an address of the device, and what the filter and the
policy disagree about. -/
def capabilityDisagreement (p : Policy) (t : Tailnet) (d : Device) (sent : List SentGrants) :
    Option (Addr × Addr × Holding) := Id.run do
  let ranges := knownRanges p t ++ sent.flatMap (·.sources.filterMap entryRange)
  for src in cuts ranges false ++ cuts ranges true do
    for dst in d.ips do
      let should := held p t src dst
      let does := sent.flatMap (·.held src dst)
      for h in should ++ does do
        if should.contains h != does.contains h then return some (src, dst, h)
  return none

end PolicySpec
