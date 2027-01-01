import PolicySpec.Meaning

/-! What a packet filter, as sent to a device, lets in, and whether that
is what the policy means. -/

namespace PolicySpec

/-- An entry of a filter: `*`, or the addresses from one to another. -/
inductive Entry where
  | all
  | span (v6 : Bool) (first last : Nat)
deriving Repr, Inhabited

def Entry.contains : Entry → Addr → Bool
  | .all, _ => true
  | .span v6 first last, a => a.v6 == v6 && first ≤ a.value && a.value ≤ last

/-- One rule of a filter that is about traffic. -/
structure FilterRule where
  sources : List Entry
  destinations : List (Entry × Nat × Nat)
  /-- Empty stands for the usual protocols. -/
  protocols : List Nat
deriving Repr, Inhabited

def FilterRule.admits (f : FilterRule) (k : Packet) : Bool :=
  f.sources.any (·.contains k.src) &&
  f.destinations.any fun (e, first, last) => e.contains k.dst &&
    k.fits ((if f.protocols.isEmpty then usualProtocols else f.protocols).contains k.proto)
      first last

/-- The filter does what the policy means, for packets that arrive at the
device at all. -/
def Faithful (p : Policy) (t : Tailnet) (d : Device) (filter : List FilterRule) : Prop :=
  ∀ k : Packet, d.receives k.dst = true → filter.any (·.admits k) = allows p t d k

/-! ## Looking for a packet that is treated otherwise

Everything above speaks of addresses and ports by comparing them with the
ends of a few ranges. Between two neighbouring ends all addresses are
treated alike, so trying each end, and the address after each range,
tries them all. -/

def cuts (ranges : List (Bool × Nat × Nat)) (v6 : Bool) : List Addr :=
  let ends := (ranges.filter (·.1 == v6)).flatMap fun (_, a, b) => [a, b + 1]
  let values := (0 :: ends).filter (· < 2 ^ Addr.width v6)
  (values.mergeSort.eraseReps).map (⟨v6, ·⟩)

def prefixRange (p : Prefix) : Bool × Nat × Nat := (p.addr.v6, p.first, p.last)

def knownRanges (p : Policy) (t : Tailnet) : List (Bool × Nat × Nat) :=
  let selectors := p.inForce.flatMap fun r => r.destination :: r.sources
  (tailnetRanges ++ [chromeOS, v6 0x2000 0 0 3] ++ privateRanges).map prefixRange ++
  selectors.filterMap (fun | .range r => some (prefixRange r) | _ => none) ++
  p.hosts.map (prefixRange ·.2) ++
  t.devices.flatMap fun d =>
    d.routes.map prefixRange ++ d.ips.map fun a => (a.v6, a.value, a.value)

def entryRange : Entry → Option (Bool × Nat × Nat)
  | .all => none
  | .span v6 a b => some (v6, a, b)

/-- A packet the filter and the policy disagree about. -/
def disagreement (p : Policy) (t : Tailnet) (d : Device) (filter : List FilterRule) :
    Option Packet := Id.run do
  let known := knownRanges p t
  let srcRanges := known ++ filter.flatMap (·.sources.filterMap entryRange)
  let dstRanges := known ++ filter.flatMap (·.destinations.filterMap (entryRange ·.1))
  let srcs := cuts srcRanges false ++ cuts srcRanges true
  let dsts := (cuts dstRanges false ++ cuts dstRanges true).filter d.receives
  let services := p.inForce.flatMap (·.services)
  let ports := ((services.flatMap fun s => [s.first, s.last + 1]) ++
    filter.flatMap (·.destinations.flatMap fun (_, a, b) => [a, b + 1]))
  let ports := ((0 :: ports).filter (· < 65536)).mergeSort.eraseReps
  -- One protocol nobody names stands for all such.
  let protos := (255 :: usualProtocols ++ services.filterMap (·.proto) ++
    filter.flatMap (·.protocols)).mergeSort.eraseReps
  for src in srcs do
    for dst in dsts do
      -- Most pairs of addresses are in no rule at all.
      let inFilter := filter.any fun f =>
        f.sources.any (·.contains src) && f.destinations.any (·.1.contains dst)
      if inFilter || p.inForce.any (·.connects p t d src dst) then
        for proto in protos do
          for port in ports do
            let k : Packet := ⟨src, dst, proto, port⟩
            if filter.any (·.admits k) != allows p t d k then return some k
  return none

end PolicySpec
