import PolicySpec.Address

/-! What a policy says, and the tailnet it says it about. -/

namespace PolicySpec

structure User where
  id : Nat
  /-- The name the user has on this server. -/
  name : String
  /-- Whether the user exists on this server only. -/
  isLocal : Bool
  email : Option String
  role : String
deriving Repr, Inhabited

structure Device where
  id : Nat
  /-- Who logged the device in. Means nothing on a tagged device. -/
  user : Option Nat
  tags : List String
  /-- The DNS zone it was placed in, if any. -/
  zone : Option String := none
  ips : List Addr
  /-- Routes it advertises that were approved. -/
  routes : List Prefix
deriving Repr, Inhabited

structure Tailnet where
  users : List User
  devices : List Device
deriving Repr, Inhabited

/-- Whom or what a policy names, as a source or a destination. -/
inductive Selector where
  | wildcard
  | user (name : String)
  | domain (name : String)
  | group (name : String)
  | tag (name : String)
  /-- The devices in a DNS zone. Ours: Tailscale has no zones. -/
  | zone (name : String)
  | host (name : String)
  | range (p : Prefix)
  | member
  | tagged
  | role (name : String)
  | internet
  | self
  /-- The DNS zone of the source, whichever it is. -/
  | selfZone
  | dangerAll
deriving DecidableEq, Repr, Inhabited

/-- Ports under one protocol; no protocol stands for TCP, UDP and ICMP. -/
structure Service where
  proto : Option Nat
  first : Nat
  last : Nat
deriving DecidableEq, Repr, Inhabited

/-- A capability given with `app`, each of its values as JSON text. What
the values mean is up to the software that reads them. -/
structure Capability where
  name : String
  values : List String
deriving DecidableEq, Repr, Inhabited

/-- Taildrive's and the peer relay's capabilities come in pairs: the
destination holds the other one towards the sources. -/
def companion (name : String) : Option String :=
  [("tailscale.com/cap/drive", "tailscale.com/cap/drive-sharer"),
   ("tailscale.com/cap/relay", "tailscale.com/cap/relay-target")].lookup name

/-- One way in: any of `sources` may use `services` of `destination`.
An entry of `acls` or `grants` is one of these per destination. -/
structure Rule where
  sources : List Selector
  destination : Selector
  services : List Service
  /-- What it gives the sources towards the destination besides. Those
  say nothing about packets. -/
  capabilities : List Capability := []
  /-- Tags of the routers the traffic has to go through, if any. -/
  via : List String
  /-- Whether it comes from `grants`, which is stricter than `acls`. -/
  isGrant : Bool := false
deriving Repr, Inhabited

def Rule.capable (r : Rule) : Bool := !r.capabilities.isEmpty

def Rule.paired (r : Rule) : Bool := r.capabilities.any (companion ·.name |>.isSome)

structure Policy where
  /-- The members of each group: users, or the policy is refused. -/
  groups : List (String × List Selector)
  hosts : List (String × Prefix)
  /-- `none` when the file has neither `acls` nor `grants`. -/
  rules : Option (List Rule)
deriving Repr, Inhabited

/-- The names of the users in a group. -/
def Policy.members (p : Policy) (group : String) : List String :=
  ((p.groups.lookup group).getD []).filterMap fun | .user n => some n | _ => none

end PolicySpec
