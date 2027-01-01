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
  | dangerAll
deriving DecidableEq, Repr, Inhabited

/-- Ports under one protocol; no protocol stands for TCP, UDP and ICMP. -/
structure Service where
  proto : Option Nat
  first : Nat
  last : Nat
deriving DecidableEq, Repr, Inhabited

/-- One way in: any of `sources` may use `services` of `destination`.
An entry of `acls` or `grants` is one of these per destination. -/
structure Rule where
  sources : List Selector
  destination : Selector
  services : List Service
  /-- Whether it also gives the sources capabilities towards the
  destination (`app`). Those say nothing about packets. -/
  capable : Bool := false
  /-- Whether one of them is Taildrive's or the peer relay's. Those come
  in pairs: the destination holds the other one towards the sources. -/
  paired : Bool := false
  /-- Tags of the routers the traffic has to go through, if any. -/
  via : List String
deriving Repr, Inhabited

structure Policy where
  groups : List (String × List String)
  hosts : List (String × Prefix)
  /-- `none` when the file has neither `acls` nor `grants`. -/
  rules : Option (List Rule)
deriving Repr, Inhabited

end PolicySpec
