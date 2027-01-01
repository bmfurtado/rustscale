import PolicySpec.Meaning

/-! What a policy gives besides access: attributes to devices, approval to
the routes they advertise, and tags to those who may hand them out. -/

namespace PolicySpec

structure NodeAttributes where
  targets : List Selector
  names : List String
deriving Repr, Inhabited

/-- The sections `nodeAttrs`, `autoApprovers` and `tagOwners`. -/
structure Given where
  attributes : List NodeAttributes
  /-- Who has subnet routes approved, for a prefix and all within it. -/
  routeApprovers : List (Prefix × List Selector)
  exitApprovers : List Selector
  tagOwners : List (String × List Selector)
deriving Repr, Inhabited

section
variable (p : Policy) (t : Tailnet) (g : Given)

/-- A device is a target when one of its addresses is one. -/
def NodeAttributes.targets? (e : NodeAttributes) (d : Device) : Bool :=
  e.targets.any fun s => d.ips.any (isSource p t s)

/-- **Whether the policy gives the device an attribute.** -/
def hasAttribute (d : Device) (name : String) : Bool :=
  g.attributes.any fun e => e.targets? p t d && e.names.contains name

def Prefix.within (inner outer : Prefix) : Bool :=
  outer.contains inner.addr && outer.length ≤ inner.length

/-- **Whether a route is approved as soon as the device advertises it.**
No prefix in `routes`, however wide, makes an exit node. -/
def approves (d : Device) (route : Prefix) : Bool :=
  if route.isExit then g.exitApprovers.any (names p t · d)
  else g.routeApprovers.any fun (outer, who) =>
    route.within outer && who.any (names p t · d)

/-! ## Tags -/

/-- Who asks for a device to be given tags. -/
inductive Asker where
  /-- Whoever runs the server. -/
  | server
  | user (id : Nat)
  /-- A program that holds these tags and is no user. -/
  | holder (tags : List String)
deriving Repr

def tagDefined (tag : String) : Bool := (g.tagOwners.lookup tag).isSome

/-- Roles that may give any tag there is. -/
def givesAnyTag (role : String) : Bool := ["owner", "admin", "network-admin"].contains role

/-- The user is one of those an entry of `tagOwners` lists. A tag in it
stands for what carries that tag, never for the people who own it. -/
def isOwner (u : User) : Selector → Bool
  | .user n => userNamed t n == some u.id
  | .group n => ((p.groups.lookup n).getD []).any fun m => userNamed t m == some u.id
  | .member => true
  | .role r => holdsRole u r
  | _ => false

/-- **Whether the asker may give a device the tag.** -/
def mayGiveTag (by_ : Asker) (tag : String) : Bool :=
  match g.tagOwners.lookup tag with
  | none => false
  | some owners => match by_ with
    | .server => true
    | .user id => (t.users.filter (·.id == id)).any fun u =>
        givesAnyTag u.role || owners.any (isOwner p t u)
    | .holder held => held.contains tag || owners.any fun
        | .tag n => held.contains n
        | .tagged => held.any (tagDefined g)
        | _ => false

end

end PolicySpec
