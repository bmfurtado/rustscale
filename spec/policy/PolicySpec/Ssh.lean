import PolicySpec.Meaning

/-! Who may open a Tailscale SSH session to which device, and as which
local user. -/

namespace PolicySpec

inductive SshAction where
  | accept
  /-- The person connecting first proves who they are. -/
  | check
deriving DecidableEq, Repr, Inhabited

/-- Something other than an SSH rule's devices: whom it lets a session
log in as. -/
inductive Login where
  | name (n : String)
  /-- `autogroup:nonroot`: anyone but root. -/
  | nonroot
  /-- `localpart:*@domain`: who has an e-mail address in the domain logs
  in as the part before the `@`. -/
  | localpart (domain : String)
deriving DecidableEq, Repr, Inhabited

structure SshRule where
  action : SshAction
  sources : List Selector
  destinations : List Selector
  logins : List Login
deriving Repr, Inhabited

/-- Names that stand for root: a device may read `0` as its user id. -/
def rootNames : List String := ["root", "0"]

def asciiLetter (c : Char) : Bool := ('a' ≤ c && c ≤ 'z') || ('A' ≤ c && c ≤ 'Z')
def asciiDigit (c : Char) : Bool := '0' ≤ c && c ≤ '9'

/-- The name can only be read as a local user other than root. -/
def isPlainName (n : String) : Bool :=
  !rootNames.contains n && !["root", "toor"].contains n.toLower &&
  match n.toList with
  | [] => false
  | c :: rest => (asciiLetter c || c == '_') &&
      rest.all fun c => asciiLetter c || asciiDigit c || ['_', '.', '-'].contains c

def splitEmail (e : String) : Option (String × String) :=
  match (e.splitOn "@").reverse with
  | domain :: first :: rest => some ("@".intercalate (first :: rest).reverse, domain)
  | _ => none

/-- The user's e-mail address, unless another user has it too. -/
def ownEmail (t : Tailnet) (u : User) : Option String :=
  u.email.filter fun e => !t.users.any fun other =>
    other.id != u.id && other.email.any (·.toLower == e.toLower)

namespace SshRule

def spells (r : SshRule) (login : String) : Bool := r.logins.contains (.name login)

def hasLocalpart (r : SshRule) : Bool := r.logins.any fun | .localpart _ => true | _ => false

/-- The login is the local part of the address of the user who has the
device. An address never leads to root, or to a name a device might take
for it, unless the rule spells that name out. -/
def byLocalpart (t : Tailnet) (r : SshRule) (from_ : Device) (login : String) : Bool :=
  (isPlainName login || r.spells login) &&
  t.users.any fun u => from_.owner == some u.id &&
    ((ownEmail t u).bind splitEmail).any fun (name, domain) =>
      name == login && r.logins.any fun
        | .localpart d => d.toLower == domain.toLower
        | _ => false

/-- Whether the rule lets a session from the device log in as `login`.
`autogroup:nonroot` and `localpart:` never lead to `root` or `0`: each has
to be spelled out. -/
def allowsLogin (t : Tailnet) (r : SshRule) (from_ : Device) (login : String) : Bool :=
  r.spells login ||
  (r.logins.contains .nonroot && !rootNames.contains login) ||
  r.byLocalpart t from_ login

/-- The rule is about one person's own devices, yet has devices that
belong to nobody among its sources. Tailscale takes such a rule and lets
it do nothing at all. -/
def isVoid (r : SshRule) : Bool :=
  (r.sources.any fun | .tag _ | .tagged => true | _ => false) &&
  (r.destinations.any fun | .user _ | .self => true | _ => false)

/-- Whether the rule opens the device `to` to the device `from_`. A
person's device is opened only to that same person, also if the rule
names its DNS zone. -/
def reaches (p : Policy) (t : Tailnet) (r : SshRule) (from_ to : Device) : Bool :=
  r.destinations.any fun
    | .self => sameOwner from_ to
    | .user n => names p t (.user n) to && sameOwner from_ to
    | .tag n => to.tags.contains n
    | .tagged => to.isTagged
    | .selfZone => to.zone.isSome && to.zone == from_.zone && (to.isTagged || sameOwner from_ to)
    | .zone z => to.zone == some z && (to.isTagged || sameOwner from_ to)
    | _ => false
where
  sameOwner (a b : Device) : Bool := a.owner.isSome && a.owner == b.owner

/-- Whether the device is among the rule's sources. A check asks the
person behind the source, and a tagged device has none: a check rule from
a DNS zone passes over the tagged devices there. Named by their tags they
cannot be the source of one. -/
def isFrom (p : Policy) (t : Tailnet) (r : SshRule) (d : Device) : Bool :=
  r.sources.any fun s => names p t s d && match s with
    | .zone _ => !(r.action == .check && d.isTagged)
    | _ => true

/-- With a `localpart:` entry, Tailscale also opens the source devices
themselves: each to the devices of the same user, a tagged one to
itself. A rule to `autogroup:self` or `autogroup:self-zone` alone does not
do this. -/
def reachesBack (p : Policy) (t : Tailnet) (r : SshRule) (from_ to : Device) : Bool :=
  r.hasLocalpart && (r.destinations.any fun | .self | .selfZone => false | _ => true) &&
  r.isFrom p t to &&
  if to.isTagged then from_.id == to.id
  else to.owner.isSome && from_.owner == to.owner

def opens (p : Policy) (t : Tailnet) (r : SshRule) (from_ to : Device) (login : String) : Bool :=
  !r.isVoid && r.isFrom p t from_ &&
  (r.reaches p t from_ to || r.reachesBack p t from_ to) &&
  r.allowsLogin t from_ login

end SshRule

/-- **The specification of SSH.** What becomes of a session from one
device to another as the local user `login`: refused if no rule opens it,
and checked if any rule that opens it asks for that, whatever the order of
the rules. -/
def ssh (p : Policy) (t : Tailnet) (rules : List SshRule) (from_ to : Device) (login : String) :
    Option SshAction :=
  let opening := rules.filter (·.opens p t from_ to login)
  if opening.any (·.action == .check) then some .check
  else if opening.isEmpty then none
  else some .accept

/-! ## The rules sent to a device -/

/-- An SSH rule as a device is sent it. -/
structure SentSshRule where
  sources : List Addr
  /-- Local users by the name asked for; `*` is any other name, `=` the
  same name, and the empty name nobody. -/
  logins : List (String × String)
  action : SshAction
deriving Repr, Inhabited

def SentSshRule.opens (r : SentSshRule) (src : Addr) (login : String) : Bool :=
  r.sources.contains src &&
    ((r.logins.lookup login).or (r.logins.lookup "*")).any (· != "")

/-- What a device does: the first rule that opens the session decides. -/
def sentSsh (rules : List SentSshRule) (src : Addr) (login : String) : Option SshAction :=
  (rules.find? (·.opens src login)).map (·.action)

/-- A session the device would treat otherwise than the policy means.
Logins nobody names are all alike, so one stands for them. No session may
come from an address that is no device's. -/
def sshDisagreement (p : Policy) (t : Tailnet) (rules : List SshRule) (to : Device)
    (sent : List SentSshRule) : Option (Addr × String) := Id.run do
  let spelled := rules.flatMap (·.logins.filterMap fun | .name n => some n | _ => none)
  let locals := t.users.filterMap fun u => (u.email.bind splitEmail).map (·.1)
  let logins := (rootNames ++ ["toor", "nobody-names-me"] ++ spelled ++ locals ++
    sent.flatMap (·.logins.map (·.1))).filter (· != "*") |>.eraseDups
  for src in (t.devices.flatMap (·.ips) ++ sent.flatMap (·.sources)).eraseDups do
    let from_ := t.devices.find? (·.ips.contains src)
    for login in logins do
      if sentSsh sent src login != from_.bind (ssh p t rules · to login) then
        return some (src, login)
  return none

end PolicySpec
