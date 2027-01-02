import PolicySpec.Given
import PolicySpec.Ssh

/-! Which names may stand where. A policy that puts one elsewhere, or
names what it does not define, is refused as a whole. How a name, a port
or a time has to be written is not described. -/

namespace PolicySpec

/-- What is wrong with a policy, in words for a person. -/
abbrev Faults := List String

def fault (wrong : Bool) (what : String) : Faults := if wrong then [what] else []

section
variable (p : Policy) (g : Given) (zones : List String)

/-- There is what the selector names: the policy defines it, or for a DNS
zone, it is one of `zones`, those the tailnet has. Users are not looked
for: they may not have logged in yet. -/
def isDefined : Selector → Bool
  | .group n => (p.groups.lookup n).isSome
  | .tag n => tagDefined g n
  | .host n => (p.hosts.lookup n).isSome
  | .zone n => zones.contains n
  | _ => true

def undefined (s : Selector) : Faults :=
  fault (!isDefined p g zones s) s!"{reprStr s} is not defined"

/-! ## Network access -/

def sourceFaults (s : Selector) : Faults :=
  undefined p g zones s ++
  fault ([.internet, .self, .selfZone].contains s) s!"{reprStr s} is no source"

/-- To all addresses is written `*` or `autogroup:internet`. -/
def destinationFaults (s : Selector) : Faults :=
  undefined p g zones s ++
  fault (s = .dangerAll) "autogroup:danger-all is no destination" ++
  fault (match s with | .range r => r.isExit | _ => false) "a default route is no destination"

/-- Sources whose devices have a user. -/
def isPeople : Selector → Bool
  | .user _ | .domain _ | .group _ | .member | .role _ => true
  | _ => false

/-- Only an entry of `acls` may send everyone to their own devices by
saying `*`. -/
def selfFaults (r : Rule) : Faults :=
  fault (r.destination = .self &&
    !r.sources.all fun s => isPeople s || (!r.isGrant && s = .wildcard))
    "autogroup:self has a source that is no person"

/-- Addresses 4via6 gives to subnets, which routers carry. -/
def via6 : Prefix :=
  ⟨⟨true, (v6 0xfd7a 0x115c 0xa1e0 48).addr.value + 0xb1a <<< 64⟩, 64⟩

/-- Somewhere a router can lead to: not to a device of the tailnet. -/
def isBehindRouter : Selector → Bool
  | .internet => true
  | .range r => notOfTailnet r
  | .host n => ((p.hosts.lookup n).map notOfTailnet).getD false
  | _ => false
where notOfTailnet (r : Prefix) : Bool :=
  r.within via6 || !tailnetRanges.any r.overlaps

def viaFaults (r : Rule) : Faults :=
  r.via.flatMap (undefined p g zones <| .tag ·) ++
  fault (!r.via.isEmpty && !isBehindRouter p r.destination)
    "via leads to a device of the tailnet"

def ruleFaults (r : Rule) : Faults :=
  r.sources.flatMap (sourceFaults p g zones) ++ destinationFaults p g zones r.destination ++
  selfFaults r ++ viaFaults p g zones r ++
  fault (r.capable && r.destination = .internet) "the internet is given capabilities" ++
  fault (r.services.isEmpty && !r.capable) "a grant of nothing" ++
  fault (!r.isGrant && r.services.any fun s =>
      s.proto.any (!hasPorts ·) && (s.first, s.last) != (0, 65535))
    "ports of a protocol that has none"

/-! ## SSH -/

/-- `alice` and `alice@local` are the same user. -/
def bareName (n : String) : String :=
  if n.endsWith "@local" then (n.dropEnd 6).toString else n

/-- The rule's sources are this one user, by name or as the only member
of a group. Tagged devices at large may stand beside them. -/
def isOnly (r : SshRule) (user : String) : Bool :=
  let named := r.sources.flatMap fun
    | .user n => [n]
    | .group n => p.members n
    | _ => []
  !named.isEmpty && named.all (bareName · == bareName user) &&
    r.sources.all fun | .user _ | .group _ | .tagged => true | _ => false

def sshFaults (r : SshRule) : Faults :=
  fault r.logins.isEmpty "an ssh rule to log in as nobody" ++
  r.sources.flatMap (fun s => undefined p g zones s ++
    fault (!match s with
      | .user _ | .domain _ | .group _ | .member | .tag _ | .tagged | .zone _ => true
      | _ => false) s!"{reprStr s} is no ssh source" ++
    fault (r.action = .check && match s with | .tag _ | .tagged => true | _ => false)
      "nobody is behind a tagged device to be checked") ++
  r.destinations.flatMap fun s => undefined p g zones s ++ match s with
    | .tag _ | .tagged | .zone _ | .selfZone => []
    | .user n => fault (!isOnly p r n) "a user's devices are opened to someone else"
    | .self => fault (r.sources.any fun | .tag _ | .zone _ => true | _ => false)
        "autogroup:self has a tag or a zone as a source"
    | _ => [s!"{reprStr s} is no ssh destination"]

/-! ## Attributes, approval and tags -/

def targetFaults (s : Selector) : Faults :=
  undefined p g zones s ++
  fault ([.internet, .self, .selfZone, .dangerAll].contains s) s!"{reprStr s} is no target"

/-- Who can own a tag or have routes approved. -/
def ownerFaults (s : Selector) : Faults :=
  undefined p g zones s ++ fault (!match s with
    | .user _ | .group _ | .tag _ | .member | .tagged | .role _ => true
    | _ => false) s!"{reprStr s} is no owner"

/-- A group lists users one by one. -/
def memberFaults (s : Selector) : Faults :=
  fault (!s matches .user _) s!"{reprStr s} is no member of a group"

/-- **Everything that is misplaced.** A policy with a fault is refused. -/
def faults (ssh : List SshRule) : Faults :=
  (p.rules.getD []).flatMap (ruleFaults p g zones) ++ ssh.flatMap (sshFaults p g zones) ++
  p.groups.flatMap (·.2.flatMap memberFaults) ++
  g.attributes.flatMap (·.targets.flatMap (targetFaults p g zones)) ++
  (g.tagOwners.flatMap (·.2) ++ g.routeApprovers.flatMap (·.2) ++ g.exitApprovers).flatMap
    (ownerFaults p g zones)

end

end PolicySpec
