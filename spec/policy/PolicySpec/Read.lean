import Lean.Data.Json
import PolicySpec.Filter
import PolicySpec.Given
import PolicySpec.Ssh
import PolicySpec.Capabilities

/-! Reads policies, tailnets and filters from JSON. A policy comes as the
text an administrator wrote, without comments, and is one that was
accepted: what is refused, and with what words, is not described here. -/

namespace PolicySpec.Read

open Lean (Json)

abbrev Result := Except String

/-! ## Addresses -/

def hexGroup (s : String) : Option Nat :=
  if s.isEmpty || s.length > 4 then none
  else s.toList.foldlM (init := 0) fun n c =>
    let digit :=
      if c.isDigit then some (c.toNat - '0'.toNat)
      else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
      else if 'A' ≤ c && c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
      else none
    digit.map (n * 16 + ·)

def addr4 (s : String) : Option Addr := do
  let parts ← (s.splitOn ".").mapM String.toNat?
  guard (parts.length == 4 && parts.all (· < 256))
  return ⟨false, parts.foldl (· * 256 + ·) 0⟩

/-- An IPv6 address, whose last 32 bits may be written as an IPv4 address
(`::ffff:10.0.0.1`). -/
def addr6 (s : String) : Option Addr := do
  let parts := s.splitOn ":"
  let s := match addr4 (parts.getLastD "") with
    | some a =>
      let hex (n : Nat) := String.ofList (Nat.toDigits 16 n)
      ":".intercalate (parts.dropLast ++ [hex (a.value / 65536), hex (a.value % 65536)])
    | none => s
  let groups (s : String) : Option (List Nat) :=
    if s.isEmpty then some [] else (s.splitOn ":").mapM hexGroup
  let all ← match s.splitOn "::" with
    | [whole] => groups whole
    | [front, back] => do
      let front ← groups front
      let back ← groups back
      guard (front.length + back.length < 8)
      pure (front ++ List.replicate (8 - front.length - back.length) 0 ++ back)
    | _ => none
  guard (all.length == 8)
  return ⟨true, all.foldl (· * 65536 + ·) 0⟩

def addr? (s : String) : Option Addr :=
  if s.contains ':' then addr6 s else addr4 s

def prefix? (s : String) : Option Prefix := do
  match s.splitOn "/" with
  | [a] => let a ← addr? a; return ⟨a, Addr.width a.v6⟩
  | [a, len] =>
    let a ← addr? a
    let len ← len.toNat?
    guard (len ≤ Addr.width a.v6)
    return ⟨a, len⟩
  | _ => none

def orFail (what : String) : Option α → Result α
  | some a => .ok a
  | none => .error s!"cannot read {what}"

def entry (s : String) : Result Entry := do
  if s == "*" then return .all
  match s.splitOn "-" with
  | [a, b] =>
    let a ← orFail s (addr? a)
    let b ← orFail s (addr? b)
    return .span a.v6 a.value b.value
  | _ =>
    let p ← orFail s (prefix? s)
    return .span p.addr.v6 p.first p.last

/-! ## Policies -/

def selector (s : String) : Result Selector :=
  let after (n : Nat) := (s.drop n).toString
  if s == "*" then .ok .wildcard
  else if s.startsWith "user:*@" then .ok (.domain (after 7))
  else if s.contains '@' then
    .ok (.user (if s.endsWith "@" then (s.dropEnd 1).toString else s))
  else if s.startsWith "group:" then .ok (.group s)
  else if s.startsWith "tag:" then .ok (.tag s)
  else if s.startsWith "zone:" then .ok (.zone (after 5))
  else if s.startsWith "autogroup:" then
    match after 10 with
      | "member" => .ok .member
      | "tagged" => .ok .tagged
      | "internet" => .ok .internet
      | "self" => .ok .self
      | "self-zone" => .ok .selfZone
      | "danger-all" => .ok .dangerAll
      | role =>
        if ["owner", "admin", "it-admin", "network-admin", "billing-admin", "auditor"].contains role
        then .ok (.role role) else .error s!"cannot read {s}"
  else match prefix? s with
    | some p => .ok (.range p)
    | none => .ok (.host s)

def protocol (s : String) : Result (Option Nat) :=
  match s.toLower with
  | "" => .ok none
  | "icmp" => .ok (some 1)
  | "igmp" => .ok (some 2)
  | "ipv4" | "ip-in-ip" => .ok (some 4)
  | "tcp" => .ok (some 6)
  | "egp" => .ok (some 8)
  | "igp" => .ok (some 9)
  | "udp" => .ok (some 17)
  | "gre" => .ok (some 47)
  | "esp" => .ok (some 50)
  | "ah" => .ok (some 51)
  | "ipv6-icmp" => .ok (some 58)
  | "sctp" => .ok (some 132)
  | "fc" => .ok (some 133)
  | n => (orFail s!"protocol {n}" n.toNat?).map some

/-- `*`, or ports and ranges of them between commas. -/
def ports (proto : Option Nat) (s : String) : Result (List Service) :=
  if s == "*" then .ok [⟨proto, 0, 65535⟩]
  else (s.splitOn ",").mapM fun part => do
    match ← (part.splitOn "-").mapM (fun n => orFail s!"port {n}" n.toNat?) with
    | [n] => return ⟨proto, n, n⟩
    | [a, b] => return ⟨proto, a, b⟩
    | _ => .error s!"cannot read ports {s}"

/-- The fields of an object under their names in lower case. -/
def fields (j : Json) : Result (List (String × Json)) := do
  return (← j.getObj?).toList.map fun (k, v) => (k.toLower, v)

/-- A field's list of texts; none where it is absent or null. -/
def texts (o : List (String × Json)) (names : List String) : Result (List String) :=
  match names.findSome? (fun name => o.lookup name) with
  | none | some .null => .ok []
  | some j => do (← j.getArr?).toList.mapM Json.getStr?

def acl (j : Json) : Result (List Rule) := do
  let o ← fields j
  let sources ← (← texts o ["src", "users"]).mapM selector
  let proto ← match o.lookup "proto" with
    | none | some .null => pure none
    | some p => protocol (← p.getStr?)
  (← texts o ["dst", "ports"]).mapM fun dst => do
    -- The ports come after the last colon; an IPv6 address may be in
    -- brackets.
    let parts := dst.splitOn ":"
    let name := (":".intercalate parts.dropLast).replace "[" "" |>.replace "]" ""
    return {
      sources, destination := ← selector name
      services := ← ports proto (parts.getLastD ""), via := [] }

/-- Capabilities by name, each with a list of values or null. -/
def capabilities (j : Json) : Result (List Capability) := do
  (← j.getObj?).toList.mapM fun (name, values) => do
    let values ← if values == .null then pure #[] else values.getArr?
    return ⟨name, values.toList.map (·.compress)⟩

def grant (j : Json) : Result (List Rule) := do
  let o ← fields j
  let sources ← (← texts o ["src"]).mapM selector
  let services ← (← texts o ["ip"]).mapM fun ip =>
    match ip.splitOn ":" with
    | [n] => ports none n
    | [proto, n] => do ports (← protocol proto) n
    | _ => .error s!"cannot read {ip}"
  let via ← texts o ["via"]
  let capabilities ← match o.lookup "app" with
    | none | some .null => pure []
    | some app => capabilities app
  (← texts o ["dst"]).mapM fun dst => return {
    sources, destination := ← selector dst, services := services.flatten, via, capabilities }

def policy (j : Json) : Result Policy := do
  let o ← fields j
  let entries (name : String) : Result (List (String × Json)) :=
    match o.lookup name with
    | none | some .null => .ok []
    | some j => return (← j.getObj?).toList
  let section? (name : String) (read : Json → Result (List Rule)) : Result (Option (List Rule)) :=
    match o.lookup name with
    | none | some .null => .ok none
    | some j => do return some (← (← j.getArr?).toList.mapM read).flatten
  let groups ← (← entries "groups").mapM fun (name, members) => do
    let members ← (← members.getArr?).toList.mapM Json.getStr?
    return (name, members.map fun m => if m.endsWith "@" then (m.dropEnd 1).toString else m)
  let hosts ← (← entries "hosts").mapM fun (name, at_) => do
    return (name, ← orFail s!"host {name}" (prefix? (← at_.getStr?)))
  let rules ← match ← section? "grants" grant, ← section? "acls" acl with
    | none, none => pure none
    | a, b => pure (some (a.getD [] ++ b.getD []))
  -- A kind of selector this does not know would look like a host.
  for rule in rules.getD [] do
    for s in rule.destination :: rule.sources do
      if let .host name := s then
        if (hosts.lookup name).isNone then throw s!"no host {name}"
  return ⟨groups, hosts, rules⟩

/-- The sections `nodeAttrs`, `autoApprovers` and `tagOwners`. The
top-level `randomizeClientPort` is short for an entry for every device. -/
def given (j : Json) : Result Given := do
  let o ← fields j
  let object (o : List (String × Json)) (name : String) : Result (List (String × Json)) :=
    match o.lookup name with
    | none | some .null => .ok []
    | some j => return (← j.getObj?).toList
  let who (j : Json) : Result (List Selector) := do
    if j == .null then return []
    (← j.getArr?).toList.mapM fun s => do selector (← s.getStr?)
  let entries ← match o.lookup "nodeattrs" with
    | none | some .null => pure []
    | some j => pure (← j.getArr?).toList
  let attributes ← entries.mapM fun e => do
    let e ← fields e
    return NodeAttributes.mk (← (← texts e ["target"]).mapM selector) (← texts e ["attr"])
  let randomize := match o.lookup "randomizeclientport" with
    | some (.bool true) => [⟨[.wildcard], ["randomize-client-port"]⟩]
    | _ => []
  let approvers := (← object o "autoapprovers").map fun (k, v) => (k.toLower, v)
  return {
    attributes := randomize ++ attributes
    routeApprovers := ← (← object approvers "routes").mapM fun (route, by_) => do
      return (← orFail route (prefix? route), ← who by_)
    exitApprovers := ← who ((approvers.lookup "exitnode").getD .null)
    tagOwners := ← (← object o "tagowners").mapM fun (tag, by_) => return (tag, ← who by_) }

def asker (j : Json) : Result Asker :=
  match j with
  | .null => .ok .server
  | .arr held => return .holder (← held.toList.mapM Json.getStr?)
  | id => return .user (← id.getNat?)

def login (s : String) : Login :=
  if s == "autogroup:nonroot" then .nonroot
  else if s.startsWith "localpart:*@" && s != "localpart:*@" then .localpart (s.drop 12).toString
  else .name s

/-- The `ssh` section. How long a check lasts is not described here. -/
def sshRules (j : Json) : Result (List SshRule) := do
  let some rules := (← fields j).lookup "ssh" | return []
  if rules == .null then return []
  (← rules.getArr?).toList.mapM fun j => do
    let o ← fields j
    let trimmed (name : String) := return (← texts o [name]).map (·.trimAscii.toString)
    let some action := o.lookup "action" | throw "an ssh rule has no action"
    return {
      action := ← match (← action.getStr?).trimAscii.toString with
        | "accept" => pure .accept
        | "check" => pure .check
        | other => throw s!"cannot read ssh action {other}"
      sources := ← (← trimmed "src").mapM selector
      destinations := ← (← trimmed "dst").mapM selector
      logins := (← trimmed "users").map login }

/-! ## Tailnets and filters -/

def user (j : Json) : Result User := do
  return {
    id := ← j.getObjValAs? Nat "id"
    name := ← j.getObjValAs? String "name"
    isLocal := ← j.getObjValAs? Bool "local"
    email := (j.getObjValAs? String "email").toOption
    role := ← j.getObjValAs? String "role" }

def prefixes (j : Json) (name : String) : Result (List Prefix) := do
  (← j.getObjValAs? (List String) name).mapM fun s => orFail s (prefix? s)

def device (j : Json) : Result Device := do
  return {
    id := ← j.getObjValAs? Nat "id"
    user := (j.getObjValAs? Nat "user").toOption
    tags := ← j.getObjValAs? (List String) "tags"
    zone := (j.getObjValAs? String "zone").toOption
    ips := ← (← j.getObjValAs? (List String) "ips").mapM fun s => orFail s (addr? s)
    routes := ← prefixes j "routes" }

/-- A filter rule as it is sent to clients. One that grants capabilities
is not about traffic. -/
def filterRule (j : Json) : Result FilterRule := do
  let list (name : String) : Result (List Json) :=
    match j.getObjVal? name with
    | .error _ | .ok .null => .ok []
    | .ok v => return (← v.getArr?).toList
  -- A rule written in some other way must not pass for an empty one.
  let _ ← j.getObjVal? "SrcIPs"
  return {
    sources := ← (← list "SrcIPs").mapM fun s => do entry (← s.getStr?)
    destinations := ← (← list "DstPorts").mapM fun d => do
      let ports ← d.getObjVal? "Ports"
      return (← entry (← d.getObjValAs? String "IP"),
        ← ports.getObjValAs? Nat "First", ← ports.getObjValAs? Nat "Last")
    protocols := ← (← list "IPProto").mapM (·.getNat?) }

/-- The same rule as far as it grants capabilities. -/
def sentGrants (j : Json) : Result SentGrants := do
  let list (j : Json) (name : String) : Result (List Json) :=
    match j.getObjVal? name with
    | .error _ | .ok .null => .ok []
    | .ok v => return (← v.getArr?).toList
  let entries (j : Json) (name : String) : Result (List Entry) := do
    (← list j name).mapM fun s => do entry (← s.getStr?)
  return {
    sources := ← entries j "SrcIPs"
    grants := ← (← list j "CapGrant").mapM fun g => do
      return (← entries g "Dsts", ← capabilities (← g.getObjVal? "CapMap")) }

/-- An SSH rule as it is sent to clients. One that does not accept asks
the server first, which is a check. -/
def sentSshRule (j : Json) : Result SentSshRule := do
  let action ← j.getObjVal? "action"
  let accepts := (action.getObjValAs? Bool "accept").toOption.getD false
  let asks := (action.getObjValAs? String "holdAndDelegate").toOption.any (· != "")
  if accepts == asks then throw s!"neither an accept nor a check: {action.compress}"
  return {
    sources := ← (← (← j.getObjVal? "principals").getArr?).toList.mapM fun p => do
      let ip ← p.getObjValAs? String "nodeIP"
      orFail ip (addr? ip)
    logins := ← (← (← j.getObjVal? "sshUsers").getObj?).toList.mapM fun (k, v) => do
      return (k, ← v.getStr?)
    action := if asks then .check else .accept }

end PolicySpec.Read
