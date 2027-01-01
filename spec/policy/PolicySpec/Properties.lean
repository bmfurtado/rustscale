import PolicySpec.Capabilities
import PolicySpec.Given
import PolicySpec.Routes
import PolicySpec.Ssh

/-! What holds for every policy, every tailnet and every packet. -/

namespace PolicySpec

/-- A policy that lists no rules lets nothing in. -/
theorem nothing_without_a_rule (p : Policy) (t : Tailnet) (d : Device) (k : Packet)
    (h : p.rules = some []) : allows p t d k = false := by
  simp [allows, Policy.inForce, h]

/-- The same groups and hosts, and these rules. -/
def Policy.withRules (p : Policy) (rules : List Rule) : Policy := { p with rules := some rules }

theorem allows_withRules (p : Policy) (t : Tailnet) (d : Device) (k : Packet) (rs : List Rule) :
    allows (p.withRules rs) t d k =
      (d.receives k.dst && rs.any fun r =>
        r.connects p t d k.src k.dst && r.services.any (·.has k)) := rfl

/-- Adding rules never takes access away: there is no way to write a
denial. -/
theorem more_rules_allow_more (p : Policy) (t : Tailnet) (d : Device) (k : Packet)
    (rules more : List Rule) (h : allows (p.withRules rules) t d k = true) :
    allows (p.withRules (rules ++ more)) t d k = true := by
  simp only [allows_withRules, List.any_append, Bool.and_eq_true, Bool.or_eq_true] at h ⊢
  exact ⟨h.1, Or.inl h.2⟩

/-- The order of the rules does not matter. -/
theorem order_does_not_matter (p : Policy) (t : Tailnet) (d : Device) (k : Packet)
    (a b : List Rule) (h : a.Perm b) :
    allows (p.withRules a) t d k = allows (p.withRules b) t d k := by
  rw [allows_withRules, allows_withRules, h.any_eq]

/-- Whoever a rule lets use anything at all of an address may ping it. -/
theorem any_access_allows_ping (p : Policy) (t : Tailnet) (d : Device) (k ping : Packet)
    (hsrc : ping.src = k.src) (hdst : ping.dst = k.dst) (hping : ping.isPing = true)
    (h : allows p t d k = true) : allows p t d ping = true := by
  simp only [allows, Bool.and_eq_true, List.any_eq_true] at h ⊢
  obtain ⟨hr, r, hmem, hc, s, hs, _⟩ := h
  exact ⟨hdst ▸ hr, r, hmem, by rw [hsrc, hdst]; exact hc, s, hs, by
    simp [Service.has, Packet.fits, hping]⟩

/-- A tagged device is never named by way of the user who set it up. -/
theorem tagged_devices_belong_to_no_user (p : Policy) (t : Tailnet) (d : Device)
    (h : d.isTagged = true) (n : String) :
    names p t (.user n) d = false ∧ names p t (.group n) d = false ∧
    names p t (.domain n) d = false ∧ names p t (.role n) d = false ∧
    names p t .member d = false := by
  have ho : d.owner = none := by simp [Device.owner, h]
  simp [names, belongsTo, ownerIs, ho, h]

/-- A rule for a DNS zone opens addresses of devices in that zone and no
others: not the subnets they route. -/
theorem zone_stays_in_the_zone (p : Policy) (t : Tailnet) (z : String) (a : Addr)
    (h : isDestination p t (.zone z) a = true ∨ isSource p t (.zone z) a = true) :
    ∃ d ∈ t.devices, d.zone = some z ∧ a ∈ d.ips := by
  simpa [isDestination, isSource, deviceAddr, names] using h

/-- `autogroup:self-zone` only ever connects devices of one DNS zone. -/
theorem self_zone_stays_in_one_zone (p : Policy) (t : Tailnet) (r : Rule) (d : Device)
    (src dst : Addr) (hself : r.destination = .selfZone)
    (h : r.connects p t d src dst = true) :
    ∃ a ∈ t.devices, ∃ b ∈ t.devices, src ∈ a.ips ∧ dst ∈ b.ips ∧
      a.zone.isSome ∧ b.zone = a.zone := by
  simp only [Rule.connects, hself, reduceCtorEq, ite_true, ite_false, Bool.and_eq_true,
    toSelfZone, List.any_eq_true, List.contains_iff_mem, beq_iff_eq] at h
  obtain ⟨_, _, a, ha, ⟨hsrc, hzone⟩, b, hb, hdst, heq⟩ := h
  exact ⟨a, ha, b, hb, hsrc, hdst, hzone, heq⟩

/-- A device in no zone is named by none. -/
theorem no_zone_names_a_device_without_one (p : Policy) (t : Tailnet) (d : Device)
    (h : d.zone = none) (z : String) : names p t (.zone z) d = false := by
  simp [names, h]

/-- `autogroup:self` only ever connects devices of one user, neither of
them tagged. -/
theorem self_stays_with_one_user (p : Policy) (t : Tailnet) (r : Rule) (d : Device)
    (src dst : Addr) (hself : r.destination = .self)
    (h : r.connects p t d src dst = true) :
    ∃ a ∈ t.devices, ∃ b ∈ t.devices, src ∈ a.ips ∧ dst ∈ b.ips ∧
      a.owner.isSome ∧ b.owner = a.owner := by
  simp only [Rule.connects, hself, ite_true, Bool.and_eq_true, toSelf, List.any_eq_true,
    List.contains_iff_mem, beq_iff_eq] at h
  obtain ⟨_, a, ha, ⟨⟨hsrc, hown⟩, _⟩, b, hb, hdst, heq⟩ := h
  exact ⟨a, ha, b, hb, hsrc, hdst, hown, heq⟩

/-- A rule with `via` lets nothing in on a device without one of its
tags. -/
theorem via_needs_the_tag (p : Policy) (t : Tailnet) (r : Rule) (d : Device) (src dst : Addr)
    (hvia : r.via ≠ []) (htag : ∀ tag ∈ r.via, tag ∉ d.tags) :
    r.connects p t d src dst = false := by
  have h1 : r.via.isEmpty = false := by simpa using hvia
  have h2 : r.via.any d.tags.contains = false := by
    simpa [List.any_eq_false, List.contains_iff_mem] using htag
  simp [Rule.connects, carries, h1, h2]

/-- Nobody gets in from outside the tailnet and its approved subnets,
unless a rule names the address or says `autogroup:danger-all`. -/
theorem wildcard_is_the_tailnet (p : Policy) (t : Tailnet) (a : Addr)
    (h : isSource p t .wildcard a = true) :
    isTailnet a = true ∨ ∃ d ∈ t.devices, d.routesSubnet a = true := by
  simpa [isSource] using h

/-- Devices of which one may send to the other are told about each
other, both ways. -/
theorem whoever_may_send_is_seen (p : Policy) (t : Tailnet) (points : List Addr) (a b : Device)
    (hne : a.id ≠ b.id) (h : maySend p t points a b = true) :
    sees p t points a b = true ∧ sees p t points b a = true := by
  simp [sees, h, hne, Ne.symm hne]

/-- One user's untagged devices are told about each other whatever the
rules say. -/
theorem own_devices_are_seen (p : Policy) (t : Tailnet) (points : List Addr) (a b : Device)
    (hne : a.id ≠ b.id) (h : sameUser a b = true) : sees p t points a b = true := by
  simp [sees, h, hne]

/-- No device is told of a route of one it is not told about. -/
theorem told_routes_are_of_peers (p : Policy) (t : Tailnet) (points : List Addr)
    (routers : List Router) (viewer : Device) (r : Router) (route : Prefix)
    (h : toldOf p t points routers viewer r route = true) :
    sees p t points viewer r.device = true := by
  simp only [toldOf, Bool.and_eq_true] at h
  exact h.2

/-- No device is told of a route its peer does not have. -/
theorem told_routes_exist (p : Policy) (t : Tailnet) (points : List Addr)
    (routers : List Router) (viewer : Device) (r : Router) (route : Prefix)
    (h : toldOf p t points routers viewer r route = true) : r.canServe route = true := by
  have h : leadsTo p t points routers viewer r route = true := by
    simp only [toldOf, Bool.and_eq_true] at h
    exact h.1
  by_cases hs : r.serving.contains route = true
  · simp only [Router.canServe, hs, Bool.true_or]
  · simp only [leadsTo, hs, Bool.false_eq_true, ite_false, Bool.and_eq_true] at h
    simp only [Router.canServe, h.1.1.1, Bool.or_true]

/-! ## Capabilities -/

/-- What `app` gives lets no packet in. -/
theorem capabilities_let_nothing_in (p : Policy) (t : Tailnet) (d : Device) (k : Packet)
    (rules : List Rule) :
    allows (p.withRules (rules.map ({ · with capabilities := [] }))) t d k =
      allows (p.withRules rules) t d k := by
  simp only [allows_withRules, List.any_map]
  rfl

/-- A capability given to `autogroup:self` is only held between devices of
one user. -/
theorem self_capabilities_stay_with_one_user (p : Policy) (t : Tailnet) (r : Rule)
    (src dst : Addr) (hself : r.destination = .self) (h : r.grants p t src dst = true) :
    ∃ a ∈ t.devices, ∃ b ∈ t.devices, src ∈ a.ips ∧ dst ∈ b.ips ∧
      a.owner.isSome ∧ b.owner = a.owner := by
  simp only [Rule.grants, hself, ite_true, Bool.and_eq_true, toSelf, List.any_eq_true,
    List.contains_iff_mem, beq_iff_eq] at h
  obtain ⟨a, ha, ⟨⟨hsrc, hown⟩, _⟩, b, hb, hdst, heq⟩ := h
  exact ⟨a, ha, b, hb, hsrc, hdst, hown, heq⟩

/-- Nobody holds anything a rule does not give. -/
theorem nothing_held_without_a_rule (p : Policy) (t : Tailnet) (src dst : Addr)
    (h : ∀ r ∈ p.inForce, r.capabilities = []) : held p t src dst = [] := by
  simp only [held, List.flatMap_eq_nil_iff]
  intro r hr
  simp [h r hr]

/-! ## Attributes, approval and tags -/

/-- Only `exitNode` makes exit nodes, whatever `routes` says. -/
theorem routes_approve_no_exit_node (p : Policy) (t : Tailnet) (g : Given) (d : Device)
    (route : Prefix) (hexit : route.isExit = true) (h : g.exitApprovers = []) :
    approves p t g d route = false := by
  simp [approves, hexit, h]

/-- Nobody may give a tag the policy does not define, not even whoever
runs the server. -/
theorem undefined_tags_are_nobodys (p : Policy) (t : Tailnet) (g : Given) (by_ : Asker)
    (tag : String) (h : tagDefined g tag = false) : mayGiveTag p t g by_ tag = false := by
  have h : g.tagOwners.lookup tag = none := by simpa [tagDefined] using h
  simp [mayGiveTag, h]

/-- Owning a tag gives a user nothing that tag owns: if only tags own it,
no ordinary user may give it. -/
theorem owning_a_tag_is_not_being_it (p : Policy) (t : Tailnet) (g : Given) (id : Nat)
    (tag : String) (owners : List Selector) (ho : g.tagOwners.lookup tag = some owners)
    (htags : ∀ s ∈ owners, ∃ n, s = .tag n)
    (hrole : ∀ u ∈ t.users, u.id = id → givesAnyTag u.role = false) :
    mayGiveTag p t g (.user id) tag = false := by
  have h : ∀ u, owners.any (isOwner p t u) = false := by
    intro u
    simp only [List.any_eq_false]
    intro s hs
    obtain ⟨n, rfl⟩ := htags s hs
    simp [isOwner]
  simp only [mayGiveTag, ho, h, Bool.or_false, List.any_eq_false, List.mem_filter]
  intro u hu
  simp [hrole u hu.1 (by simpa using hu.2)]

/-! ## SSH -/

/-- No rule opens a session, no session. -/
theorem no_session_without_a_rule (p : Policy) (t : Tailnet) (a b : Device) (login : String) :
    ssh p t [] a b login = none := by
  simp [ssh]

/-- A rule that accepts never saves anyone a check another rule asks
for. -/
theorem a_check_is_never_skipped (p : Policy) (t : Tailnet) (rules : List SshRule)
    (a b : Device) (login : String) (r : SshRule) (hr : r ∈ rules) (hc : r.action = .check)
    (ho : r.opens p t a b login = true) : ssh p t rules a b login = some .check := by
  have h : (rules.filter (·.opens p t a b login)).any (·.action == .check) = true := by
    simp only [List.any_eq_true, List.mem_filter]
    exact ⟨r, ⟨hr, ho⟩, by simp [hc]⟩
  simp [ssh, h]

/-- A person's device is only ever opened to devices of that person. -/
theorem a_persons_device_opens_only_to_them (p : Policy) (t : Tailnet) (r : SshRule)
    (a b : Device) (login : String) (hb : b.tags = [])
    (h : r.opens p t a b login = true) : a.owner.isSome = true ∧ a.owner = b.owner := by
  have ht : b.isTagged = false := by simp [Device.isTagged, hb]
  simp only [SshRule.opens, Bool.and_eq_true, Bool.or_eq_true] at h
  rcases h.1.2 with h | h
  · simp only [SshRule.reaches, List.any_eq_true] at h
    obtain ⟨s, _, hs⟩ := h
    cases s <;> simp only [SshRule.reaches.sameOwner] at hs <;>
      grind [Device.isTagged]
  · simp only [SshRule.reachesBack, ht, Bool.and_eq_true] at h
    have h2 := h.2
    simp at h2
    exact ⟨by rw [h2.2]; exact h2.1, h2.2⟩

/-- Root has to be spelled out, by either of its names: neither
`autogroup:nonroot` nor an e-mail address leads to it. -/
theorem root_is_spelled_out (t : Tailnet) (r : SshRule) (a : Device) (login : String)
    (root : rootNames.contains login = true)
    (h : r.allowsLogin t a login = true) : r.spells login = true := by
  have hp : isPlainName login = false := by simp only [isPlainName, root]; simp
  simp only [SshRule.allowsLogin, SshRule.byLocalpart, hp, root, Bool.false_or, Bool.not_true,
    Bool.and_false, Bool.or_false, Bool.or_eq_true, Bool.and_eq_true] at h
  exact h.elim id (·.1)

end PolicySpec
