import PolicySpec

/-! Judges answers of a policy engine. Each line of the input is a policy,
a tailnet and the filter an engine sends each device; each line of the
output says whether those filters do what the policy means. Of a policy
that is to be refused it says why, and nothing else. -/

open PolicySpec Lean

def showAddr (a : Addr) : String :=
  let groups (n bits : Nat) := (List.range n).reverse.map fun i =>
    a.value >>> (i * bits) % 2 ^ bits
  if a.v6 then ":".intercalate ((groups 8 16).map fun g => String.ofList (Nat.toDigits 16 g))
  else ".".intercalate ((groups 4 8).map toString)

def judge (line : String) : Except String Json := do
  let j ← Json.parse line
  let text ← j.getObjVal? "policy"
  let p ← Read.policy text
  let g ← Read.given text
  let sshRules ← Read.sshRules text
  let zones ← j.getObjValAs? (List String) "zones"
  let faults := faults p g zones sshRules
  if !faults.isEmpty then return Json.mkObj [("faults", .arr (faults.toArray.map .str))]
  let users ← (← (← j.getObjVal? "users").getArr?).toList.mapM Read.user
  let devices ← (← (← j.getObjVal? "nodes").getArr?).toList.mapM Read.device
  let t : Tailnet := ⟨users, devices⟩
  let mut wrong := #[]
  for d in devices do
    -- A device whose filter is not given is not judged.
    let .ok filter := (j.getObjVal? "filters").bind (·.getObjVal? (toString d.id)) | continue
    let sent := (← filter.getArr?).toList
    if let some (src, dst, h) := capabilityDisagreement p t d (← sent.mapM Read.sentGrants) then
      wrong := wrong.push <| Json.mkObj [
        ("device", d.id), ("src", showAddr src), ("dst", showAddr dst),
        ("capability", h.name), ("value", h.value.elim .null .str),
        ("held", (held p t src dst).contains h)]
    let filter ← sent.mapM Read.filterRule
    if let some k := disagreement p t d filter then
      wrong := wrong.push <| Json.mkObj [
        ("device", d.id), ("src", showAddr k.src), ("dst", showAddr k.dst),
        ("proto", k.proto), ("port", k.port), ("allowed", allows p t d k)]
  if let .ok told := j.getObjVal? "peers" then
    let points := points p t
    for d in devices do
      let .ok peers := told.getObjValAs? (List Nat) (toString d.id) | continue
      for other in devices do
        let should := sees p t points d other
        if should != peers.contains other.id then
          wrong := wrong.push <| Json.mkObj [
            ("device", d.id), ("peer", other.id), ("sees", should)]
  if let .ok offers := j.getObjVal? "routers" then
    let points := points p t
    let told ← j.getObjVal? "routes"
    let routers ← (← offers.getArr?).toList.mapM fun o => do
      let id ← o.getObjValAs? Nat "id"
      let some d := devices.find? (·.id == id) | throw s!"no device {id}"
      return Router.mk d (← Read.prefixes o "serving") (← Read.prefixes o "standby")
    for d in devices do
      let .ok ofPeers := told.getObjVal? (toString d.id) | continue
      for r in routers do
        let .ok _ := ofPeers.getObjVal? (toString r.device.id) | continue
        let got ← Read.prefixes ofPeers (toString r.device.id)
        for route in (r.serving ++ r.standby ++ got).eraseDups do
          let should := toldOf p t points routers d r route
          if should != got.contains route then
            wrong := wrong.push <| Json.mkObj [
              ("device", d.id), ("router", r.device.id), ("told", should),
              ("route", s!"{showAddr route.addr}/{route.length}")]
  if let .ok sent := j.getObjVal? "ssh" then
    for d in devices do
      let .ok own := sent.getObjVal? (toString d.id) | continue
      let own ← (← own.getArr?).toList.mapM Read.sentSshRule
      if let some (src, login) := sshDisagreement p t sshRules d own then
        wrong := wrong.push <| Json.mkObj [
          ("device", d.id), ("src", showAddr src), ("login", login),
          ("ssh", reprStr (sentSsh own src login)),
          ("should", reprStr (t.devices.filterMap fun f =>
            if f.ips.contains src then ssh p t sshRules f d login else none))]
  if let .ok told := j.getObjVal? "attributes" then
    for d in devices do
      let .ok own := told.getObjValAs? (List String) (toString d.id) | continue
      for name in (g.attributes.flatMap (·.names) ++ own).eraseDups do
        let should := hasAttribute p t g d name
        if should != own.contains name then
          wrong := wrong.push <| Json.mkObj [
            ("device", d.id), ("attribute", name), ("has", should)]
  if let .ok approvals := j.getObjVal? "approvals" then
    for d in devices do
      let .ok own := approvals.getObjVal? (toString d.id) | continue
      let approved ← Read.prefixes own "approved"
      for route in ← Read.prefixes own "advertised" do
        let should := approves p t g d route
        if should != approved.contains route then
          wrong := wrong.push <| Json.mkObj [
            ("device", d.id), ("approved", should),
            ("route", s!"{showAddr route.addr}/{route.length}")]
  if let .ok asked := j.getObjVal? "tagging" then
    for a in ← asked.getArr? do
      let by_ ← Read.asker (← a.getObjVal? "by")
      let tags ← a.getObjValAs? (List String) "tags"
      let should := tags.all (mayGiveTag p t g by_)
      if should != (← a.getObjValAs? Bool "may") then
        wrong := wrong.push <| Json.mkObj [("tagging", a), ("should", should)]
  return Json.mkObj [("wrong", .arr wrong)]

partial def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let rec loop : IO Unit := do
    let line ← stdin.getLine
    if line.isEmpty then return
    let answer := match judge line with
      | .ok answer => answer
      | .error why => Json.mkObj [("error", why)]
    stdout.putStrLn answer.compress
    stdout.flush
    loop
  loop
