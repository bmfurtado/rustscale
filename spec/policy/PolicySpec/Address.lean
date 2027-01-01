/-! Addresses, and the sets of them a policy speaks of. -/

namespace PolicySpec

/-- An IPv4 or IPv6 address, as a number. -/
structure Addr where
  v6 : Bool
  value : Nat
deriving DecidableEq, Repr, Inhabited

def Addr.width (v6 : Bool) : Nat := if v6 then 128 else 32

/-- An address range written `address/length`. -/
structure Prefix where
  addr : Addr
  length : Nat
deriving DecidableEq, Repr, Inhabited

namespace Prefix

/-- How many of an address's low bits the prefix leaves open. -/
def openBits (p : Prefix) : Nat := Addr.width p.addr.v6 - p.length

def contains (p : Prefix) (a : Addr) : Bool :=
  p.addr.v6 == a.v6 && p.addr.value >>> p.openBits == a.value >>> p.openBits

/-- `0.0.0.0/0` and `::/0`, which make a device an exit node. -/
def isExit (p : Prefix) : Bool := p.length == 0

/-- Two prefixes share an address exactly if one holds the other. -/
def overlaps (p q : Prefix) : Bool := p.contains q.addr || q.contains p.addr

def first (p : Prefix) : Nat := (p.addr.value >>> p.openBits) <<< p.openBits
def last (p : Prefix) : Nat := p.first + 2 ^ p.openBits - 1

end Prefix

def v4 (a b c d len : Nat) : Prefix :=
  ⟨⟨false, a <<< 24 + b <<< 16 + c <<< 8 + d⟩, len⟩

/-- An IPv6 prefix by its first three groups; the others are zero. -/
def v6 (a b c len : Nat) : Prefix :=
  ⟨⟨true, a <<< 112 + b <<< 96 + c <<< 80⟩, len⟩

/-- The addresses Tailscale gives devices. -/
def tailnetRanges : List Prefix := [v4 100 64 0 0 10, v6 0xfd7a 0x115c 0xa1e0 48]

/-- Taken out of them: ChromeOS uses these itself. -/
def chromeOS : Prefix := v4 100 115 92 0 23

def isTailnet (a : Addr) : Bool :=
  tailnetRanges.any (·.contains a) && !chromeOS.contains a

/-- Ranges that are not part of the internet. -/
def privateRanges : List Prefix :=
  [v4 10 0 0 0 8, v4 172 16 0 0 12, v4 192 168 0 0 16, v4 169 254 0 0 16,
   v4 100 64 0 0 10]

/-- `autogroup:internet`: public addresses. -/
def isInternet (a : Addr) : Bool :=
  if a.v6 then (v6 0x2000 0 0 3).contains a else !privateRanges.any (·.contains a)

end PolicySpec
