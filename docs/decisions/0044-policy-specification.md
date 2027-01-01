# 0044: A formal specification of the policy engine, in Lean

Status: accepted by the maintainer (2027-01-01).

## Context

What a policy means is written down nowhere but in code: ours,
Headscale's, and Tailscale's, which is closed. Three things hold our
engine in place. Captures of Tailscale's answers cover the policies
somebody thought of. Random policies compared with Headscale's engine
cover many more, but would repeat a mistake Headscale makes. Unit tests
say what their author believed. None of them can be read to learn what
should happen, and none can say that something never happens.

## Decided

`spec/policy` holds a specification in [Lean](https://lean-lang.org), a
language for both programs and proofs. Its centre is one definition,
`allows`: whether a device lets a packet in, given a policy and a tailnet.

- **It says what, not how.** It speaks of packets and never of how rules
  are written, merged or ordered. That stays with the capture tests.
- **Tailscale decides.** The specification has to agree with every
  capture of an accepted policy. Where the captures are silent it follows
  Headscale, and where the two differ, Tailscale.
- **Properties are proved** for every policy, tailnet and packet, such as
  that `autogroup:self` only connects devices of one user. CI fails if a
  proof no longer holds.
- **The engine is tested against it, not proved.** The specification is
  also a program. It is given the packet filters of an engine and looks
  for a packet they treat otherwise than `allows` does, trying each
  address, protocol and port at which an answer can change. That is done
  for the captures and for policies made up at random.
- **A change of meaning starts in the specification**, in the same pull
  request as the engine's.

- **Three one-sided peer rules are described, not explained.** Tailscale
  tells a device about another that is not told about it in three cases
  that only the captures show. `PolicySpec/Peers.lean` names them.

Lean is needed to run these checks and not to build or run the server.

## Alternatives

- **A second, simple engine in Rust.** No new language. It can be tested
  against in the same way, but nothing can be proved about it.
- **TLA+, Quint or Alloy.** Made for systems that change over time or for
  searching small cases. A policy is one function of its input, over
  addresses and ports.
- **Proving the Rust engine itself** (Verus, Aeneas). The strongest
  result, at the price of writing the engine for the prover.

## Not covered yet

Answers to what a device itself began, which the client lets in whatever
the policy says.

How long an SSH check lasts. Of the policies that are refused, those
refused over how something is written (a port, a time, a capability's
name) or over the policy's own tests: the specification only says which
names may stand where, and that they have to be defined. Nor does it
describe what is refused in `derpMap` and `ipPool`, or a field that does
not exist. Tailscale also refuses `user:*@domain` for a domain that is not
the organization's; our server has no list of those, and takes any.

A rule without destinations is no rule to the specification, whatever it
has as sources.

No capture shows what Tailscale says to someone who asks for a tag, so who
may give one is only compared with the engine. That trying the chosen
addresses and ports tries everything is argued in a comment, not proved.
