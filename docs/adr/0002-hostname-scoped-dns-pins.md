# ADR 0002: Bind names to independently approved destination pins

Date: 2026-10-13. Status: accepted for the protocol lab library boundary.
Changed on 2026-12-29: no name is looked up any more, only the pins are dialed
(below). The rest stands.

## Problem

A hostname must not authorize whatever address it currently resolves to.
Even validating against the installation-wide target list would let a rebinding
name connect to another registered server. Passing the validated name to a
second dialer would allow DNS to change between checking and dialing.

## Decision

Keep the existing immutable IP/port policy. Add an immutable `NamedTarget`
holding a canonical logical hostname, port, and a copied set of at most sixteen
independently approved IP pins. Construction checks every pin against the
installation policy, including metadata and deployment control exclusions.

**Since 2026-12-29 nothing is resolved.** The lookup approved nothing: every
address it could give had to be a pin already. What it did was keep the
gateway in need of a name server, and a name asked of one can carry data out of
a gateway somebody took over (ADR 0005). Now the pins are dialed as they are, in
the order they were given, each as a literal through the existing guard, within
the same five seconds together. One that does not answer leaves its part of
that time to the next; one the policy refuses ends the attempt. What answers
still has to prove the server's pinned identity, so a wrong address connects
nobody. The name stays for that identity and for people. What follows is how it
was until then.

Resolve once per attempt using `net.Resolver.LookupNetIP`, `PreferGo` and
`StrictErrors`, with a rooted name and a five-second resolution/dial budget.
Check every returned address against both the policy and this target's pins.
Reject the whole answer if any address is unapproved, malformed, protected or
the answer exceeds sixteen addresses. Canonicalize IPv4-mapped IPv6 before
pin matching. Hand the first accepted literal endpoint to the existing guard;
never hand the name to a second TCP resolver. Do not retry another address.

Retain `Hostname()` for protocol identity verification. A pinned address does
not replace SSH host-key or RDP certificate verification. Late TCP success
after observed cancellation is closed before returning a connection.

Only Go's already pinned standard library is adopted here; no new runtime
dependency, credential input, network listener or persistent trust store.
ASCII DNS labels and explicit IDNA A-labels are supported. Unicode conversion,
address selection/fallback and automatic pin updates remain separate decisions.

## Consequences and limits

Legitimate address changes require an explicit approved configuration update.
A multi-address name with one unapproved address is refused even if another
address would be usable. The eventual UI must make this decision understandable
without teaching users to disable verification. Pins are trusted configuration,
not an authorization system; callers cannot obtain policy or pin selection from
an unchecked user request. The gateway owns policy revocation.

The resolver is installation infrastructure, not an isolated network worker.
One API lookup can involve A/AAAA queries, caching, hosts files, or CNAMEs;
the claim is one logical lookup and no hostname re-resolution by the TCP dial.
Timeout handling relies on the standard resolver honoring context. Established
connections outlive the setup context; the gateway ends them with the session.

guacd, which did not use this Go connection, was not kept (ADR 0008). Keybash's
RDP proxy gets a connection this guard made.

## Evidence and references

Success/refusal/abuse tests and hostname fuzzing are listed in
`../SECURITY-INVARIANTS.md`; mutation and self-review evidence is in
`../VERIFICATION.md`. Tests inject synthetic resolver/dial functions and
`net.Pipe`; they do not query external DNS or dial external servers.

Implementation uses the documented [Go resolver API](https://pkg.go.dev/net#Resolver.LookupNetIP)
and [DialContext](https://pkg.go.dev/net#Dialer.DialContext). The source of the
pinned Go 1.26.9 toolchain is inspected locally for rooted name handling;
no assumption of a single DNS wire packet or DNSSEC verification is made.
