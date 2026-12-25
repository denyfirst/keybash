# 0029 — A gate you name says who asks

Date: 2026-12-24. Status: accepted and built. It ends what ADR 0028 left open
for people who reach Keybash through one shared address. The maintainer asked
for the safest choice in each case (7 December), and that Keybash stay whole
without any gate, and work with any (24 December).

## Context

Keybash needs nothing in front of it. It ends TLS itself, and people reach it
on their own network, over a VPN or through a tunnel. Then every connection
shows whose it is, and nothing here concerns them.

Some put a reverse proxy or a gate in front, for port 443, for one way into
several services, or because a VPN's gate works so. It opens its own
connections, so everybody behind it has one address in Keybash's eyes:

- one device can use up the sign-ins of all, and a new browser then waits
  (ADR 0028 helps only browsers used before);
- one device can hold all of that address's 64 connections, and nobody there
  opens a page;
- Activity shows the gate's address for everyone, and so cannot say from where
  something was done.

Proxies have a common way to say whose request it is, `X-Forwarded-For`. But it
is a header: whoever sends a request can write one.

## Decision

**The administrator names one gate, by its address, at install:** `--gate`,
beside `--allow-from`, which must admit it. It is root's word like the rest of
the listener, kept in the gateway's unit, carried over by an upgrade, and on no
page. Without it, nothing changes: the header is never read.

**Only that gate is believed.** On a connection from exactly that address, the
client is the one address in `X-Forwarded-For`. On any other connection the
header is not read, whatever it says. No other header is ever read for this.

**The gate must say it, and exactly.** One header with one ordinary address, no
port, no list. Anything else from the gate's address is refused with 403:

- a list holds what the device wrote before what the gate wrote, and which is
  which depends on the proxy. A proxy that adds to the header still works for
  everyone who sends none, as browsers do; whoever writes one is refused;
- a gate that says nothing leaves nobody to count or to record. It is set up
  wrongly, or the request did not come through it as a web request at all.
  Both should show at once, not in Activity a year later.

**From there on that address is the person's**, for every limit and every
entry: sign-ins, codes, waiting passkey challenges, open sessions, Activity.
The networks in `--allow-from` still apply to the connection, so to the gate;
whom the gate lets in is the gate's to decide.

**The gate holds more connections, and each person as many as before.** 768 of
the 1024 may be the gate's, which leaves 256 for people who come directly. The
gateway counts the requests each person behind the gate has open, terminals,
desktops and Files among them, and refuses the 65th with 503.

**Every session is made with the address it began from.** The function that
makes one now takes it, so none can forget. Sessions that began with the first
account, an invite, a password reset or new recovery codes had none, and what
was done in them stood in Activity without an address, gate or no gate.

## Consequences

- **Everything from the gate's address has to come through the gate's proxy.**
  Where a device can also reach Keybash from that address some other way, such
  as plain forwarding behind the same address, it can write the header itself:
  a false address in Activity, and a new count of sign-ins for each invented
  one. The count for a name, 30 a minute over all addresses, and the second
  factor hold even then. So a named gate and such a way do not go together. An
  honest browser on that way is refused, which shows the mistake.
- The gate already sees everything, since it ends the browser's TLS. Naming it
  gives it one thing more: its word on addresses is not checked.
- One gate can be named. A second one, or a gate with several addresses, stays
  a shared address as before.
- Changing the gate later means installing again, as for the other listener
  settings.

## Rejected alternatives

- **Believing the header from every admitted network:** then anyone on the
  office network chooses their own address.
- **Taking the last address of a list:** right for a proxy that adds, wrong for
  one that passes a list on, and Keybash cannot see which it has.
- **Counting a request without the header as the gate's own:** a wrong setting
  would work, quietly, with one address for all again.
- **The PROXY protocol,** which says it once for each connection, before TLS:
  a proxy that shares its connections between people cannot use it, and Keybash
  would read bytes before TLS.
- **A secret or a client certificate between the gate and Keybash:** it would
  tell the gate from a device on the same address, but the common proxies and
  their users would need one more secret to make, keep and renew. It can come
  later beside the address, if someone needs both ways at once.
- **A setting on a page:** who may say who somebody is belongs with the network
  settings root holds.
