# LAN ingress

By default every `serve-*` command listens on a loopback address and admits
loopback clients only; reaching it from another machine needs an SSH tunnel.
An operator can instead expose it on a LAN or VPN address, for the networks
they name. The operator's steps are in `INSTALL.md` (the `--listen`, `--allow-from`,
`--server-name`, `--browser-port` and `--gate` options) and `TEST-SETUP.md`
("From the local network").

```sh
keybash serve-remote-lab ... \
  --listen 192.168.1.10:8443 --allow-from 192.168.1.0/24,10.8.0.0/16 \
  --server-name keybash.lan --tls-cert lan.pem --tls-key lan-key.pem
```

## What is checked

- **The listener** is one specific global-unicast address and a nonzero port.
  All-interface (`0.0.0.0`, `::`), link-local, multicast, mapped and zoned
  addresses are refused, and so is a loopback address combined with
  `--allow-from` or `--server-name`.
- **`--allow-from`** is required for a non-loopback listener: 1 to 16
  networks, written canonically (host bits zero), none of them with loopback
  or the unspecified address in it (so never `0.0.0.0/0` or `::/0`), none
  repeated.
- **The origin** browsers use is `https://` plus `--server-name` (or the
  listener's address) and the port, written as a browser writes it: port 443
  is left out, since no browser sends it. So each address has one text
  (`ingress.OriginHost`), and `https://keybash.lan:443` is refused as any
  other text is. A name must be canonical lowercase LDH
  labels; it may not be `localhost` or under `.localhost`, and its last label
  may not be all digits (`10.1` would be an IPv4 address to a browser). An
  address origin must be global unicast and written canonically.
- **`--browser-port`** is the port people open, when a gate in front of
  Keybash takes another than `--listen`. It needs `--allow-from`, and it
  changes the origin alone: what Keybash listens on, and whom it admits, stay
  as they were. Without it, people open the listener's own port.
- **`--gate`** is the address of a gate that says itself who each request is
  from (below, "A gate that says who asks"). One address, written canonically,
  inside `--allow-from`. Without it, no request is believed about that.
- **The TLS certificate** must cover the origin's name or address and be one
  browsers take; otherwise the command refuses to serve and says why. One that
  has ended, or is not valid yet, is served all the same, for browsers to judge
  (ADR 0037).

The address must be one this host has when Keybash is installed. Later it may
come after the gateway: a machine that is up before its network, as after a
power cut, starts the gateway all the same, and it answers once the address is
there (ADR 0038).

## What is enforced

- **Before TLS.** The listener closes any connection from outside the listed
  networks before reading a byte. It admits at most 64 connections at once
  per source and 1024 in total; beyond that, it closes new connections. A
  source is an IPv4 address or an IPv6 /64. A named gate may hold 768, and then
  each person behind it has at most 64 requests open at once. A listener on
  loopback admits this machine alone, and 1024 connections in total.
- **No body in pieces.** A request whose body comes in pieces
  (`Transfer-Encoding: chunked`) is answered 411 and its connection closed. No
  browser sends one to Keybash; a gate and a server that see its end in
  different places could take one person's request for another's. A gate that
  passes requests on so has to send their length instead, as gates do unless
  they are told otherwise.
- **Every request.** The lab checks the client address against the same
  networks and the `Host` header against the exact origin, so a different name
  for the same address (DNS rebinding) is refused. The existing TLS 1.3,
  Origin, CSRF, `__Host-` cookie, page key (ADR 0032) and Fetch-metadata checks
  are unchanged. Every response carries
  `Strict-Transport-Security: max-age=31536000` (browsers ignore it for an
  address origin).
- **Password guessing.** Sign-in attempts from one source are limited to 30
  per minute across all the names it tries, and to five per minute for any
  one name. A name is also limited to 30 per minute across all sources. One
  source therefore cannot keep a person from signing in from another, and
  many sources together still guess slowly; behind the password, every
  session also needs the second factor. An attempt that is refused is counted
  nowhere and derives nothing. A loopback lab has one shared
  source and keeps five attempts per name per minute. Wrong invite and reset
  codes have a count of their own, 30 a minute from one source; a right one
  waits for nobody.
- **Code guessing** (ADR 0033). Whoever has the password still needs the phone.
  From the fifth wrong code in a row each next one waits twice as long, up to a
  day, from whatever address it comes. A browser the person signed in with
  before does not wait for somebody else's wrong codes, and a recovery code
  never waits.
- **A browser you signed in with counts on its own** (ADR 0028). For 30 days
  after a complete sign-in, that browser has its own five attempts a minute for
  that person, and spends neither the source's nor the name's. So nobody at the
  same address, nobody trying their name, and no number of other names and
  addresses keeps them out of it.

## Behind a gate

Keybash needs nothing in front of it. Where people reach it on their own
network, through a tunnel, or over a VPN that passes their addresses on, leave
all of this out. It is for those who put something there: a reverse proxy, a
VPN server that hides its clients, or the host's own firewall.

People can open `https://keybash.lan`, with no port, although the gateway has
none of root's rights and so cannot listen on 443 itself. Something in front
takes port 443 and passes the connection to Keybash's own port: a gate such as
a VPN server, or the host's own firewall.

```sh
--listen=192.168.1.10:8443 --allow-from=10.8.0.1/32 \
  --server-name=keybash.lan --browser-port=443
```

- `--allow-from` names the addresses Keybash sees. A gate that opens its own
  connections to Keybash is one address, as above. One that only forwards
  packets leaves people's own addresses, and then those networks are named.
- **Keybash still ends TLS itself.** A gate that opens HTTPS connections of its
  own must check Keybash's certificate, and pass `Host`, `Origin` and
  WebSockets on unchanged.
- **Everyone behind one address is one source.** A gate that opens its own
  connections, and a VPN that hides its clients behind its address
  (masquerading, NAT), give Keybash one address for everybody. They share the
  limits above. One device there can use up the 30 sign-in attempts a minute;
  people still sign in on browsers they used in the last 30 days, but a new
  browser waits. It can also use up the 64 connections, and then nobody there
  opens a page. Activity shows that one address for all of them. Where you can,
  let the VPN pass people's own addresses on, or name a gate that says them.
- **A gate that forgets a connection tells nobody.** Both sides notice it by
  themselves within a minute (`docs/OWNED-REMOTE-LAB.md`). The beat also keeps
  an open session from looking idle to a gate that drops quiet connections, as
  long as it allows them more than five seconds.

### A gate that says who asks

A reverse proxy can tell Keybash whose request it brings (ADR 0029). Name it by
the address it reaches Keybash from:

```sh
--listen=192.168.1.10:8443 --allow-from=10.8.0.1/32 \
  --server-name=keybash.lan --browser-port=443 --gate=10.8.0.1
```

Everyone behind it then has limits of their own, and Activity shows their own
address. It works with any proxy that does this:

- **It writes the device's address into `X-Forwarded-For`,** one address without
  a port, in place of whatever the device sent. Keybash refuses the gate's
  request with 403 when the header is missing, holds a list or comes twice. No
  other header is read for this.
- **Nothing else reaches Keybash from the gate's address.** Where devices also
  get there by plain forwarding or masquerading behind that same address, they
  can write the header themselves, and so appear in Activity as anyone. Leave
  such a way out, or do not name the gate. A browser on such a way gets 403.

From every other address the header is not read, so people who come directly,
beside the gate, are counted by their own connection as before.

## Limits

- This is LAN and VPN ingress, not public Internet exposure. The listed networks
  are the boundary; there is no DDoS protection, geo or reputation filtering,
  and the limits assume a bounded set of clients.
- The client address is the connection's own, except behind the one gate that
  `--gate` names. From anyone else `X-Forwarded-For` is never read.
- Clients inside a listed network can still reach the login page. Pre-auth
  attack surface is the same as on loopback, with the per-source limit added.
- The certificate and its renewal are the operator's (a private CA or their
  own). Keybash takes a renewed one from its files without a restart, and says
  in good time when nobody renewed it (`INSTALL.md`, "Keybash's own
  certificate").
- The terminal's protocol lab (`terminalweb`) remains loopback-only; only the
  identity gateway is exposed.

## Evidence

`TestParseSourcesIsExactAndBounded`, `TestAllowedAndSourceUnits`,
`TestListenerAdmitsOnlyListedSourcesWithinLimits`, `TestWrapRefusesBadLimits`,
`TestOriginsAreExactForLoopbackAndExposedLabs`, `TestAnOriginHasOneText`,
`TestPort443IsExpectedAsBrowsersSendIt`,
`TestExposedLabAdmitsOnlyListedNetworks`, `TestExposedLoginCountsPerSource`,
`TestAKnownBrowserIsNotLockedOutByOthers`, `TestCodesCountApartFromSignIns`,
`TestForwardedIsExactlyOneAddress`, `TestTheNamedGateIsOneAdmittedAddress`,
`TestTheNamedGateHoldsMoreConnections`, `TestPeopleBehindAGateHaveTheirOwnRoom`,
`TestOnlyTheNamedGateSaysWhoAsks`, `TestANamedGateIsOneOfTheNetworks`,
`TestPeopleBehindTheNamedGateCountApart`, `TestOnePersonCannotFillTheNamedGate`,
`TestKeybashBehindAnOrdinaryGate`,
`TestExposureNeedsNetworksAndASpecificAddress`,
`TestTheGatewayStartsOnlyWithACertificateForItsAddress`,
`TestTheGatewayListensBeforeItsAddressIsThere`,
`TestTheGatewayAnswersOnceItsAddressIsThere` and
`TestExposedListenerAdmitsOnlyItsNetworks`, `TestAListenerOnLoopbackIsBoundedToo`,
`TestABodyInPiecesIsRefused`. `TestBrowserPasskeys` and
`TestBrowserFilesPage` open `https://keybash.test`, with no port, in a real
browser, and `scripts/install-lab.sh` installs behind a gate and upgrades it.
