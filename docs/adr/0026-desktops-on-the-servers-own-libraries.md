# 0026 — Desktops run on the server's own libraries

Date: 2026-12-20. Status: accepted and built.

## Context

Every desktop runs Keybash's RDP proxy in a Bubblewrap sandbox whose root is
the RDP runtime. Until now that runtime carried copies of the build machine's
`setpriv`, C library (with its loader and `libm`), `libgcc` and `libcap-ng`.
An SSH session's sandbox never did: it binds the server's own `setpriv`,
loader, C library and `libcap-ng`, read-only.

The copies had two costs:

- **Old libraries.** A security fix in Ubuntu's C library reached desktops only
  with the next Keybash release and upgrade, although the server had installed
  it. On the day this was written, Ubuntu already offered a newer C library and
  a newer `libgcc` than the runtime built the day before.
- **Licences.** They are GPL and LGPL. A release that carries them must offer
  their texts and exact source: four packages, about 127 MB, for every release.

## Decision

The RDP runtime carries one program, the proxy. The RDP manager binds six of
the server's own files over empty places in it, read-only, as SSH does:
`setpriv`, the loader, `libc`, `libm`, `libgcc_s` and `libcap-ng`
(`systemFiles` in `internal/rdplab/runtime_linux_amd64.go`).

- **The list is fixed in the program.** Nothing a page, the gateway or a
  setting says can add to it. The rest of the server stays invisible.
- **Each file is checked before each desktop,** and Bubblewrap with them: a
  regular file, owned by root, that nobody else can change, in directories only
  root can change, after following Ubuntu's own links. Otherwise no desktop
  starts.
- **The runtime's inventory** still binds the proxy and every other file, and
  requires an empty place for each of the six. Nothing is ever created in the
  runtime when a desktop starts.
- **The build refuses** a proxy that needs a library without a place, and a
  release whose runtime holds any file besides the proxy and the empty places.
- **The installer refuses** a server without one of the libraries, before it
  changes anything. All of them are part of every Ubuntu 24.04.

## What changes for security

The inventory's digest no longer covers the libraries. It protected them only
from someone who can write to root's directories, and that person can already
replace the manager, Bubblewrap or the kernel. The boundary that matters is
the same as before: the proxy has no network of its own, no other file of the
server, no capability and its own account.

In return the libraries are never older than the server's. A desktop that is
already open keeps the files it started with; the next one gets the new ones.

## Alternatives

- **Ship the source.** It meets the licences and keeps the old libraries.
- **Link the proxy statically.** With musl it would use a slower allocator,
  and desktops must not get slower. With the C library of Ubuntu, the LGPL asks
  for a way to link it again.
- **Bind all of the server's `/usr`.** It would show the proxy far more than
  it needs.

## Limits

- The proxy is built against Ubuntu 24.04's C library. It is tried there and on
  Debian 13 and 12 (`INSTALL.md`, "Evidence").
- A future `setpriv` that needs another library would stop desktops and SSH
  sessions until Keybash adds it. It fails closed, and since ADR 0031 the page,
  Activity and an alert say that it is Keybash's own fault.
