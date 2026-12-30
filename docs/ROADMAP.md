# Keybash roadmap

Stages are evidence gates, not delivery dates. `STATUS.md` says what exists
today, and `PRODUCT-PLAN.md` what each stage has to prove. As of 28 December
2026:

1. **Foundation: done.** An independent, signed repository, public with the
   maintainer's authorization, with enforced branch protection; the threat plan,
   the engineering workflow, and an address guard that refuses by default.
2. **Protocol lab: done.** SSH and RDP were first proved in labs, with synthetic
   credentials and servers (`PROTOCOL-LAB.md`, `SSH-PROCESS-LAB.md`,
   `NATIVE-RDP-LAB.md`). The last two still run in CI.
3. **Identity and custody: done.** Accounts, MFA and passkeys, sealed keys and
   passwords, server accounts, backups and restore (`CUSTODY-LAB.md`,
   `BACKUP-RESTORE.md`). Rotating the instance key is not built, and KB-05, an
   older database put back unnoticed, is not decided (`STATUS.md`).
4. **Workspace: done.** Terminals, desktops and files in the browser, folders and
   search, access on request, the Activity record and alerts.
5. **Self-host packaging: done, but for measured sizes.** The installer, the
   upgrader and the uninstaller, separate service identities, checked cgroup
   limits and an egress the kernel enforces (`INSTALL.md`,
   `LINUX-SERVICE-LAB.md`). How large a server should be is not measured yet.
6. **Candidate and release: open.** What is left:
   - an independent audit of the exact candidate, with its findings resolved;
   - real Linux and Windows servers with Chrome, Edge, Firefox and Safari, their
     keyboards and clipboards;
   - load, long sessions and poor connections, and server sizes from them;
   - one more dry run of the release procedure, then the first signed release
     (`RELEASING.md`).

After the first release: the Red Hat family of Linux systems. A jump host and
backups that leave the server by themselves are later decisions. Accounts of a
Windows domain are still to be tried on a server joined to one.
The desktop's codec shown on its page, and a guide to H.264 and 60 frames a second
on Windows, are the last step of ADR 0008. We do not copy application code from
Porch or Rootwell to accelerate any of this.

## Record: desktop picture and staying current (11 to 20 November 2026)

This part is a record of how the desktop came to run IronRDP. Nothing in it is
still to do, and guacd and FreeRDP are gone.

Measured on the test VM with two VM-only instrumented builds (never
committed) on a real Windows Server 2025 desktop:

- Before PR 70: 9 to 20 frames a second in motion; the gateway's reader was
  busy about 55% of the time, mostly writing PNGs again; the browser answered
  each frame in 8 to 21 ms.
- With PR 70's parallel rebuild: still 11 to 20 frames a second, but the
  gateway now mostly waits on guacd, the VM is about 80% idle and guacd uses
  about 45% of one core. The remaining limits are Windows' legacy bitmap path
  (`disable-gfx`) and a half-resolution picture on high-DPI screens: at 200%
  scale the browser stretches the desktop twice, so text is less sharp than
  in Hyper-V's own console.

State of the art: the RDP Graphics Pipeline (MS-RDPEGFX) with H.264 (AVC420,
AVC444) decoded in the browser on the GPU through WebCodecs. guacamole-server
1.6.0, the latest release, decodes the pipeline into pictures; offering H.264
is an open upstream pull request (apache/guacamole-server#733). Third-party
projects pass H.264 to WebCodecs (rustguac, guac-extra), FreeRDP merged a
WebCodecs H.264 decoder for its WebAssembly build, and IronRDP (Rust,
memory-safe) merged client graphics-pipeline support with AVC420 in 2026.

In order:

1. **FreeRDP 3.32.2 to 3.33.1.** 3.33.0 and 3.33.1 carry 24 security
   advisories. Among those that reach Keybash's client: an out-of-bounds write
   in client GDI OpaqueRect clipping (high), a use-after-free in the brush
   cache drawing orders, and heap corruption in the Progressive codec (high,
   graphics pipeline). This comes before anything turns the pipeline on.
   Done in PR 72: the archive's checksum and release signature were verified
   before pinning, and the native CI lab built and passed with it.
2. **Toolchain:** Go 1.27, golang.org/x/sys 0.50, the Node 24 LTS patch,
   Playwright 1.65 and pnpm 12 (its lockfile checked in CI).
   Done in PR 73, with Node 26 instead: it became the active LTS line in
   October. pnpm 12's native binary is pinned by hash and run without npm.
3. **Staying current:** Dependabot for Go modules, the web lockfile and GitHub
   Actions; a weekly workflow that compares the pinned native sources and
   tools (FreeRDP, guacamole-server, Go, Node, pnpm) with their upstream
   releases and opens an issue when one is behind; govulncheck nightly, not
   only on pull requests. Security releases are adopted within days.
   Done in PR 74 without Dependabot, whose unsigned commits cannot pass the
   signature gate: one weekly check covers Go, modules, native sources, Node,
   pnpm, browser packages and analysis tools (`STAYING-CURRENT.md`).
   ADR 0027 (20 December) adds the Rust programs, time limits and an end to
   every exception.
4. **A sharp desktop on high-DPI screens:** the page asks for the screen's
   device pixels and the matching remote DPI, within raised size bounds that
   keep their tests and budgets.
   Done in PR 76: Windows' scales 100 to 200%, bounds and budgets times the
   area at most (`BROWSER-RDP-LAB.md`, Scaled screens).
5. **Graphics pipeline experiment** (after 1): RemoteFX Progressive on the
   test VM, measured with the same instrumented build.
6. **ADR 0007 (to propose): H.264 to the browser through WebCodecs.** The
   default keeps today's rule that the browser never parses bytes made by the
   remote server: guacd and FreeRDP decode the stream inside the sandbox, and
   Keybash's own encoder writes the stream the browser decodes, with lossless
   pictures kept for still text. A strictly validated passthrough of Windows'
   own H.264 is the faster alternative to measure against it. Keybash is
   AGPL-3.0 since 13 November, which admits OpenH264 (BSD-2-Clause), FFmpeg
   (LGPL) and x264 (GPL-2.0-or-later); the fastest and best encoder is chosen
   by measurement, since an encoder reads only Keybash's own pixels.
7. **Watch:** IronRDP as a memory-safe replacement for FreeRDP once its client
   graphics pipeline is ready for production.
8. **ADR 0008, accepted 17 November: D.** The desktop runs in the browser as
   IronRDP in WebAssembly, drawn on the GPU with H.264 through WebCodecs, behind
   Keybash's credential-injecting proxy. This replaces 6's default and 7's
   watch. The order of work is in the ADR, starting with a Smooth/Sharp
   picture choice for scaled screens.
   - 18 November: the proxy (step 2) is done. The page (step 3,
     `BROWSER-RDP-PAGE.md`) replaces guacd and FreeRDP outright, since Keybash
     has no users yet; they leave once the page passes the maintainer's test.
   - 20 November: done. The IronRDP page passed the maintainer's test on the
     Windows VM and is the only desktop page; guacd, FreeRDP and everything
     only they used have left (`BROWSER-RDP-PAGE.md`, 3e1 to 3e3). The native
     end-to-end test on the test peer (3e4) followed in PR 99, and the code
     only earlier labs used (the RDP probe and broker, the in-process SSH
     worker) was removed the same day. Of ADR 0008's step 5 remain the codec
     shown on the page and a guide for H.264 and 60 frames a second.

The QOI-style picture draft (ADR 0006) is set aside: the gateway is no longer
the bottleneck.
