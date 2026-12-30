# SSH worker process boundary

16 October 2026. This slice moves the SSH protocol engine into a static Linux/
amd64 worker. It is a privileged **laboratory manager**, not a root web gateway,
installer, production service or authorization for real credentials. The
custody-only CLI stays unchanged. A later source slice adds an authenticated
manager for an unprivileged gateway: see `SSH-MANAGER-LAB.md`. An installed
Keybash runs the worker through that manager (`INSTALL.md`); an independent
candidate audit remains required. Porch and Rootwell are untouched.

## Admission and custody

`identity.NewRemoteLab` retains MFA, ownership, ready-session trust changes, approval binding,
one-use capabilities, quotas and active revocation. After bounded OpenSSH import
validation it builds one session credential: an `sshkey.Key` (Ed25519, ECDSA
P-256/384/521, or RSA 2048–8192 bits signing only with SHA-2) or an
`sshkey.Password`. This redacted, copied material is closed after setup. The
worker accepts only these two kinds: there is no SSH agent or reusable signing
RPC/oracle.

The process worker receives that one credential (a PKCS#8 key of at most 8 KiB,
or a password of at most 4096 bytes) in a version 3 start frame through a
bounded private startup pipe, after its sandbox hello. The start frame also
names the session's kind: a terminal, or Files with what it may do (ADR 0011).
A Files worker asks the server for the `sftp` subsystem instead of a PTY and a
shell, and refuses every terminal frame; a terminal worker refuses every file
frame. It receives no DB path,
instance key, login password, MFA seed, passphrase or other vault records. The
gateway has already parsed/decrypted an encrypted imported key within its two-slot
budget. Startup bytes are never logged, written to a key file, placed in
URLs/arguments/environment, or sent to browser storage. The worker's first act,
before it reads anything, is to point its standard error at `/dev/null`, so
nothing it writes gets out, not even the last words of a crash. What Bubblewrap
and setpriv say before that, when the sandbox does not start, goes to the
manager's journal as one quoted line of at most 512 of their bytes, and names
neither the person nor the server: the manager is told neither.
Best-effort clearing reduces lifetime; guaranteed RAM erasure is not claimed.
A compromised active worker can use its own session key/output; this is not
zero knowledge or protection from a fully compromised host administrator.

## Exact transport and server identity

The manager checks the approved worker's SHA256, ELF architecture/static linking,
root ownership, non-writable file/ancestor permissions and no symlink path.
Root-owned sticky temporary parents are accepted for the CI fixture. The opened
image descriptor is mounted, reducing path replacement exposure. System bwrap,
setpriv and the fixed runtime library paths must also be root controlled.
The image digest is trusted operator configuration, never browser approval.

Only then does `NamedTarget.DialContext` dial the target's own approved
addresses, each a literal through the installation policy, and take the first
that answers. The manager hands that already-connected TCP descriptor to
the child. The child cannot select a new host, IP, URL, port or broker address.
It performs the existing SSH exchange on **that same connection**, using its
copied Ed25519 host pin, supported algorithms and its credential-after-
verification gate (no signature or password before the pin matched). There is
no TLS/SSH preflight-then-redial authority or TOFU fallback. Ready means host
verification, authentication with the one configured credential (key or
password) and remote PTY/shell admission succeeded; a successful sandbox hello
alone is not readiness. A host key other than the pin ends setup with its own
empty frame (17), before any credential is offered: the gateway tells the
terminal or Files page `identity-changed`, and the session's record ends with
that word, apart from a server that could not be reached. A worker that never
says its sandbox hello was given nothing yet, so the fault is Keybash's own:
the page and the record say `not-started`, and only a start that ran out of
time after a server that was slow to answer stays `unreachable` (ADR 0031).

## Linux boundary

The fixed bwrap invocation creates private mount/network/PID/IPC/UTS namespaces,
an empty network namespace and a read-only root. It mounts only the approved
worker, setpriv, three required runtime libraries, proc and minimal dev. No home,
DB/control path, Docker socket, general /usr tree or host shell is mounted.
Trusted setpriv drops to the worker identity root chose, 65534 when none is given
as in this lab, clears supplementary groups,
every capability set and enables no-new-privileges **before Go worker startup**.
This avoids doing per-thread privilege changes in a running Go process.

A small amd64 cBPF filter is loaded by bwrap before exec and inherited by every
worker thread. It checks the syscall architecture, refuses x32, new sockets/
connect/listen/accept, process forks and non-thread clones, namespace/mount,
ptrace/process-memory, keyring, BPF/perf, io_uring setup and handle-based opens.
Both protocol workers also deny a shared kernel surface (`sandboxfilter`):
userfaultfd, pidfd/process-memory helpers, the new mount API, handle lookups,
chroot, io_uring entry, module/kexec loading and administrative time, swap,
reboot, quota and port-I/O calls. Tests evaluate the generated program
instruction by instruction. Go runtime thread creation remains available.
Initial setpriv/worker exec must remain available; this is a deny policy, not
a complete syscall allowlist.
The worker checks a different network namespace, fixed hostname, reduced UID/
groups/capabilities, no-new-privileges, absent host paths and a behavioral EPERM
socket probe before reading credentials. Unsupported sandbox conditions refuse.

Core/file output is limited to zero; descriptors to 64, CPU to an hour of
processor time for a session (once 60 seconds, which ended a terminal that
printed a log within the hour) and process/thread RLIMIT_NPROC to 1024 for that real UID, which desktops share
(the slice's TasksMax is the tighter bound). Runtime GOMAXPROCS=2 and
GOMEMLIMIT=64MiB are hints, not a hard process-memory ceiling. The installed units
add aggregate cgroup limits and an identity of the worker's own
(`LINUX-SERVICE-LAB.md`); the shared UID 65534 is for this laboratory only.

## IPC and lifetime

Binary frames carry a one-byte type and a four-byte length checked before
allocation. Startup is at most 12 KiB, terminal input 32 KiB, resize eight
bytes, and output chunks 8192 bytes. Only one startup is accepted; input and
resize cannot change connection parameters. Two output queues per stream are
bounded to two chunks each. There is no lifetime output total: bounded frames,
pipes and queues backpressure the SSH channel window, the browser relay keeps
at most 32 frames unacknowledged, and session lifetime/revocation end the child.
The child has no listener or child-selected second connection. The separate
manager's authenticated Unix control listener is described in `SSH-MANAGER-LAB.md`.

Setup is bounded to ten seconds; the child bounds initial startup to five. A
Files worker says it is ready only once the server has said its SFTP version,
which it waits ten seconds for (ADR 0011).
Close/owner cancellation closes private pipes, kills the managed sandbox
and waits at most two seconds for reaping. bwrap's parent-death/PID boundary
also owns descendants, and what a bwrap ended too early leaves, its starter ends
(`SSH-MANAGER-LAB.md`). Normal worker EOF drains already received output;
explicit cancellation refuses even buffered output. Remote background processes
are not guaranteed killed by closing SSH. Kernel uninterruptible tasks are not
given an absolute kill-time guarantee.

## Evidence and next work

Portable tests cover frame success/refusal/malformed/oversize, actual SSH pin/
key/PTY/input/resize/cancellation, repeated startup rejection, buffered output
revocation and clean EOF drain. `sshkey` tests cover key copying, inconsistent
public halves, redaction and closed-key refusal. `FuzzSSHWorkerFrames` is a
required two-million-execution target.

`scripts/ssh-process-lab.sh` builds a static child and separate race-enabled
test manager in disposable paths, then runs actual sandbox authentication,
changed-pin-before-auth refusal and its own word (the launcher or the manager
dropping it, or the launcher naming every failure so, must each fail),
none-auth refusal, image/digest refusal,
forty sessions ended at different moments of their start with nothing left of any
(without being handed what Bubblewrap leaves, ending it or taking it off the
kernel's list, each must fail),
revocation and the owned MFA/vault/browser/logout flow. Synthetic loopback dial
substitution stays in `_test.go`; the runtime adapter has no loopback flag.
CI must pass this gate as well as all prior native RDP/browser/fuzz gates.

Source references reviewed for the launcher: [Bubblewrap options](https://github.com/containers/bubblewrap/blob/main/bwrap.xml)
and [descriptor/exec lifecycle](https://github.com/containers/bubblewrap/blob/main/bubblewrap.c).
Host packages are trusted operator dependencies, not bundled signed release
artifacts. These tests and maintainer self-review are not independent audit.
