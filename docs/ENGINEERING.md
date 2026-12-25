# Keybash engineering workflow

Keybash follows the Denyfirst signed development workflow read from Porch's
`CONTRIBUTING.md` and `docs/releasing.md`, and Rootwell's `docs/ENGINEERING.md`.
These are read-only references, not shared worktrees or runtime dependencies.
The rules for every change are in [`CONTRIBUTING.md`](../CONTRIBUTING.md); this
page is how they are carried out.

## Development

1. Start from current `main`, create a purpose-specific branch, and verify it.
2. Understand the trust boundary before implementing a behavior.
3. Cover success, refusal, malformed input, and relevant abuse behavior.
4. Sabotage security behavior in both directions; confirm the intended tests
   fail, restore the source, and rerun the affected gates.
5. Inspect status and the index. Stage paths by name; never `git add -A`.
6. Run the appropriate local gates, create a signed commit explaining why,
   and verify its signature against `.github/commit-signers`.
7. Open a PR and wait for every required check. A separate adversarial
   maintainer self-review records evidence and limitations. It is not an
   independent audit. Resolve findings and actual required approvals.
8. Merge with a merge commit only; never squash, rebase, auto-merge, `--admin`,
   or a ruleset bypass. Merge the commit whose checks you read, by its full
   hash (`gh pr merge N --merge --match-head-commit HASH`), and read back that
   it is merged. Do not change old signed commits to fix failures.
9. Read how CI ended on `main` after the merge, and before the next change. A
   red run there is found out and fixed first: a green pull request says nothing
   of it.

The repository started private. The maintainer then authorized making this
repository public so GitHub Free can enforce branch protection. This permits
publishing this reviewed source repository, not publishing a production
artifact, signing a release, or deploying a service.

## Signing and initial trust

Commits and tags use the existing Denyfirst SSH signing identity; release
manifests use the existing, separate release identity. Only public keys are
stored in `.github/commit-signers` and `.allowed_signers`. No private key or
signing secret enters CI. GitHub authentication is a third, separate purpose.

A new repository needs a trust root before a PR can trust its base. The sole
bootstrap commit on `main` contains the public trust lists, ignore/line-ending
rules, and a minimal README. It is signed and locally verified. All subsequent
work uses topic branches and PRs. This is not an exception for feature work.

PR signature verification reads the signer list from the base commit and does
not execute PR code. A PR cannot add a key and trust that same key to authorize
itself. Key rotation requires authorization by an already trusted key.

## Gates

The initial implementation pins the Go toolchain in `go.mod`. Formatting,
module cleanliness, vet, shuffled tests, build, Linux race tests, staticcheck,
gosec, govulncheck, actionlint, and invariant citations are CI gates. Linux,
macOS, and Windows compilation is checked; this does not promise a Windows or
macOS deployment package. The first deployment target remains Linux.

"Build and test", the name `main` requires, waits for the jobs that run at the
same time: the services and desktops on a real systemd, the tests with the
browser tests and builds, the release build with its checks, the same on
Windows, and the fuzz targets. It passes only when each of them did. `TestEveryJobOfCICanStopAMerge` refuses a job that neither `main`
nor this one waits for, `TestEveryLabTestIsRunBySomething` a test behind a lab's
build tag that nothing runs, and `TestEveryFuzzTargetRunsInCI` a fuzz target
that `scripts/fuzz.sh` does not find.

`main` requires CodeQL too. GitHub runs it by itself, as the repository's code
scanning, and no workflow file here names it. Now and then it does not start on
a pull request: it then shows as expected, never as failed. An empty signed
commit starts it.

A test that fails now and then fails for a reason. Find it; do not run the job
again until it is green. The service labs meet the real Telegram, with a token it
never issued. Like the gateway, they ask again when no answer comes.

The edition guard (`scripts/edition-guard.py`, ADR 0020) is a CI gate too: no
`*_business.go` file, `business/` directory or `business` build constraint
may land in this repository.

Local PowerShell entry point: `./scripts/check.ps1`. CI tool versions are
listed in `.github/workflows/ci.yml`; local analysis uses those versions.
Diagnostic and mutation outputs belong outside the tracked repository.

No third-party GitHub actions run in the initial workflow. Private checkout
uses the job's short-lived, read-only GitHub token without persisting it in
Git config. Untrusted PR code receives no signing or production secrets.

## Dependencies

The target guard uses the Go standard library. SSH adopts the pinned dependency
reviewed in `DEPENDENCIES.md`. The browser lab also adopts the reviewed local
xterm and WebSocket packages, with PTY tooling confined to tests. Desktops run
IronRDP (pinned commit plus the patches in `ironrdp/`) in the browser and
Keybash's RDP proxy on the server; `DEPENDENCIES.md` records their review and
`NATIVE-RDP-LAB.md` the native lab. The native success/refusal/mutation gate
is required on every CI run. The password
identity lab uses the reviewed Argon2id package from the existing pinned crypto
module. Durable custody adopts the reviewed bbolt/OTP modules and standard Go
envelope encryption; see `DEPENDENCIES.md` and `CUSTODY-LAB.md`. The
credential-free RDP experiments add no dependency; their TLS probe cannot
authorize another connection or stand in for native worker isolation.
Each adoption needs a review of maintenance, license, transitive dependencies,
vulnerabilities, parser limits, and update policy. Runtime assets will be
bundled and locally served; external CDN and telemetry are not required.

## Releases

The procedure is `docs/RELEASING.md`, and only the maintainer runs it. A signed
tag is checked, a separate CI builder makes the archives and their list, the
maintainer rebuilds both, and the release key signs on their own computer.
Signing never skips a failed comparison. Release tags cannot be deleted or
moved, and no path publishes a release unsigned.

Before first public release of credential custody or remote access, obtain
independent security review of an exact candidate commit and resolve material
findings. CI and maintainer self-review do not establish independent audit.
The product's actual feature and security claims must match the tested build.

## Repository protection

Require PR checks on `main`, signed commits, and merge commits only. Making the
repository public was explicitly authorized after GitHub rejected protection
on the private Free-plan repository. Verify the actual protection response;
do not report required checks as enforced until the server confirms them.
