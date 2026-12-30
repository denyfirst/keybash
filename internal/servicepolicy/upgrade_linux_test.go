package servicepolicy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These run the real scripts/upgrade.sh with nothing changed but where its
// files lie: every fixed path is moved under a temporary folder, and small
// programs stand in for systemd, for Keybash's own programs and for what only
// root may do. The install lab runs it on a real systemd; here it can be cut
// off, or have a step fail, at every single step.

// upgradeStep counts each call of a stand-in that changes something, and can
// fail it or end everything there and then, as a machine that goes down does.
const upgradeStep = `next() { n=0; test ! -e "$R/steps" || read -r n < "$R/steps"; n=$((n + 1)); }
step() {
  test -n "${INSIDE-}" || return 0
  next; echo "$n" > "$R/steps"; echo "$n $*" >> "$R/log"
  test "$n" != "${CUT-}" || kill -KILL 0
  test "$n" != "${TERMINATE-}" || kill -TERM 0
  test "$n" != "${FAIL-}" || { echo "$1: No space left on device" >&2; return 1; }
}
`

// upgradeTools are the programs the script calls through a stand-in.
var upgradeTools = map[string]string{
	"id": `echo 0`, "uname": `echo Linux x86_64`, "chown": `step chown "$@"`, "journalctl": ``, "systemd-analyze": ``,
	"ss":    `if test -e "$R/active/keybash-gateway.service"; then echo LISTEN; fi`,
	"df":    `echo Avail; echo "${FREE-99999999}"`,
	"mv":    `step mv "$@" && exec /usr/bin/mv "$@"`,
	"rm":    `step rm "$@" && exec /usr/bin/rm "$@"`,
	"sync":  `step sync "$@"`,
	"chmod": `step chmod "$@" && exec /usr/bin/chmod "$@"`,
	// A copy that is cut off, or finds the disk full, leaves half of itself.
	"cp": `for last; do :; done; from=; for a; do case "$a" in -*) ;; *) test -n "$from" || from=$a ;; esac; done
to=$last; test ! -d "$to" || to=$to/${from##*/}
next; test ! -f "$from" || case "$n" in "${CUT-}" | "${FAIL-}") head -c "$(($(stat -c %s "$from") / 2))" "$from" > "$to" ;; esac
step cp "$@" && exec /usr/bin/cp "$@"`,
	"install": `for last; do from=${to-} to=$last; done
next; test ! -f "$from" || case "$n" in "${CUT-}" | "${FAIL-}") head -c "$(($(stat -c %s "$from") / 2))" "$from" > "$to" ;; esac
step install "$@" || exit 1
made=no mode=0755
while :; do case "$1" in -o | -g) shift 2 ;; -m) mode=$2; shift 2 ;; -d) made=yes; shift ;; *) break ;; esac; done
if test $made = yes; then exec mkdir -p -m "$mode" "$@"; else exec /usr/bin/install -m "$mode" "$@"; fi`,
	"setpriv": `while test "$1" != --; do shift; done; shift; exec "$@"`,
	// The unit of its own: its processes are a group of their own, and end
	// with it.
	"systemd-run": `case "$*" in *' --role=network') test -z "${UNHELD-}" || { echo 'IPAddressDeny= has no effect here'; exit 1; }; exit 0 ;; esac
while test "$1" != /bin/sh; do shift; done; shift; INSIDE=yes setsid --wait /bin/sh -c 'echo $$ > "$0"; exec "$@"' "$R/group" ${KEYBASH_SH-/bin/sh} "$@"; exit 0`,
	// A version runs only when all of it is there. A new one that runs writes
	// to the database.
	"systemctl": `case "$1" in
show) echo inactive; exit ;;
is-active) for unit; do :; done; test -e "$R/active/$unit"; exit ;;
esac
step systemctl "$@" || exit 1
verb=$1; shift
case $verb in
enable) for unit; do :; done; : > "$R/enabled/$unit" ;;
disable) /usr/bin/rm -f -- "$R/enabled/$1" ;;
stop) for unit; do /usr/bin/rm -f "$R/active/$unit"; done
  test -z "${AT_STOP-}" || eval "$AT_STOP" ;;
start)
  # Until it knows better: started before everything was back.
  : > "$R/half"
  versions=$(cat "$R"/etc/systemd/system/keybash*.service "$R"/etc/systemd/system/keybash.slice "$R"/etc/systemd/system/keybash*.socket "$R"/usr/local/libexec/keybash/* "$R"/usr/local/lib/keybash/rdp/proxy 2>&1 | grep -a '^# version ' | sort -u)
  test "$(ls "$R/usr/local/libexec/keybash" | wc -l)" = "$PROGRAMS" || { echo 'a program is missing' >&2; exit 1; }
  case "$versions" in
  '# version old') for old in "$R"/usr/local/lib/keybash/*.old "$R"/usr/local/libexec/*.old "$R"/etc/systemd/system/*.old; do test ! -e "$old" || exit 0; done ;;
  '# version new') echo 'written by new' >> "$R/var/lib/keybash/custody.db"; test -z "${AT_START-}" || eval "$AT_START" ;;
  '# version bad') echo 'written by bad' >> "$R/var/lib/keybash/custody.db"; test -z "${AT_START-}" || eval "$AT_START"; /usr/bin/rm "$R/half"; exit 0 ;;
  *) echo "a mixture: $versions" >&2; exit 1 ;;
  esac
  # The gateway takes the folders of the sockets it asks as it starts.
  gateway=
  for unit; do
    test -e "$R/etc/systemd/system/$unit" || { echo "no unit $unit" >&2; exit 5; }
    case "$gateway$unit" in keybash-gateway.service) gateway=first- ;; first-*.socket) echo "the gateway before $unit" >&2; exit 5 ;; esac
    : > "$R/active/$unit"
  done
  /usr/bin/rm "$R/half" ;;
esac`,
}

// upgradePlan stands in for keybash-service-plan: the same settings give the
// same units, and every version its own.
const upgradePlan = `for a; do case "$a" in --output=*) out=${a#*=} ;; esac; done
mkdir "$out"
pick() { for name; do for a in $all; do case "$a" in --$name=*) printf ' %s' "$a" ;; esac; done; done; }
all="$*"
unit() { { echo "# version $VERSION"; cat; } > "$out/$1"; }
unit keybash-gateway.service <<END
IPAddressDeny=0.0.0.0/0 ::/0
ExecStartPre=$R/usr/local/libexec/keybash/keybash-service-check --role=gateway$(pick gateway-uid gateway-gid worker-uid worker-gid worker-digest rdp-worker-digest rdp-runtime-digest cpu-percent memory-mib tasks)
ExecStart=$R/usr/local/libexec/keybash/keybash serve-ssh-lab --data=$R/var/lib/keybash --key-file=$R/etc/keybash/keys/instance.key$(pick listen) --tls-cert=$R/etc/keybash/tls/cert.pem$(pick target-networks)
END
for name in updates alerts; do
  printf '%s\n' 'IPAddressAllow=127.0.0.53/32 64:ff9b::/96' DynamicUser=yes | unit keybash-$name.service
  : | unit keybash-$name.socket
done
for name in keybash.slice keybash-ssh-manager.service keybash-rdp-manager.service; do pick cpu-percent worker-digest rdp-runtime-digest | unit $name; done
echo accounts > "$out/keybash.conf"
: | unit needrestart.conf
`

type upgradeLab struct {
	t      *testing.T
	root   string
	script string
	whole  map[string]string // each version's files, as "old/keybash"
	rdp    bool
}

// newUpgradeLab is a host with the old version installed and running, without
// the update checker and the alert sender, which an upgrade then adds.
func newUpgradeLab(t *testing.T) *upgradeLab {
	t.Helper()
	return newUpgradeHost(t, true)
}

// newUpgradeHost is one with remote desktops, or with SSH alone.
func newUpgradeHost(t *testing.T, rdp bool) *upgradeLab {
	t.Helper()
	for _, tool := range []string{"/usr/bin/setsid", "/usr/bin/install", "/bin/sh"} {
		if _, err := os.Stat(tool); err != nil {
			t.Skip(err)
		}
	}
	l := &upgradeLab{t: t, root: t.TempDir(), whole: map[string]string{}, rdp: rdp}
	raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "upgrade.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := regexp.MustCompile(`/(usr/local|etc|var|run|proc/1)/`).ReplaceAllString(string(raw), l.root+"/$1/")
	text = regexp.MustCompile(`(?m)^PATH=.*$`).ReplaceAllString(text, "PATH="+l.root+"/tools:/usr/bin:/bin")
	l.script = l.file("upgrade.sh", text, 0o600)
	for name, body := range upgradeTools {
		l.file("tools/"+name, fmt.Sprintf("#!/bin/sh\nR=%s PROGRAMS=%d\n%s%s\n", l.root, l.programs(), upgradeStep, body), 0o700)
	}
	for _, dir := range []string{"active", "enabled", "run", "var/backups", "etc/systemd/system", "etc/sysusers.d"} {
		if err := os.MkdirAll(l.path(dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	l.file("proc/1/comm", "systemd\n", 0o600)
	for _, name := range []string{"etc/keybash/targets.json", "etc/keybash/tls/cert.pem", "etc/keybash/tls/key.pem", "etc/keybash/keys/instance.key", "victim"} {
		l.file(name, name+"\n", 0o600)
	}
	l.file("var/lib/keybash/custody.db", "accounts and servers\n", 0o600)
	l.version("old", l.path("usr/local/libexec/keybash"), l.path("usr/local/lib/keybash/rdp"))
	digest := func(name string) string {
		out, err := exec.Command("sha256sum", l.path(name)).Output() // #nosec G204 -- the test's own files.
		if err != nil {
			t.Fatal(err)
		}
		return strings.Fields(string(out))[0]
	}
	settings := []string{"--gateway-uid=61001", "--gateway-gid=61001", "--worker-uid=61002", "--worker-gid=61002", "--cpu-percent=300", "--memory-mib=1024", "--tasks=512",
		"--worker-digest=" + digest("usr/local/libexec/keybash/keybash-ssh-worker"), "--listen=127.0.0.1:8443", "--target-networks=10.44.0.0/24", "--output=" + l.path("plan")}
	units := []string{"keybash.slice", "keybash-gateway.service", "keybash-ssh-manager.service"}
	if rdp {
		inventory, err := exec.Command(l.path("usr/local/libexec/keybash/keybash-rdp-inventory"), l.path("usr/local/lib/keybash/rdp")).Output() // #nosec G204 -- as above.
		if err != nil {
			t.Fatal(err)
		}
		settings = append(settings, "--rdp-worker-digest="+digest("usr/local/libexec/keybash/keybash-rdp-worker"), "--rdp-runtime-digest="+strings.TrimSpace(string(inventory)))
		units = append(units, "keybash-rdp-manager.service")
	}
	if out, err := exec.Command(l.path("usr/local/libexec/keybash/keybash-service-plan"), settings...).CombinedOutput(); err != nil { // #nosec G204 -- as above.
		t.Fatalf("%v: %s", err, out)
	}
	for _, unit := range units {
		l.whole["old/"+unit] = l.read("plan/" + unit)
		l.file("etc/systemd/system/"+unit, l.whole["old/"+unit], 0o600)
		l.file("active/"+unit, "", 0o600)
	}
	l.file("etc/sysusers.d/keybash.conf", l.read("plan/keybash.conf"), 0o600)
	return l
}

func (l *upgradeLab) path(name string) string { return filepath.Join(l.root, name) }

// programs is how many a version has here.
func (l *upgradeLab) programs() int {
	if l.rdp {
		return 8
	}
	return 5
}

func (l *upgradeLab) file(name, text string, mode os.FileMode) string {
	l.t.Helper()
	path := l.path(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		l.t.Fatal(err)
	}
	// A program started beside this would hold the file open for writing for a
	// moment, and Linux runs no file that is.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		l.t.Fatal(err)
	}
	return path
}

func (l *upgradeLab) read(name string) string {
	l.t.Helper()
	raw, err := os.ReadFile(l.path(name))
	if err != nil {
		l.t.Fatal(err)
	}
	return string(raw)
}

// version writes one version's programs and runtime. As a release unpacked
// under a strict umask does, the runtime opens to its owner alone.
func (l *upgradeLab) version(version, bin, runtime string) {
	l.t.Helper()
	rel := func(path string) string { r, _ := filepath.Rel(l.root, path); return r }
	head := "#!/bin/sh\n# version " + version + "\nVERSION=" + version + " R=" + l.root + " PATH=/usr/bin:/bin\n"
	for name, body := range map[string]string{
		"keybash":             "test \"$1\" != version || cat \"$R/says-$VERSION\" 2>/dev/null\ncase \"$1 $*\" in check-tls*--page-certificate=*) for a; do case \"$a\" in --page-certificate=*) cat \"${a#*=}\" > \"$R/page-certificate\" ;; esac; done ;; esac\n",
		"keybash-ssh-manager": "", "keybash-ssh-worker": "", "keybash-service-check": "", "keybash-rdp-manager": "", "keybash-rdp-worker": "",
		"keybash-service-plan": upgradePlan, "keybash-rdp-inventory": "cd \"$1\" && find . -type f -exec sha256sum {} + | sort | sha256sum | cut -d ' ' -f 1\n",
	} {
		if !l.rdp && strings.Contains(name, "-rdp-") {
			continue
		}
		l.whole[version+"/"+name] = head + body
		l.file(rel(filepath.Join(bin, name)), head+body, 0o700)
	}
	if !l.rdp {
		return
	}
	l.file(rel(filepath.Join(runtime, "proxy")), "# version "+version+"\n", 0o600)
	l.file(rel(filepath.Join(runtime, "run/keybash/name")), "name\n", 0o600)
}

func (l *upgradeLab) stage(version string) string {
	stage := l.path("stage-" + version)
	l.version(version, filepath.Join(stage, "bin"), filepath.Join(stage, "runtime"))
	return stage
}

// upgrade runs the script and says which steps it took.
func (l *upgradeLab) upgrade(stage string, env ...string) (status int, steps []string, said string) {
	l.t.Helper()
	return l.upgradeWith([]string{"--stage=" + stage}, env...)
}

func (l *upgradeLab) upgradeWith(options []string, env ...string) (status int, steps []string, said string) {
	l.t.Helper()
	_ = os.Remove(l.path("steps"))
	_ = os.Remove(l.path("log"))
	command := exec.Command("/bin/sh", append([]string{l.script}, options...)...) // #nosec G204 -- the script under test.
	command.Env = append([]string{"LC_ALL=C"}, env...)
	var out bytes.Buffer
	command.Stdout, command.Stderr = &out, &out
	// One that waits for ever, as on a pipe, is ended with all it started.
	end := time.AfterFunc(2*time.Minute, func() {
		raw, _ := os.ReadFile(l.path("group"))
		if group, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && group > 1 {
			_ = syscall.Kill(-group, syscall.SIGKILL)
		}
	})
	defer end.Stop()
	err := command.Run()
	if command.ProcessState == nil {
		l.t.Fatal(err)
	}
	if raw, err := os.ReadFile(l.path("log")); err == nil {
		steps = strings.Split(strings.TrimSpace(strings.ReplaceAll(string(raw), l.root, "")), "\n")
	}
	return command.ProcessState.ExitCode(), steps, strings.ReplaceAll(out.String(), l.root, "")
}

// beside is what stands beside the installed files under names that end so.
func (l *upgradeLab) beside(end string) (left []string) {
	for _, name := range []string{"usr/local/libexec/keybash", "usr/local/lib/keybash/rdp", "etc/systemd/system/keybash", "etc/needrestart/conf.d/keybash"} {
		found, _ := filepath.Glob(l.path(name) + end)
		left = append(left, found...)
	}
	return left
}

// runs says which version is installed, whole, and running.
func (l *upgradeLab) runs() (string, error) {
	if _, err := os.Stat(l.path("half")); err == nil {
		return "", errors.New("started before everything was back")
	}
	for _, end := range []string{"*.new", "*.old"} {
		if left := l.beside(end); left != nil {
			return "", fmt.Errorf("left behind: %v", left)
		}
	}
	if left, _ := filepath.Glob(l.path("var/backups/keybash/*.part")); left != nil {
		return "", fmt.Errorf("left behind: %v", left)
	}
	seen := map[string]bool{}
	files, _ := filepath.Glob(l.path("usr/local/libexec/keybash/*"))
	units, _ := filepath.Glob(l.path("etc/systemd/system/*"))
	if len(files) != l.programs() {
		return "", fmt.Errorf("%d programs", len(files))
	}
	// The old version had none, and it is part of the new one.
	kept, _ := filepath.Glob(l.path("etc/needrestart/conf.d/*"))
	names := slices.Concat(files, units, kept)
	if l.rdp {
		names = append(names, l.path("usr/local/lib/keybash/rdp/proxy"))
	}
	for _, name := range names {
		raw, err := os.ReadFile(name) // #nosec G304 -- the test's own files.
		if err != nil {
			return "", err
		}
		m := regexp.MustCompile(`(?m)^# version ([a-z]+)$`).FindSubmatch(raw)
		if m == nil {
			return "", fmt.Errorf("%s is of no version", name)
		}
		seen[string(m[1])] = true
		if want, known := l.whole[string(m[1])+"/"+filepath.Base(name)]; known && string(raw) != want {
			return "", fmt.Errorf("%s is not whole", name)
		}
	}
	if len(seen) != 1 {
		return "", fmt.Errorf("a mixture: %v", seen)
	}
	if _, err := os.Stat(l.path("active/keybash-gateway.service")); err != nil {
		return "", err
	}
	version := ""
	for v := range seen {
		version = v
	}
	// The two helpers' units, and their sockets enabled.
	want, added := 3, 0
	if l.rdp {
		want++
	}
	if version != "old" {
		added = 4
	}
	if len(units) != want+added || len(kept) != added/4 {
		return "", fmt.Errorf("%s with %d units, and %v for needrestart", version, len(units), kept)
	}
	if enabled, _ := filepath.Glob(l.path("enabled/*")); len(enabled) != added/2 {
		return "", fmt.Errorf("%s with %v enabled", version, enabled)
	}
	return version, nil
}

// keeps says whether every backup is the previous version, whole.
func (l *upgradeLab) keeps() error {
	backups, _ := filepath.Glob(l.path("var/backups/keybash/*"))
	return l.keepsIn(backups...)
}

func (l *upgradeLab) keepsIn(backups ...string) error {
	held := map[string]int{"bin": l.programs(), "units": 3}
	if l.rdp {
		held["units"], held["runtime"] = 4, 2
	}
	for _, backup := range backups {
		for dir, want := range held {
			entries, err := os.ReadDir(filepath.Join(backup, dir))
			if err != nil || len(entries) != want {
				return fmt.Errorf("%s/%s holds %d of %d: %v", backup, dir, len(entries), want, err)
			}
			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(backup, dir, entry.Name())) // #nosec G304 -- the test's own files.
				if want, known := l.whole["old/"+entry.Name()]; err != nil || !bytes.Contains(raw, []byte("# version old\n")) || known && string(raw) != want {
					return fmt.Errorf("%s/%s/%s is not the previous version's: %v", backup, dir, entry.Name(), err)
				}
			}
		}
		if raw, err := os.ReadFile(filepath.Join(backup, "custody.db")); err != nil || string(raw) != "accounts and servers\n" { // #nosec G304 -- as above.
			return fmt.Errorf("%s holds another database: %q %v", backup, raw, err)
		}
	}
	return nil
}

func TestUpgradeReplacesAndGoesBack(t *testing.T) {
	t.Parallel()
	for _, shell := range []string{"/bin/sh", "/bin/bash"} {
		l := newUpgradeLab(t)
		l.file("var/lib/keybash/certificate.pem", "from the page\n", 0o600)
		bad, good := l.stage("bad"), l.stage("new")
		status, _, said := l.upgrade(bad, "KEYBASH_SH="+shell)
		if version, err := l.runs(); status != 1 || version != "old" || !strings.Contains(said, "\nThe previous version is back and running. ") || !strings.Contains(said, "\nupgrade failed: the new version did not come up\n") {
			t.Fatalf("%s: a version that does not come up: status %d, runs %q %v: %s", shell, status, version, err, said)
		}
		if got := l.read("var/lib/keybash/custody.db"); got != "accounts and servers\n" {
			t.Fatalf("the database is not as it was: %q", got)
		}
		status, _, said = l.upgrade(good, "KEYBASH_SH="+shell)
		if version, err := l.runs(); status != 0 || version != "new" || !strings.Contains(said, "\nKeybash is upgraded and running.\n") {
			t.Fatalf("%s: status %d, runs %q %v: %s", shell, status, version, err, said)
		}
		if got := l.read("var/lib/keybash/custody.db"); got != "accounts and servers\nwritten by new\n" {
			t.Fatalf("the database: %q", got)
		}
		if l.read("page-certificate") != "from the page\n" {
			t.Fatal("the certificate from the page was not looked at")
		}
		// Whatever umask the release was unpacked under, the worker reads it.
		for name, mode := range map[string]os.FileMode{"": 0o755, "proxy": 0o644, "run/keybash": 0o755, "run/keybash/name": 0o644} {
			if info, err := os.Stat(l.path("usr/local/lib/keybash/rdp/" + name)); err != nil || info.Mode().Perm() != mode {
				t.Errorf("runtime/%s: %v %v", name, info.Mode(), err)
			}
		}
		if backups, _ := filepath.Glob(l.path("var/backups/keybash/*")); len(backups) != 2 || l.keeps() != nil {
			t.Errorf("backups: %v: %v", backups, l.keeps())
		}
	}
}

// Cut off at any step, by a machine that goes down, the same line run again
// ends with the new version, whole, and the database whole. Only between two
// renames would the machine have come up without Keybash. Where the new version
// was in its place, and may not run, the next upgrade names the folder that
// holds the one before it: its own backup is another. No copy that was not
// finished stays.
func TestUpgradeCutOffAnywhereIsFinishedByTheNext(t *testing.T) {
	t.Parallel()
	named := regexp.MustCompile(`the version before it is in (/var/backups/keybash/[0-9TZ]+) `)
	for _, c := range []struct {
		first string
		rdp   bool
	}{{"new", true}, {"bad", true}, {"new", false}} {
		// Each host has had an upgrade before, the one that is counted too: the
		// folder for the backups is then there, and no step makes it.
		host := func(t *testing.T) *upgradeLab {
			l := newUpgradeHost(t, c.rdp)
			l.file("var/backups/keybash/20250101T000000Z/bin/keybash", "# version older\n", 0o700)
			return l
		}
		l := host(t)
		_, steps, said := l.upgrade(l.stage(c.first))
		if len(steps) < 50 {
			t.Fatalf("%d steps: %s", len(steps), said)
		}
		from := 1
		if c.first == "bad" {
			// Up to there the two are the same.
			from += slices.IndexFunc(steps, func(step string) bool { return strings.Contains(step, " systemctl start ") })
		}
		for step := from; step <= len(steps); step++ {
			t.Run(fmt.Sprintf("%s/%v/%d", c.first, c.rdp, step), func(t *testing.T) {
				t.Parallel()
				l := host(t)
				stage, good := l.stage(c.first), l.stage("new")
				status, _, said := l.upgrade(stage, fmt.Sprintf("CUT=%d", step))
				if status != 1 || !strings.Contains(said, "it was cut off. Run the same line again") {
					t.Fatalf("status %d: %s", status, said)
				}
				inPlace := l.beside("*.old") != nil && l.beside("*.new") == nil
				status, then, said := l.upgrade(good)
				version, err := l.runs()
				if status != 0 || version != "new" || err != nil {
					t.Fatalf("cut off at %q: status %d, runs %q %v: %s\n%s", steps[step-1], status, version, err, said, strings.Join(then, "\n"))
				}
				if m := named.FindStringSubmatch(said); inPlace && (m == nil || l.keepsIn(l.path(m[1])) != nil) || m != nil && l.keepsIn(l.path(m[1])) != nil {
					t.Fatalf("cut off at %q, the version before is not said to be where it is: %s", steps[step-1], said)
				}
				if got := l.read("var/lib/keybash/custody.db"); !strings.HasPrefix(got, "accounts and servers\n") || !strings.HasSuffix(got, "\nwritten by new\n") {
					t.Fatalf("the database: %q", got)
				}
			})
		}
	}
}

// Whichever single step fails, as on a full disk, or finds the unit told to
// end, one version runs afterwards, whole, with its own database.
func TestUpgradeStepsThatFailLeaveOneVersionRunning(t *testing.T) {
	t.Parallel()
	l := newUpgradeLab(t)
	_, steps, _ := l.upgrade(l.stage("new"))
	steps = steps[:len(steps)-1] // The last tells the terminal how it ended.
	for _, how := range []string{"FAIL", "TERMINATE"} {
		for step := 1; step <= len(steps); step++ {
			t.Run(fmt.Sprintf("%s/%d", how, step), func(t *testing.T) {
				t.Parallel()
				l := newUpgradeLab(t)
				status, took, said := l.upgrade(l.stage("new"), fmt.Sprintf("%s=%d", how, step))
				if err := l.keeps(); err != nil {
					t.Fatalf("at %q: %v: %s", steps[step-1], err, said)
				}
				version, err := l.runs()
				if err != nil && status == 0 && strings.HasPrefix(err.Error(), "left behind") {
					// What was replaced could not be removed: the next one does it.
					status, took, said = l.upgrade(l.stage("new"))
					version, err = l.runs()
				}
				want, database := "old", "accounts and servers\n"
				if status == 0 {
					want, database = "new", "accounts and servers\nwritten by new\n"
				}
				got := l.read("var/lib/keybash/custody.db")
				if version != want || err != nil || !strings.HasPrefix(got, database) || want == "old" && got != database {
					t.Fatalf("at %q: status %d, runs %q %v, database %q: %s\n%s", steps[step-1], status, version, err, got, said, strings.Join(took, "\n"))
				}
			})
		}
	}
}

// A release goes on to a later one, or is installed again. An older one brings
// back every fault mended since, so it is refused until --back asks for it; a
// dry run comes before its release, and a build from source says no order.
func TestUpgradeGoesBackOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	release := func(v string) string { return "keybash " + v + " (commit " + strings.Repeat("a", 40) + ", 2026-12-30)" }
	dry := func(v string) string {
		return "keybash " + v + ", a dry run and not a release (commit " + strings.Repeat("a", 40) + ")"
	}
	source := "keybash built from source (commit " + strings.Repeat("a", 40) + ")"
	for _, c := range []struct {
		installed, staged string
		back              bool
	}{
		{release("v0.2.0"), release("v0.1.0"), true}, {release("v0.10.0"), release("v0.9.0"), true}, {release("v1.0.0"), release("v0.9.9"), true},
		{release("v0.1.10"), release("v0.1.9"), true}, {release("v0.2.0"), dry("v0.2.0-rc3"), true}, {dry("v0.2.0-rc10"), dry("v0.2.0-rc9"), true},
		{dry("v0.2.0-rc1"), release("v0.1.9"), true},
		{release("v0.1.0"), release("v0.2.0"), false}, {release("v0.9.0"), release("v0.10.0"), false}, {release("v0.1.0"), release("v0.1.0"), false},
		{dry("v0.2.0-rc3"), release("v0.2.0"), false}, {dry("v0.2.0-rc9"), dry("v0.2.0-rc10"), false}, {release("v0.1.0"), dry("v0.2.0-rc1"), false},
		{source, release("v0.1.0"), false}, {release("v0.2.0"), source, false}, {source, source, false}, {"", release("v0.1.0"), false}, {release("v0.2.0"), "", false},
	} {
		l := newUpgradeLab(t)
		stage := l.stage("new")
		l.file("says-old", c.installed+"\n", 0o600)
		l.file("says-new", c.staged+"\n", 0o600)
		if c.back {
			status, steps, said := l.upgrade(stage)
			version, err := l.runs()
			if status != 1 || version != "old" || err != nil || !strings.Contains(said, "\nupgrade refused: this stage is ") || !strings.Contains(said, " To go back all the same, add --back\n") {
				t.Errorf("%s to %s: status %d, runs %q %v: %s", c.installed, c.staged, status, version, err, said)
			}
			if slices.ContainsFunc(steps, func(step string) bool { return strings.Contains(step, "systemctl") }) {
				t.Errorf("refused, and yet: %q", steps)
			}
		}
		options := []string{"--stage=" + stage}
		if c.back {
			options = append(options, "--back")
		}
		if status, _, said := l.upgradeWith(options); status != 0 {
			t.Errorf("%s to %s with %q: status %d: %s", c.installed, c.staged, options, status, said)
		} else if version, err := l.runs(); version != "new" || err != nil {
			t.Errorf("%s to %s: runs %q %v", c.installed, c.staged, version, err)
		}
	}
}

// Where the kernel does not keep a service to its networks, nothing is stopped.
func TestUpgradeTriesTheNetworkBoundaryFirst(t *testing.T) {
	t.Parallel()
	l := newUpgradeLab(t)
	status, steps, said := l.upgrade(l.stage("new"), "UNHELD=yes")
	version, err := l.runs()
	if status != 1 || version != "old" || err != nil || !strings.Contains(said, "\nupgrade refused: no service on this host could be kept to its networks. IPAddressDeny= has no effect here\n") {
		t.Fatalf("status %d, runs %q %v: %s", status, version, err, said)
	}
	if slices.ContainsFunc(steps, func(step string) bool { return strings.Contains(step, "systemctl") }) {
		t.Fatalf("refused, and yet: %q", steps)
	}
}

// Told to end just when it has stopped the services, it starts them again.
func TestUpgradeToldToEndWhenItHasStopped(t *testing.T) {
	t.Parallel()
	l := newUpgradeLab(t)
	status, _, said := l.upgrade(l.stage("new"), "AT_STOP=kill -TERM 0")
	if version, err := l.runs(); status != 143 || version != "old" || err != nil || !strings.Contains(said, "\nThe previous version is back and running; nothing was replaced.\n") {
		t.Fatalf("status %d, runs %q %v: %s", status, version, err, said)
	}
}

// The same while it goes back from a version that does not come up. Told to
// end, it still goes back. A step that fails may keep it from that; then it
// says so, starts nothing on a database that is not the previous one, and the
// next upgrade heals it, as it clears away what a failed step left.
func TestUpgradeGoingBackIsFinished(t *testing.T) {
	t.Parallel()
	l := newUpgradeLab(t)
	_, steps, _ := l.upgrade(l.stage("bad"))
	steps = steps[:len(steps)-1] // As above.
	from := 1 + slices.IndexFunc(steps, func(step string) bool { return strings.Contains(step, " systemctl start ") })
	for _, how := range []string{"FAIL", "TERMINATE"} {
		for step := from; step <= len(steps); step++ {
			t.Run(fmt.Sprintf("%s/%d", how, step), func(t *testing.T) {
				t.Parallel()
				l := newUpgradeLab(t)
				status, took, said := l.upgrade(l.stage("bad"), fmt.Sprintf("%s=%d", how, step))
				version, err := l.runs()
				if status == 0 {
					t.Fatalf("at %q: a version that does not come up stays: %s", steps[step-1], said)
				}
				back := strings.Contains(said, "\nThe previous version is back and running. ")
				ours := l.read("var/lib/keybash/custody.db") == "accounts and servers\n"
				if back && ours && version == "old" && err == nil {
					return
				}
				if _, err := os.Stat(l.path("half")); err == nil {
					t.Fatalf("at %q: started before everything was back: %s", steps[step-1], said)
				}
				_, stopped := os.Stat(l.path("active/keybash-gateway.service"))
				if how == "TERMINATE" || back != (stopped == nil) || back && !ours || !back && !strings.Contains(said, "could not be put back") {
					t.Fatalf("at %q: status %d, runs %q %v (stopped: %v): %s\n%s", steps[step-1], status, version, err, stopped, said, strings.Join(took, "\n"))
				}
				status, took, said = l.upgrade(l.stage("new"))
				if version, err := l.runs(); status != 0 || version != "new" || err != nil {
					t.Fatalf("after %q: status %d, runs %q %v: %s\n%s", steps[step-1], status, version, err, said, strings.Join(took, "\n"))
				}
			})
		}
	}
}

// After one that was cut off in the middle, an upgrade that is refused still
// leaves the previous version running.
func TestUpgradeRefusedStartsWhatACutOffOneStopped(t *testing.T) {
	t.Parallel()
	l := newUpgradeLab(t)
	stage := l.stage("new")
	_, steps, _ := l.upgrade(stage)
	at := 1 + slices.IndexFunc(steps, func(step string) bool { return strings.HasSuffix(step, " /etc/systemd/system/keybash-gateway.service") })
	l = newUpgradeLab(t)
	if status, _, said := l.upgrade(l.stage("new"), fmt.Sprintf("CUT=%d", at)); status != 1 || !strings.Contains(said, "it was cut off") {
		t.Fatalf("status %d: %s", status, said)
	}
	if _, err := os.Stat(l.path("etc/systemd/system/keybash-gateway.service")); err == nil {
		t.Fatalf("not cut off between two renames: %s", steps[at-1])
	}
	status, _, said := l.upgrade(l.path("nowhere"))
	if version, err := l.runs(); status != 1 || version != "old" || err != nil || !strings.Contains(said, "\nupgrade refused: stage has no bin directory\n") {
		t.Fatalf("status %d, runs %q %v: %s", status, version, err, said)
	}
}

// The programs' folder is replaced whole, so what somebody else put there
// stops an upgrade and stays.
func TestUpgradeRefusesAFolderThatHoldsMore(t *testing.T) {
	t.Parallel()
	l := newUpgradeLab(t)
	l.file("usr/local/libexec/keybash/.notes", "mine\n", 0o600)
	status, _, said := l.upgrade(l.stage("new"))
	if status != 1 || !strings.Contains(said, "/usr/local/libexec/keybash/.notes is not Keybash's") || l.read("usr/local/libexec/keybash/.notes") != "mine\n" {
		t.Fatalf("status %d: %s", status, said)
	}
}

// Without room to go back, nothing stops and nothing is replaced.
func TestUpgradeWithoutRoomStopsNothing(t *testing.T) {
	t.Parallel()
	l := newUpgradeLab(t)
	status, steps, said := l.upgrade(l.stage("new"), "FREE=32767")
	version, err := l.runs()
	if status != 1 || version != "old" || err != nil || !strings.Contains(said, "leave no room to go back") || !strings.Contains(said, "\nNothing was replaced; the running version is unchanged.\n") {
		t.Fatalf("status %d, runs %q %v: %s", status, version, err, said)
	}
	if log := strings.Join(steps, "\n"); strings.Contains(log, "systemctl stop") || strings.Contains(log, "keybash.old") {
		t.Fatalf("something was stopped:\n%s", log)
	}
	if left, _ := filepath.Glob(l.path("var/backups/keybash/*")); left != nil {
		t.Fatalf("left behind: %v", left)
	}
}

// Whatever a gateway that somebody has taken over leaves in its own folder,
// root writes to no other file, and waits for nothing.
func TestUpgradeFollowsNoNameInTheGatewaysFolder(t *testing.T) {
	t.Parallel()
	const folder = `cd "$R/var/lib/keybash"; `
	for name, c := range map[string]struct{ env, says string }{
		"the database is a link when it stops":        {`AT_STOP=` + folder + `test -e kept || { mv custody.db kept; ln -s ../../../victim custody.db; }`, "custody.db is not a plain file"},
		"a pipe when it stops":                        {`AT_STOP=` + folder + `test -e kept || { mv custody.db kept; mkfifo custody.db; }`, "custody.db is not a plain file"},
		"links while the new version runs":            {`AT_START=` + folder + `rm -f custody.db; ln -s ../../../victim custody.db; ln -s ../../../victim custody.db.back`, "The previous version is back and running"},
		"a pipe where the database would be put back": {`AT_START=` + folder + `mkfifo custody.db.back`, "The previous version is back and running"},
		"a folder there":                              {`AT_START=` + folder + `mkdir -p custody.db.back/x`, "The previous version is back and running"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newUpgradeLab(t)
			status, _, said := l.upgrade(l.stage("bad"), c.env)
			if status != 1 || !strings.Contains(said, c.says) {
				t.Fatalf("status %d: %s", status, said)
			}
			if l.read("victim") != "victim\n" {
				t.Fatalf("another file was written: %q", l.read("victim"))
			}
			if strings.HasPrefix(c.env, "AT_START") {
				info, err := os.Lstat(l.path("var/lib/keybash/custody.db"))
				if err != nil || !info.Mode().IsRegular() || l.read("var/lib/keybash/custody.db") != "accounts and servers\n" {
					t.Fatalf("the database did not come back: %v %v", info, err)
				}
			}
		})
	}
}

// A disk that is full when the database is to be put back: what was written of
// it is removed, since it holds the room that is asked for.
func TestUpgradeLeavesNoHalfDatabase(t *testing.T) {
	t.Parallel()
	l := newUpgradeLab(t)
	status, _, said := l.upgrade(l.stage("bad"), `AT_START=printf '%s\n' '#!/bin/sh' 'test $# != 0 || { head -c 5; echo "No space left on device" >&2; exit 1; }' 'exec /usr/bin/cat "$@"' > "$R/tools/cat"; /usr/bin/chmod 700 "$R/tools/cat"`)
	if status != 1 || !strings.Contains(said, "No space left on device") || !strings.Contains(said, "the database could not be put back, so Keybash is stopped") {
		t.Fatalf("status %d: %s", status, said)
	}
	if left, _ := filepath.Glob(l.path("var/lib/keybash/*")); !slices.Equal(left, []string{l.path("var/lib/keybash/custody.db")}) {
		t.Fatalf("left behind: %v", left)
	}
}

// What stands where the page's certificate does is read as the gateway, up to
// a size: a pipe there is no certificate, and holds nothing up.
func TestUpgradeReadsNoPipeAsACertificate(t *testing.T) {
	t.Parallel()
	l := newUpgradeLab(t)
	if out, err := exec.Command("mkfifo", l.path("var/lib/keybash/certificate.pem")).CombinedOutput(); err != nil { // #nosec G204 -- the test's own files.
		t.Fatalf("%v: %s", err, out)
	}
	status, _, said := l.upgrade(l.stage("new"))
	if version, err := l.runs(); status != 0 || version != "new" || err != nil {
		t.Fatalf("status %d, runs %q %v: %s", status, version, err, said)
	}
	if _, err := os.Stat(l.path("page-certificate")); err == nil {
		t.Fatal("the pipe was given to the check")
	}
}

// An install whose terminal has gone while it asked for the recovery code still
// removes its folder in /run: it cannot give the terminal its echo back.
func TestAnInstallWithoutItsTerminalLeavesNoFolder(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	finish := regexp.MustCompile(`(?ms)^finish\(\) \{\n.*?^\}\n`).FindString(string(raw))
	if !strings.Contains(finish, "stty") {
		t.Fatalf("install.sh gives the terminal back elsewhere: %q", finish)
	}
	for _, shell := range []string{"/bin/sh", "/bin/bash"} {
		work := filepath.Join(t.TempDir(), "work")
		if err := os.MkdirAll(filepath.Join(work, "plan"), 0o700); err != nil {
			t.Fatal(err)
		}
		command := exec.Command(shell, "-c", "set -eu\nstty() { return 1; }\nchanged=no echoes=saved work=$1\n"+finish+"trap finish EXIT\nexit 129\n", "sh", work) // #nosec G204 -- the script under test.
		out, _ := command.CombinedOutput()
		if _, err := os.Stat(work); command.ProcessState == nil || command.ProcessState.ExitCode() != 129 || err == nil {
			t.Errorf("%s: %v, %v: %s", shell, command.ProcessState, err, out)
		}
	}
}

// Every name an upgrade may leave beside an installed file, uninstall.sh
// removes, and every unit the upgrade moves is one of the plan's.
func TestUninstallRemovesWhatACutOffUpgradeLeft(t *testing.T) {
	uninstall, err := os.ReadFile(filepath.Join("..", "..", "scripts", "uninstall.sh"))
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(uninstall))
	for _, want := range []string{"/usr/local/libexec/keybash.new", "/usr/local/libexec/keybash.old", "/usr/local/lib/keybash", `"/etc/systemd/system/${unit}.new"`, `"/etc/systemd/system/${unit}.old"`} {
		if !slices.Contains(fields, want) {
			t.Errorf("uninstall.sh does not remove %s", want)
		}
	}
}
