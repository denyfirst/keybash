"""CI failure-only overlays for PUBLIC-ONLY preflight. Never acceptance evidence.

Original sources/binaries remain intact. No native select/connect or credential
is sent by the selected diagnostic test. Overlays print only fixed preparation
refusal numbers and bwrap/setpriv/proxy public-only setup diagnostics.
"""
import json
from pathlib import Path
import sys

prefix = Path(sys.argv[1])
if not str(prefix).startswith("/tmp/keybash-native.") or prefix.name != "prefix" or not prefix.is_dir():
    raise SystemExit("diagnostic prefix refused")
repo = Path.cwd()
stage = prefix.parent / "preflight-diagnostics"
stage.mkdir()
changes = {}
for name in ("worker_linux_amd64.go", "manager_native_linux_test.go"):
    path = repo / "internal/rdplab" / name
    text = path.read_text()
    if name == "worker_linux_amd64.go":
        text = text.replace('"context"', '"context"\n"fmt"', 1)
        anchor = "proxy.Stdin, proxy.Stdout, proxy.Stderr = os.Stdin, os.Stdout, io.Discard"
        if text.count(anchor) != 1:
            raise SystemExit("diagnostic worker anchor changed")
        text = text.replace(anchor, "proxy.Stdin, proxy.Stdout, proxy.Stderr = os.Stdin, os.Stdout, os.Stderr")
        start = text.index("func RunNativeWorker(")
        end = text.index("\nfunc relayRDP", start)
        function = text[start:end]
        count = 0
        while "return errNative" in function:
            count += 1
            function = function.replace("return errNative", f'fmt.Fprintln(os.Stderr,"KB_PUBLIC_PREPARATION_{count}"); return diagnosticError', 1)
        function = function.replace("diagnosticError", "errNative")
        text = text[:start] + function + text[end:]
    else:
        text = text.replace('"bin/keybash-rdp-worker"', '"bin/debug-worker"')
    output = stage / name
    output.write_text(text)
    changes[str(path)] = str(output)
# Bubblewrap's words go straight to this run's own.
starter = repo / "internal/workerstart/sandbox_linux.go"
text = starter.read_text()
anchor = "cmd.Stdin, cmd.Stdout, cmd.Stderr = input, output, saying"
if text.count(anchor) != 1:
    raise SystemExit("diagnostic sandbox anchor changed")
(stage / "sandbox_linux.go").write_text(text.replace(anchor, "cmd.Stdin, cmd.Stdout, cmd.Stderr = input, output, os.Stderr"))
changes[str(starter)] = str(stage / "sandbox_linux.go")
# The diagnostic worker keeps its standard error, which every other gives up.
quiet = stage / "quiet_linux.go"
quiet.write_text("package workerstart\n\nfunc Quiet() error { return nil }\n")
changes[str(repo / "internal/workerstart/quiet_linux.go")] = str(quiet)
(stage / "overlay.json").write_text(json.dumps({"Replace": changes}))
