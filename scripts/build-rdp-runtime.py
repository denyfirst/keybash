"""Build the RDP runtime: the read-only root every desktop's sandbox runs in.

It holds one program, Keybash's RDP proxy (scripts/build-rdp-proxy.sh), and
empty places for what the RDP manager binds over them: the worker, the trust
files, and the server's own setpriv and libraries (systemFiles in
internal/rdplab/runtime_linux_amd64.go). No file of the build machine's
operating system is copied, so a release carries none.

Run on the disposable Ubuntu builder only. Does not install/start any service.
"""
import argparse
from pathlib import Path
import re
import shutil
import subprocess

# The server's own files, where the sandbox sees them.
SYSTEM = (
    "setpriv",
    "lib64/ld-linux-x86-64.so.2",
    "lib/x86_64-linux-gnu/libc.so.6",
    "lib/x86_64-linux-gnu/libm.so.6",
    "lib/x86_64-linux-gnu/libgcc_s.so.1",
    "lib/x86_64-linux-gnu/libcap-ng.so.0",
)

parser = argparse.ArgumentParser()
parser.add_argument("--proxy", type=Path, required=True)
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
output = args.output
if not output.is_absolute() or output.exists() or output != output.resolve():
    raise SystemExit("runtime stage must be a new absolute directory")

# Every library the proxy asks for must have a place, or no desktop would open.
proxy = args.proxy.resolve(strict=True)
dynamic = subprocess.run(["/usr/bin/readelf", "--dynamic", "--wide", str(proxy)], capture_output=True, text=True, check=True).stdout
needed = set(re.findall(r"\(NEEDED\)\s+Shared library: \[([^]]+)\]", dynamic))
unplaced = needed - {Path(name).name for name in SYSTEM}
if not needed:
    raise SystemExit("the proxy names no library; that is not the program build-rdp-proxy.sh makes")
if unplaced:
    raise SystemExit(f"the proxy needs libraries the sandbox does not bind: {sorted(unplaced)}")

output.mkdir(mode=0o755)
target = output / "opt/keybash-rdp/bin/keybash-rdp-proxy"
target.parent.mkdir(parents=True)
shutil.copyfile(proxy, target)
target.chmod(0o755)

# Mountpoints exist before the root filesystem is bound read-only. Namespace
# setup must never create host files in the approved runtime at launch time.
for name in ("proc", "dev", "tmp", "run/keybash"):
    (output / name).mkdir(parents=True, exist_ok=True)
for name in ("worker", "run/keybash/approved.pem", "run/keybash/name", *SYSTEM):
    (output / name).parent.mkdir(parents=True, exist_ok=True)
    (output / name).write_bytes(b"mountpoint\n")
    (output / name).chmod(0o644)
for directory in output.rglob("*"):
    if directory.is_dir():
        directory.chmod(0o755)
print("RDP runtime staged; no service installed.")
