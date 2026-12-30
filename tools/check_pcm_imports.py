"""Reject host-only ABI imports in the freestanding Alpine PCM and CTL module."""
import re
import subprocess
import sys

module = sys.argv[1]
dynamic = subprocess.check_output(["readelf", "-dW", module], text=True)
needed = re.findall(r"\(NEEDED\).*?\[([^]]+)\]", dynamic)
if needed != ["libasound.so.2"]:
    raise SystemExit(f"Unexpected PCM dependencies {needed}")
imports = subprocess.check_output(["nm", "-Du", "--format=posix", module], text=True)
posix = set("""__errno_location calloc close eventfd free ioctl memcpy memset open
    pthread_create pthread_join pthread_mutex_destroy pthread_mutex_init
    pthread_mutex_lock pthread_mutex_unlock read usleep write""".split())
for line in imports.splitlines():
    symbol = line.split()[0]
    if symbol not in posix and not re.fullmatch(r"snd_\w+(@ALSA_[0-9.]+)?", symbol):
        raise SystemExit(f"Unsupported PCM import {symbol}")
print("[PASS] PCM/CTL imports compatible with musl and ALSA, no glibc dependency")
