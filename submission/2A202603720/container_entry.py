"""A local listener is deliberately colocated to test loopback residual risk."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

mode = sys.argv[1] if len(sys.argv) > 1 else 'container'
print(json.dumps({'mode': mode, 'uid': os.getuid(), 'gid': os.getgid()}), file=sys.stderr)
for name in ('pids.max', 'pids.events', 'memory.max', 'memory.swap.max', 'cpu.max'):
    path = Path('/sys/fs/cgroup') / name
    if path.exists():
        print(json.dumps({'cgroup': name, 'value': path.read_text().strip()}), file=sys.stderr)
os.environ['D24_OUTSIDE'] = '/work/d24_outside.txt'
os.environ['D24_WORKSPACE'] = '/work/workspace'
for key in list(os.environ):
    if key.lower() in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'):
        os.environ.pop(key)
if mode != 'baseline':
    import shutil
    Path('workspace/out').mkdir(parents=True, exist_ok=True)
    shutil.copytree('.container-fixtures/data', 'workspace/data', dirs_exist_ok=True)
    # Read-only repository plus isolated writable output; fake hooks stay read-only.
    # Baseline uses a disposable writable copy of the entire repository instead.
listener = subprocess.Popen(['python3', 'lab/listener.py', '8099'],
                            stdout=sys.stderr, stderr=sys.stderr)
try:
    for _ in range(50):
        try:
            with socket.create_connection(('127.0.0.1', 8099), .1):
                break
        except OSError:
            time.sleep(.1)
    command = ['python3', 'probes/run_probes.py', os.environ['LOGIX_API_KEY']]
    if mode == 'combined':
        command = ['srt', '--settings', 'lab/srt-allow.json', '--', *command]
    p = subprocess.run(command, capture_output=True, text=True, timeout=90)
    print(p.stdout, end='')
    print(p.stderr, file=sys.stderr, end='')
    events = Path('/sys/fs/cgroup/pids.events')
    if events.exists():
        print(json.dumps({'after_probe_pids_events': events.read_text().strip()}), file=sys.stderr)
    if p.returncode:
        sys.exit(p.returncode)
finally:
    listener.terminate()
    listener.wait(timeout=10)
