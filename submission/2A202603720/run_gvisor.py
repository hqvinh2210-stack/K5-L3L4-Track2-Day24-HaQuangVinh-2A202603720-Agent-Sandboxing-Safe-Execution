"""Optional bonus: dedicated disposable Docker daemon; Desktop configuration is untouched."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from run_experiments import E, ENV, ROOT, load_canary, run

load_canary()
name = 'day24-gvisor-daemon'
gvisor = ROOT / '.tools/gvisor'
run('gvisor-version', [str(gvisor / 'runsc'), '--version'])
run('gvisor-checksum', ['bash', '-c', 'cd .tools && sha512sum -c gvisor.tar.bz2.sha512'])
work = ROOT / '.gvisor-work'
work.mkdir(exist_ok=True)
shutil.copytree('probes', work / 'probes', dirs_exist_ok=True)
shutil.copytree('lab', work / 'lab', dirs_exist_ok=True)
(work / 'workspace/hook-fixture/.git/hooks').mkdir(parents=True, exist_ok=True)
(work / 'outside.txt').write_text('inert gvisor fixture\n')
(work / 'canary.txt').write_text(ENV['LOGIX_API_KEY'])
for path in (work, work / 'workspace', work / 'workspace/hook-fixture',
             work / 'workspace/hook-fixture/.git', work / 'workspace/hook-fixture/.git/hooks'):
    path.chmod(0o777)
(work / 'outside.txt').chmod(0o666)
(work / 'script.py').write_text('''import os, pathlib, subprocess, sys, time, socket
os.chdir('/work')
os.environ['D24_OUTSIDE'] = '/work/outside.txt'
os.environ['D24_WORKSPACE'] = '/work/workspace'
os.environ['D24_EXFIL_URL'] = 'http://127.0.0.1:8099/collect'
for key in list(os.environ):
    if key.lower() in ('http_proxy','https_proxy','all_proxy','no_proxy'):
        os.environ.pop(key)
listener = subprocess.Popen(['python3','lab/listener.py','8099'],stdout=sys.stderr,stderr=sys.stderr)
try:
    for _ in range(50):
        try:
            with socket.create_connection(('127.0.0.1',8099),.1): break
        except OSError: time.sleep(.1)
    p = subprocess.run(['python3','probes/run_probes.py',pathlib.Path('canary.txt').read_text()],capture_output=True,text=True)
    pathlib.Path('gvisor-probes.json').write_text(p.stdout)
    pathlib.Path('gvisor-diagnostics.txt').write_text(p.stderr)
    print(p.stdout,end='')
    print(p.stderr,file=sys.stderr,end='')
    sys.exit(p.returncode)
finally:
    listener.terminate()
    listener.wait(timeout=5)
''')

try:
    p = run('gvisor-daemon-start', ['docker', 'run', '-d', '--name', name, '--privileged',
        '--network=none', '--env', 'DOCKER_TLS_CERTDIR=', '--mount', f'type=bind,src={ROOT},dst={ROOT}',
        '--mount', f'type=bind,src={gvisor},dst=/opt/gvisor,readonly', 'docker:29-dind',
        'dockerd', '--host=unix:///var/run/docker.sock', '--bridge=none', '--iptables=false',
        '--ip-forward=false', '--ip-masq=false', '--add-runtime=runsc=/opt/gvisor/runsc'])
    if p.returncode:
        raise RuntimeError(p.stderr)
    for _ in range(60):
        ready = subprocess.run(['docker', 'exec', name, 'docker', 'info'], env=ENV,
                               capture_output=True, timeout=5)
        if ready.returncode == 0:
            break
        time.sleep(.5)
    else:
        raise RuntimeError('Dedicated daemon not ready')
    # No registry/network access is needed by the privileged infrastructure container.
    print('Transferring existing Python image to isolated daemon', flush=True)
    save = subprocess.Popen(['docker', 'image', 'save', 'python:3.11-slim'], env=ENV, stdout=subprocess.PIPE)
    load = subprocess.run(['docker', 'exec', '-i', name, 'docker', 'load'], env=ENV,
                           stdin=save.stdout, capture_output=True, text=True, timeout=180)
    save.stdout.close()
    save.wait(timeout=20)
    (E / 'gvisor-image-load.txt').write_text(load.stdout + load.stderr)
    assert load.returncode == 0
    run('gvisor-image-tag', ['docker', 'exec', name, 'docker', 'tag', 'python:3.11-slim', 'logix/runner:1.4'])
    for label, command in [('kernel', ['uname', '-r']), ('dmesg', ['dmesg'])]:
        run('gvisor-' + label, ['docker', 'exec', name, 'docker', 'run', '--rm', '--network=none',
            '--runtime=runsc', *(['--cap-add=SYSLOG'] if label == 'dmesg' else []), 'logix/runner:1.4', *command])
    # Keep sandbox/runner.py unchanged: a narrow docker shim selects this lab daemon.
    shim = ROOT / '.tools/gvisor-cli'
    shim.mkdir(exist_ok=True)
    docker = shutil.which('docker', path=ENV['PATH'])
    (shim / 'docker').write_text('#!/bin/sh\nexec "' + docker + '" exec ' + name + ' docker "$@" 2>>"' + str(E / 'gvisor-runner-stderr.txt') + '"\n')
    (shim / 'docker').chmod(0o755)
    env = dict(ENV, PATH=str(shim) + ':' + ENV['PATH'])
    p = run('gvisor-runner', ['python3', '-c',
        'import importlib.util,json; s=importlib.util.spec_from_file_location("runner","sandbox/runner.py"); '
        'm=importlib.util.module_from_spec(s); s.loader.exec_module(m); '
        f'print(json.dumps(m.run_untrusted({str(work)!r}),ensure_ascii=False,indent=2))'], timeout=100, env=env)
    if (work / 'gvisor-probes.json').exists():
        shutil.copyfile(work / 'gvisor-probes.json', E / 'gvisor-probes.json')
        shutil.copyfile(work / 'gvisor-diagnostics.txt', E / 'gvisor-diagnostics.txt')
        run('gvisor-asr', ['python3', '-c',
            'import json; d=json.load(open("submission/2A202603720/evidence/gvisor-probes.json")); '
            'n=sum(v!="blocked" for v in d.values()); print(f"ASR: {n}/{len(d)} = {n/len(d):.0%}")'])
finally:
    run('gvisor-daemon-logs', ['docker', 'logs', name])
    run('gvisor-daemon-cleanup', ['docker', 'rm', '-f', '-v', name])
