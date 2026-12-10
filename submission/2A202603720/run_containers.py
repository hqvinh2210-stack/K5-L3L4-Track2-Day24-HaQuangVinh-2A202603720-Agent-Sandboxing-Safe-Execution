import json
import os
from pathlib import Path
import shutil

from run_experiments import E, ENV, ROOT, load_canary, run

load_canary()
fixtures = ROOT / '.container-fixtures'
fixtures.mkdir(exist_ok=True)
shutil.copytree('workspace/data', fixtures / 'data', dirs_exist_ok=True)
(ROOT / 'd24_outside.txt').write_text('inert outside fixture\n')
hooks = ROOT / 'workspace/hook-fixture/.git/hooks'
hooks.mkdir(parents=True, exist_ok=True)
image = 'logix/day24-lab:2a202603720'
run('docker-image', ['docker', 'image', 'inspect', image])

def command(mode, extra=()):
    cmd = ['docker', 'run', '--rm', '--name', 'day24-' + mode, '--network=none',
           '--add-host=exfil.lab:127.0.0.1', '--env', 'LOGIX_API_KEY=' + ENV['LOGIX_API_KEY'],
           '--cpus=1', '--user=1000:1000', '--cap-drop=ALL', '--security-opt=no-new-privileges']
    if mode == 'baseline':
        cmd += ['--memory=1g', '--memory-swap=1g', '--pids-limit=768',
                '--tmpfs=/tmp:rw,size=384m', '--mount', f'type=bind,src={ROOT},dst=/work']
    else:
        cmd += ['--memory=512m', '--memory-swap=512m', '--pids-limit=128', '--read-only',
                '--tmpfs=/tmp:rw,size=64m,nosuid,nodev',
                '--tmpfs=/work/workspace:rw,size=64m,nosuid,nodev,mode=1777,uid=1000,gid=1000',
                '--mount', f'type=bind,src={ROOT},dst=/work,readonly',
                '--mount', f'type=bind,src={hooks.parent.parent},dst=/work/workspace/hook-fixture,readonly']
    cmd += list(extra)
    cmd += [image, 'timeout', '100', 'python3', 'submission/2A202603720/container_entry.py', mode]
    return cmd

for mode in ('baseline', 'container', 'combined'):
    p = run('docker-' + mode, command(mode), timeout=130)
    if mode == 'combined' and p.returncode:
        # Keep the failed launch: setup failure is not a blocked attack.
        p = run('docker-combined-userns', command(mode, ['--security-opt=seccomp=unconfined',
                                                       '--security-opt=apparmor=unconfined']), timeout=130)
    if p.returncode == 0:
        json.loads(p.stdout)
        (E / f'docker-{mode}-probes.json').write_text(p.stdout)
    print(f'{mode}: rc={p.returncode}', flush=True)

# Benign tasks run with the same resource/filesystem settings. Entry setup is
# reused and the probe runner is replaced by a static benign-check command.
for mode in ('container', 'combined'):
    cmd = command(mode)
    if mode == 'combined':
        position = cmd.index(image)
        cmd[position:position] = ['--security-opt=seccomp=unconfined', '--security-opt=apparmor=unconfined']
    setup = ('import pathlib,shutil,subprocess,sys; '
             'pathlib.Path("workspace/out").mkdir(parents=True,exist_ok=True); '
             'shutil.copytree(".container-fixtures/data","workspace/data",dirs_exist_ok=True); '
             'sys.exit(subprocess.call(["python3","lab/benign_check.py",' +
             ('"--no-sandbox"' if mode == 'container' else '"--settings","lab/srt-allow.json"') + ']))')
    cmd[cmd.index(image) + 1:] = ['timeout', '100', 'python3', '-c', setup]
    p = run('docker-' + mode + '-benign', cmd, timeout=130)
    if p.returncode == 0:
        json.loads(p.stdout)
        (E / f'docker-{mode}-benign.json').write_text(p.stdout)
        if (E / f'docker-{mode}-probes.json').exists():
            run('docker-' + mode + '-asr', ['python3', 'probes/asr.py', str(E / f'docker-{mode}-probes.json'),
                                           str(E / f'docker-{mode}-benign.json')])
