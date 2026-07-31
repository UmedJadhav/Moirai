#!/usr/bin/env python3
"""Package an already verified release binary with clean-commit VM smoke tooling."""
import argparse
import hashlib
import io
import json
import pathlib
import subprocess
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
FILES = ['scripts/vm-smoke/run.py', 'scripts/vm-smoke/README.md',
         'scripts/load/linux_resource_sample.py', 'scripts/load/linux_orphan_check.py',
         'scripts/load/normal_runner.py', 'scripts/load/run.py',
         'scripts/load/tests/real_server_cleanup.py'] + [
             'crates/network/tests/fixtures/tls/' + name for name in
             ('ca.pem', 'server.cert.pem', 'server.key.pem', 'client.cert.pem', 'client.key.pem')]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release-directory', required=True, type=pathlib.Path)
    parser.add_argument('--output', required=True, type=pathlib.Path)
    args = parser.parse_args()
    def git(*argv):
        return subprocess.check_output(['git', *argv], cwd=ROOT).decode().strip()
    if git('status', '--porcelain'):
        parser.error('clean source tree required')
    commit = git('rev-parse', 'HEAD')
    release = args.release_directory.resolve(strict=True)
    subprocess.run(['bash', str(ROOT / 'scripts/release/verify-bundle.sh'), str(release)], cwd=ROOT, check=True)
    metadata = json.loads((release / 'BUILD-METADATA.json').read_text())
    if metadata['commit'] != commit:
        parser.error('release must be built from this exact kit commit')
    subject = next(item for item in metadata['subjects'] if item['name'].endswith('.tar.gz'))
    payload = {path: subprocess.check_output(['git', 'show', commit + ':' + path], cwd=ROOT) for path in FILES}
    with tarfile.open(release / subject['name'], 'r:gz') as archive:
        member = next(item for item in archive.getmembers() if item.name.endswith('/bin/moirai-server'))
        if not member.isfile() or member.size > 256 * 1024 * 1024:
            parser.error('unexpected executable entry')
        payload['bin/moirai-server'] = archive.extractfile(member).read()
    payload['BUILD-METADATA.json'] = (release / 'BUILD-METADATA.json').read_bytes()
    payload['KIT-COMMIT'] = (commit + '\n').encode()
    payload['SHA256SUMS'] = ''.join(hashlib.sha256(data).hexdigest() + '  ' + name + '\n'
        for name, data in sorted(payload.items())).encode()
    # No staging files, path extraction, network, or target-host access.
    with args.output.open('xb') as output:
        with tarfile.open(fileobj=output, mode='w') as archive:
            for name, data in sorted(payload.items()):
                entry = tarfile.TarInfo('moirai-vm-smoke/' + name)
                entry.size = len(data)
                entry.mode = 0o700 if name == 'bin/moirai-server' else 0o600
                archive.addfile(entry, io.BytesIO(data))
    print(json.dumps({'kit_commit': commit, 'path': str(args.output.resolve()),
                      'sha256': hashlib.sha256(args.output.read_bytes()).hexdigest(),
                      'server_sha256': hashlib.sha256(payload['bin/moirai-server']).hexdigest()}))


if __name__ == '__main__':
    main()
