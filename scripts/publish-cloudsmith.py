#!/usr/bin/env python3
"""Publish an existing release, not a rebuild. Network writes require --publish."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import urllib.request

REPO = 'vincentkoc/autosecure'
CDN = f'https://dl.cloudsmith.io/public/{REPO}/'
CACHE = f'https://nix.cloudsmith.io/{REPO}'
# sha256sums.txt from GitHub-verified commit 03263d69cde77763c300f9bd5e6384195926cb74.
V3 = 'bb760eaed515c1d5ab72a04c893189525b9ce596dfa232674f8946e9af2c9451'
GPG = '5340B8FDB5A098F113B2546CCB49AEAA2BF40784'
RSA = '68d326ae069adfcddb987278d20b347904bc9a985c196d8548ebf6d8b2666125'


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def run(*cmd, publisher=False):
    env = os.environ.copy()
    if not publisher:
        env.pop('CLOUDSMITH_API_KEY', None)
    return subprocess.check_output(cmd, text=True, env=env).strip()


def copy_file(source, target):
    require(source.is_file() and not source.is_symlink(), f'Missing or unsafe: {source}')
    shutil.copyfile(source, target)


def stage(tag, source, dest):
    """Authenticate first, then work only from private copies of named assets."""
    manifest = 'sha256sums.txt'
    copy_file(source / manifest, dest / manifest)
    data = (dest / manifest).read_bytes()
    if tag == 'v3.0.0':
        require(hashlib.sha256(data).hexdigest() == V3, 'Wrong v3.0.0 manifest')
    else:
        for ext in ('.sig', '.pem'):
            copy_file(source / (manifest + ext), dest / (manifest + ext))
        ref = f'refs/tags/{tag}'
        if os.getenv('GITHUB_WORKFLOW_REF') == f'{REPO}/.github/workflows/release.yml@refs/heads/master':
            ref = 'refs/heads/master'
        run('cosign', 'verify-blob', dest / manifest, '--signature', dest / (manifest + '.sig'),
            '--certificate', dest / (manifest + '.pem'), '--certificate-identity',
            f'https://github.com/{REPO}/.github/workflows/release.yml@{ref}',
            '--certificate-oidc-issuer', 'https://token.actions.githubusercontent.com')
    seen = set()
    for line in data.decode('ascii').splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)', line)
        require(match, 'Malformed checksum line')
        digest, name = match.groups()
        require(name not in seen and not name.startswith(manifest), 'Duplicate or reserved name')
        seen.add(name)
        copy_file(source / name, dest / name)
        require(hashlib.sha256((dest / name).read_bytes()).hexdigest() == digest, f'Checksum mismatch: {name}')
    return seen


def jobs(channel, tag):
    version = tag[1:]
    if channel == 'deb':
        legacy = os.getenv('CLOUDSMITH_DISTRIBUTION'), os.getenv('CLOUDSMITH_RELEASE')
        default = '/'.join(legacy) if all(legacy) else 'ubuntu/jammy,debian/trixie'
        for target in (os.getenv('CLOUDSMITH_APT_TARGETS') or default).split(','):
            for arch in ('amd64', 'arm64'):
                yield target.strip(), f'autosecure_{version}_{arch}.deb'
    elif channel == 'rpm':
        target = (os.getenv('CLOUDSMITH_RPM_DISTRIBUTION') or 'el') + '/' + (os.getenv('CLOUDSMITH_RPM_RELEASE') or '9')
        for arch in ('x86_64', 'aarch64'):
            yield target, f'autosecure-{version}-1.{arch}.rpm'
    elif channel == 'alpine':
        yield 'alpine/any-version', f'autosecure-{version}-r0.apk'
    elif channel == 'raw':
        for name in (f'autosecure-{tag}.tar.gz', f'freebsd-port-{tag}.tar.gz', 'autosecure.nix', 'sha256sums.txt'):
            yield '', name
    else:
        yield '', 'autosecure.nix'


def fetch(url, target):
    require(url.startswith(CDN), 'Unexpected public repository URL')
    with urllib.request.urlopen(url, timeout=60) as response:
        require(response.geturl().startswith('https://'), 'Expected HTTPS')
        target.write_bytes(response.read())


def prepare_keys(channel, tmp):
    if channel in ('deb', 'rpm', 'raw'):
        key = tmp / 'key.asc'
        fetch(CDN + 'gpg.key', key)
        # Import only into a private keyring, and reject additional primary keys.
        run('gpg', '--batch', '--homedir', tmp, '--import', key)
        rows = run('gpg', '--homedir', tmp, '--with-colons', '--list-keys').splitlines()
        fingerprints = [rows[i + 1].split(':')[9] for i, r in enumerate(rows) if r.startswith('pub:')]
        require(fingerprints == [GPG], 'Unexpected repository GPG key')
        run('gpg', '--homedir', tmp, '--output', tmp / 'repo.gpg', '--export', GPG)
        if channel == 'rpm':
            run('rpmkeys', '--dbpath', tmp / 'rpmdb', '--import', key)
    elif channel == 'alpine':
        keys = tmp / 'keys'
        keys.mkdir()
        key = keys / 'autosecure@vincentkoc-C618433BF17CDB64.rsa.pub'
        fetch(CDN + 'rsa.C618433BF17CDB64.key', key)
        require(hashlib.sha256(key.read_bytes()).hexdigest() == RSA, 'Unexpected Alpine key')
        require(shutil.which('apk'), 'Install apk-tools for native verification')
    elif channel == 'nix':
        require(re.fullmatch(r'[A-Za-z0-9_.-]+:[A-Za-z0-9+/]{43}=', os.getenv('CLOUDSMITH_NIX_PUBLIC_KEY', '')), 'Set the trusted Cloudsmith Nix public key')


def upload(channel, repo, file, *options):
    result = json.loads(run('cloudsmith', 'push', channel, repo, file, '--no-republish',
                            '-F', 'json', *options, publisher=True))
    item = result.get('data', result)
    slug = item['slug_perm']
    require(re.fullmatch(r'[A-Za-z0-9_-]+', slug), 'Invalid Cloudsmith receipt')
    print(f'Uploaded {file.name}: {slug}', flush=True)
    with urllib.request.urlopen(f'https://api.cloudsmith.io/v1/packages/{REPO}/{slug}/', timeout=30) as response:
        package = json.load(response)
    require(package['format'] == channel and package['status_str'] == 'Completed', 'Package not synchronized')
    return package


def verify(channel, package, file, tmp):
    remote = tmp / ('remote-' + file.name)
    fetch(package['cdn_url'], remote)
    require(hashlib.sha256(remote.read_bytes()).hexdigest() == package['checksum_sha256'], 'CDN checksum mismatch')
    if channel in ('deb', 'raw'):
        require(remote.read_bytes() == file.read_bytes(), 'Published bytes differ')
        fetch(package['signature_url'], tmp / 'sig')
        run('gpgv', '--keyring', tmp / 'repo.gpg', tmp / 'sig', remote)
    elif channel == 'rpm':
        # RPM and APK gain embedded signatures during synchronization.
        output = run('rpmkeys', '--dbpath', tmp / 'rpmdb', '--checksig', '--verbose', remote)
        require(re.search(r'(?im)signature[^\n]*: OK\s*$', output), 'Missing native RPM signature')
    elif channel == 'alpine':
        run('apk', 'verify', '--keys-dir', tmp / 'keys', remote)
    print(f'Verified {file.name}')


def nix_package(recipe, tmp, publish):
    # A local copy needs references, but upload only this output, not nixpkgs.
    expr = Path(__file__).resolve().parents[1] / 'packaging/release.nix'
    path = run('nix-build', '--no-out-link', expr, '--argstr', 'recipe', recipe)
    require(re.fullmatch(r'/nix/store/[a-z0-9]{32}-autosecure-[0-9.]+', path), 'Unexpected Nix output')
    store_hash = Path(path).name[:32]
    cache = tmp / 'cache'
    run('nix', 'copy', '--to', cache.as_uri() + '?compression=none', path)
    info = cache / (store_hash + '.narinfo')
    fields = dict(line.split(': ', 1) for line in info.read_text().splitlines())
    require(fields['StorePath'] == path and fields['Compression'] == 'none', 'Invalid Nix export')
    nar = tmp / (store_hash + '.nar')
    copy_file(cache / fields['URL'], nar)
    require(run('nix', 'hash', 'file', '--base32', nar) == fields['NarHash'].removeprefix('sha256:'), 'NAR hash mismatch')
    print(f'Exported {path}: {fields["NarHash"]}', flush=True)
    if publish:
        upload('nix', REPO, nar, '--narinfo-file', info)
        key = os.environ['CLOUDSMITH_NIX_PUBLIC_KEY']
        run('nix', 'store', 'verify', '--store', CACHE, '--option', 'trusted-public-keys', key,
            '--sigs-needed', '1', path)
        require(run('nix-store', '--store', CACHE, '--query', '--hash', path) == fields['NarHash'], 'Different cached NAR')
        print(f'Verified {path}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tag')
    parser.add_argument('directory', type=Path)
    parser.add_argument('channel', choices=['deb', 'rpm', 'alpine', 'raw', 'nix'])
    parser.add_argument('--publish', action='store_true')
    args = parser.parse_args()
    require(re.fullmatch(r'v\d+\.\d+\.\d+(-[A-Za-z0-9.-]+)?', args.tag), 'Invalid tag')
    require('-' not in args.tag or args.channel in ('deb', 'rpm'), 'Stable releases only for this channel')
    require((os.getenv('CLOUDSMITH_REPO') or REPO) == REPO, 'Wrong Cloudsmith repository')
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory).resolve()
        files = stage(args.tag, args.directory, tmp)
        plan = list(jobs(args.channel, args.tag))
        for target, name in plan:
            if args.channel in ('deb', 'rpm', 'alpine'):
                require(re.fullmatch(r'[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*', target), 'Invalid distro target')
            require(name == 'sha256sums.txt' or name in files, f'Not authenticated: {name}')
        if args.publish:
            require(shutil.which('cloudsmith'), 'Cloudsmith CLI required')
            prepare_keys(args.channel, tmp)
        for target, name in plan:
            repo = REPO + ('/' + target if target else '')
            print(args.channel, repo, name, flush=True)
            if args.channel == 'nix':
                nix_package(tmp / name, tmp, args.publish)
            elif args.publish:
                options = ['--version', args.tag[1:]] if args.channel == 'raw' else []
                package = upload(args.channel, repo, tmp / name, *options)
                verify(args.channel, package, tmp / name, tmp)


if __name__ == '__main__':
    main()
