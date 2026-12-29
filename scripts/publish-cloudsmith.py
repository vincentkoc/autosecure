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
import urllib.error
import urllib.request

REPO = 'vincentkoc/autosecure'
CDN = f'https://dl.cloudsmith.io/public/{REPO}/'
CACHE = f'https://nix.cloudsmith.io/{REPO}'
UPSTREAM_NIX_CACHE = 'https://cache.nixos.org'
# sha256sums.txt from GitHub-verified commit 03263d69cde77763c300f9bd5e6384195926cb74.
V3 = 'bb760eaed515c1d5ab72a04c893189525b9ce596dfa232674f8946e9af2c9451'
GPG = '5340B8FDB5A098F113B2546CCB49AEAA2BF40784'
DEFAULT_DEB_TARGETS = 'ubuntu/jammy,ubuntu/noble,debian/bookworm,debian/trixie'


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


def stage(tag, source, dest, manifest_sha256=None):
    """Authenticate first, then work only from private copies of named assets."""
    manifest = 'sha256sums.txt'
    copy_file(source / manifest, dest / manifest)
    data = (dest / manifest).read_bytes()
    actual_manifest_hash = hashlib.sha256(data).hexdigest()
    if manifest_sha256 is not None:
        require(re.fullmatch(r'[a-f0-9]{64}', manifest_sha256), 'Invalid manifest SHA-256')
        require(actual_manifest_hash == manifest_sha256, 'Manifest SHA-256 mismatch')
    elif tag == 'v3.0.0':
        require(actual_manifest_hash == V3, 'Wrong v3.0.0 manifest')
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
        default = '/'.join(legacy) if all(legacy) else DEFAULT_DEB_TARGETS
        for target in (os.getenv('CLOUDSMITH_APT_TARGETS') or default).split(','):
            for arch in ('amd64', 'arm64'):
                yield target.strip(), f'autosecure_{version}_{arch}.deb'
    elif channel == 'rpm':
        legacy = os.getenv('CLOUDSMITH_RPM_DISTRIBUTION'), os.getenv('CLOUDSMITH_RPM_RELEASE')
        default = '/'.join(legacy) if all(legacy) else 'el/9'
        for target in (os.getenv('CLOUDSMITH_RPM_TARGETS') or default).split(','):
            for arch in ('x86_64', 'aarch64'):
                yield target.strip(), f'autosecure-{version}-1.{arch}.rpm'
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
        # RPM packages gain embedded signatures during synchronization.
        output = run('rpmkeys', '--dbpath', tmp / 'rpmdb', '--checksig', '--verbose', remote)
        require(re.search(r'(?im)signature[^\n]*: OK\s*$', output), 'Missing native RPM signature')
    print(f'Verified {file.name}')


def nix_cached(store_hash):
    try:
        with urllib.request.urlopen(f'{CACHE}/{store_hash}.narinfo', timeout=30) as response:
            return response.status == 200
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return False
        raise


def export_nix_path(store_path, cache, tmp):
    store_hash = Path(store_path).name[:32]
    info = cache / (store_hash + '.narinfo')
    fields = dict(line.split(': ', 1) for line in info.read_text().splitlines())
    require(fields['StorePath'] == store_path and fields['Compression'] == 'none', f'Invalid Nix export: {store_path}')
    nar = tmp / (store_hash + '.nar')
    copy_file(cache / fields['URL'], nar)
    require(run('nix', 'hash', 'file', '--base32', nar) == fields['NarHash'].removeprefix('sha256:'), f'NAR hash mismatch: {store_path}')
    return nar, info, fields


def nix_package(recipe, tmp, publish):
    # Export the full runtime closure and upload missing runtime deps before the app.
    expr = Path(__file__).resolve().parents[1] / 'packaging/release.nix'
    path = run('nix-build', '--no-out-link', expr, '--argstr', 'recipe', recipe)
    require(re.fullmatch(r'/nix/store/[a-z0-9]{32}-autosecure-[0-9.]+', path), 'Unexpected Nix output')
    closure = [p for p in run('nix-store', '-qR', path).splitlines() if p]
    deps = [p for p in closure if p != path]
    cache = tmp / 'cache'
    run('nix', 'copy', '--to', cache.as_uri() + '?compression=none', path)
    app_nar, app_info, app_fields = export_nix_path(path, cache, tmp)
    print(f'Exported {path}: {app_fields["NarHash"]} ({len(deps)} runtime dependencies)', flush=True)
    if publish:
        missing = [p for p in deps if not nix_cached(Path(p).name[:32])]
        if missing:
            run('nix', 'store', 'verify', '--store', UPSTREAM_NIX_CACHE, '--sigs-needed', '1', *missing)
            for dep in missing:
                nar, info, _ = export_nix_path(dep, cache, tmp)
                upload('nix', REPO, nar, '--narinfo-file', info)
        upload('nix', REPO, app_nar, '--narinfo-file', app_info)
        key = os.environ['CLOUDSMITH_NIX_PUBLIC_KEY']
        run('nix', 'store', 'verify', '--store', CACHE, '--option', 'trusted-public-keys', key,
            '--sigs-needed', '1', path)
        require(run('nix-store', '--store', CACHE, '--query', '--hash', path) == app_fields['NarHash'], 'Different cached NAR')
        print(f'Verified {path}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tag')
    parser.add_argument('directory', type=Path)
    parser.add_argument('channel', choices=['deb', 'rpm', 'raw', 'nix'])
    parser.add_argument('--manifest-sha256', default=os.getenv('AUTOSECURE_MANIFEST_SHA256') or None,
                        help='Pinned SHA-256 of an out-of-band signed sha256sums.txt (manual releases without Cosign)')
    parser.add_argument('--publish', action='store_true')
    args = parser.parse_args()
    require(re.fullmatch(r'v\d+\.\d+\.\d+(-[A-Za-z0-9.-]+)?', args.tag), 'Invalid tag')
    require('-' not in args.tag or args.channel in ('deb', 'rpm'), 'Stable releases only for this channel')
    require((os.getenv('CLOUDSMITH_REPO') or REPO) == REPO, 'Wrong Cloudsmith repository')
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory).resolve()
        files = stage(args.tag, args.directory, tmp, manifest_sha256=args.manifest_sha256)
        plan = list(jobs(args.channel, args.tag))
        for target, name in plan:
            if args.channel in ('deb', 'rpm'):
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
