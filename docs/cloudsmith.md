# Signed downloads

[Cloudsmith packages](https://cloudsmith.io/~vincentkoc/repos/autosecure/packages/) and [GitHub releases](https://github.com/vincentkoc/autosecure/releases) are separate channels. Check the exact version in the registry first. A responding cache endpoint is not proof that a particular package has been published. Installing a package does not apply firewall rules.

## Debian, RPM and Alpine

Keep repository verification enabled. The Cloudsmith GPG fingerprint for this repository is `5340B8FDB5A098F113B2546CCB49AEAA2BF40784`. Use APT's signed index for Debian/Ubuntu, and the embedded RPM signature for DNF. Cloudsmith can change package bytes when it signs them; a GitHub RPM checksum or detached signature is not a substitute for `rpmkeys --checksig` on the repository RPM.

Alpine uses a separate [repository RSA key](https://dl.cloudsmith.io/public/vincentkoc/autosecure/rsa.C618433BF17CDB64.key), SHA-256 `68d326ae069adfcddb987278d20b347904bc9a985c196d8548ebf6d8b2666125`. Check the key against this digest before configuring [the Alpine repository](https://docs.cloudsmith.com/formats/alpine-repository). The signed repository APK should install **without** `--allow-untrusted`. The v3.0.0 APK attached directly to GitHub does not carry the repository signature.

## FreeBSD and other source downloads

[Raw](https://docs.cloudsmith.com/formats/raw-repository) is optional and requires a compatible Cloudsmith plan. It signs files, **not** a FreeBSD `pkg` repository. If the version is published there, verify both the port and the source before building the port. In an empty directory with GnuPG installed:

```sh
set -eu
version=3.0.0
repo=https://dl.cloudsmith.io/public/vincentkoc/autosecure
base="$repo/raw/versions/$version"
export GNUPGHOME=$(mktemp -d)
trap 'rm -rf "$GNUPGHOME"' EXIT
fetch -o repo.asc "$repo/gpg.key"
gpg --batch --import repo.asc
fpr=5340B8FDB5A098F113B2546CCB49AEAA2BF40784
gpg --batch --export "$fpr" > repo.gpg
test -s repo.gpg
for file in "freebsd-port-v$version.tar.gz" "autosecure-v$version.tar.gz"; do
  fetch -o "$file" "$base/$file"
  fetch -o "$file.asc" "$base/$file.asc"
  gpgv --keyring "$PWD/repo.gpg" "$file.asc" "$file"
done
tar -xzf "freebsd-port-v$version.tar.gz"
make -C autosecure DISTDIR="$PWD" checksum package
```

The port uses `distinfo` to check the source archive again. Build on a FreeBSD host with a current Ports tree. This is not an official FreeBSD Ports submission. If Raw is unavailable, use the [release verification instructions](../README.md#install-autosecure-package) rather than skipping verification.

## Nix on Linux

The [Nix binary cache](https://docs.cloudsmith.com/formats/nix-repository) signs store paths with its own Ed25519 key, not the GPG key above. It does **not** authenticate the `.nix` recipe. First authenticate the recipe using the release checksums or its Raw signature. Use `packaging/release.nix` from the trusted publisher revision to select the same nixpkgs as the build. Get the `name:base64` **public** key from Cloudsmith repository **Settings → Key management → Artifact signing** via a trusted channel. Never use a key supplied only by the download being verified.

```sh
: "${CLOUDSMITH_NIX_PUBLIC_KEY:?expected repository public key}"
cache=https://nix.cloudsmith.io/vincentkoc/autosecure
nix-build packaging/release.nix --argstr recipe "$PWD/autosecure.nix" \
  --option extra-substituters "$cache" \
  --option extra-trusted-public-keys "$CLOUDSMITH_NIX_PUBLIC_KEY"
./result/bin/autosecure --version
nix store verify --store "$cache" --sigs-needed 1 \
  --option trusted-public-keys "$CLOUDSMITH_NIX_PUBLIC_KEY" "$(readlink -f result)"
```

Nix may build locally on a cache miss. The final command independently checks the **remote** store with the pinned key. Keep `cache.nixos.org` for dependencies. On multi-user Nix, the administrator must authorize the substituter. No global configuration change is made here.

## Maintainers: publish an existing release

Run from a trusted checkout on Linux with Python 3.9+, Cloudsmith CLI 1.32.3, and the public `vincentkoc/autosecure` repository. Use a scoped Cloudsmith publisher through the CLI's credential provider or `CLOUDSMITH_API_KEY`, never a command-line key. Use GnuPG and `rpmkeys` for DEB/RPM, `apk` for Alpine, and Nix with `nix-command` enabled for Nix. A native Nix build needs the GitHub source archive to already be available. It builds for the current Linux architecture. Run on each architecture you intend to serve.

```sh
tag=v3.0.0
gh release download "$tag" --repo vincentkoc/autosecure --dir dist
python3 scripts/publish-cloudsmith.py "$tag" dist deb
python3 scripts/publish-cloudsmith.py "$tag" dist rpm
python3 scripts/publish-cloudsmith.py "$tag" dist alpine
python3 scripts/publish-cloudsmith.py "$tag" dist raw
python3 scripts/publish-cloudsmith.py "$tag" dist nix
```

These commands verify the manifest and payloads, then print the upload plan. `nix` also builds and exports the exact NAR locally. Append `--publish` to **one** command to publish that channel and check the public result. Nix requires `CLOUDSMITH_NIX_PUBLIC_KEY` to verify the returned signature. Raw uses versioned paths and publishes the release checksum file last. Never enable Raw without checking the workspace entitlement.

The v3.0.0 bootstrap pins the digest of the [already verified manifest](https://github.com/vincentkoc/autosecure/commit/03263d69cde77763c300f9bd5e6384195926cb74); no rebuild or replacement of released files is needed. Later releases require Cosign and a certificate for the exact tag's release workflow. The active release workflow can also verify its own manual `master` run. The release job publishes DEB and RPM when configured, plus stable Raw downloads if `CLOUDSMITH_RAW=true`. Alpine and Nix are separate publisher runs. If Actions is unavailable, the same script works with local Cloudsmith authentication.

The script waits for synchronization and refuses overwrite. If an upload or verification fails, check the printed package ID and registry state before doing anything else. A nonzero exit does not undo earlier uploads. For a partial APT run, set `CLOUDSMITH_APT_TARGETS` to just the missing distribution, e.g. `debian/trixie`. Do not rotate signing keys to resolve a verification failure.
