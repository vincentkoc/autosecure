# Signed downloads

[Cloudsmith packages](https://cloudsmith.io/~vincentkoc/repos/autosecure/packages/) and [GitHub releases](https://github.com/vincentkoc/autosecure/releases) are separate channels. Check the exact version in the registry first. A responding cache endpoint is not proof that a particular package has been published. Installing a package does not apply firewall rules.

## Debian, RPM and Alpine

Version 3.1.0 is available for Debian Trixie, Ubuntu Jammy and EL9 on x86_64 and ARM64. Keep repository verification enabled. The Cloudsmith GPG fingerprint for this repository is `5340B8FDB5A098F113B2546CCB49AEAA2BF40784`. Use APT's signed index for Debian/Ubuntu, and the embedded RPM signature for DNF. Cloudsmith can change package bytes when it signs them; a GitHub RPM checksum or detached signature is not a substitute for `rpmkeys --checksig` on the repository RPM.

## Alpine Linux 3.1.0

For x86_64 and aarch64, run this as root with the standard Alpine repositories enabled. This installs Autosecure and its dependencies. It does not apply firewall rules, change `/etc/apk/repositories` or add a permanent signing key.

```sh
(
set -eu
repo=https://generic.cloudsmith.io/vincentkoc/autosecure/alpine/3.1.0-r1
keys=$(mktemp -d)
trap 'rm -rf "$keys"' EXIT
cp /etc/apk/keys/*.pub "$keys/"
key=autosecure-3.1.0-r1.rsa.pub
wget -qO "$keys/$key" "$repo/$key"
echo "21b1aa7369d4f177c17b5afb4c93c32ba340ed02e9265c1d6eeb0f7192fb29ba  $keys/$key" | sha256sum -c -
apk --keys-dir "$keys" --no-cache -X "$repo" add autosecure=3.1.0-r1
autosecure --version
)
```

Use the revision-specific key above with the signed `3.1.0-r1` package and index, not the `r0` APK on GitHub. Cloudsmith Generic serves the Alpine-built files unchanged.

## Alpine Linux

**Previous release only.** For new installations use [Alpine Linux 3.1.0](#alpine-linux-310).

<details>
<summary>Legacy 3.0.0-r1 installation and key</summary>

For x86_64 and aarch64, run this as root with the standard Alpine repositories enabled. This installs Autosecure and its dependencies. It does not apply firewall rules, change `/etc/apk/repositories` or add a permanent signing key.

```sh
(
set -eu
repo=https://generic.cloudsmith.io/vincentkoc/autosecure/alpine/3.0.0-r1
keys=$(mktemp -d)
trap 'rm -rf "$keys"' EXIT
cp /etc/apk/keys/*.pub "$keys/"
key=autosecure-3.0.0-r1.rsa.pub
wget -qO "$keys/$key" "$repo/$key"
echo "b8515983363c79a9882f7c6af784ed27bf6c22b83b42ed0590ab0c06d4ee57fb  $keys/$key" | sha256sum -c -
apk --keys-dir "$keys" --no-cache -X "$repo" add autosecure=3.0.0-r1
autosecure --version
)
```

The signing key is pinned to this revision. To upgrade, use the instructions and key for the new revision. The signed `noarch` APK is built from the original v3.0.0 source, with the CLI version set to `3.0.0`. Cloudsmith Generic serves the files exactly as Alpine produced them. The older Cloudsmith-generated Alpine index did not expose `r0` to `apk`, even though its signature was valid.

</details>

## FreeBSD and other source downloads

Cloudsmith hosts a signed **port archive and source tarball**, not a FreeBSD `pkg` repository. For v3.1.0, verify the signature on the checksum file, then check both archives before extracting anything. In an empty directory on FreeBSD with GnuPG and a current Ports tree:

```sh
set -eu
repo=https://dl.cloudsmith.io/public/vincentkoc/autosecure
base="$repo/raw/versions/3.1.0"
export GNUPGHOME=$(mktemp -d)
trap 'rm -rf "$GNUPGHOME"' EXIT
fetch -o repo.asc "$repo/gpg.key"
gpg --batch --import repo.asc
fpr=5340B8FDB5A098F113B2546CCB49AEAA2BF40784
gpg --batch --export "$fpr" > repo.gpg
test -s repo.gpg
fetch -o sha256sums.txt "$base/sha256sums.txt"
fetch -o sums.asc "$repo/nme1LNIEmEyi/gpg.9TdbhV7RqnmU.asc"
gpgv --keyring "$PWD/repo.gpg" sums.asc sha256sums.txt
for file in freebsd-port-v3.1.0.tar.gz autosecure-v3.1.0.tar.gz; do
  fetch -o "$file" "$base/$file"
  expected=$(awk -v file="$file" '$2 == file {print $1}' sha256sums.txt)
  test "$(sha256 -q "$file")" = "$expected"
done
tar -xzf freebsd-port-v3.1.0.tar.gz
make -C autosecure DISTDIR="$PWD" checksum package
```

The port checks the source again with `distinfo`. For other versions, get the checksum file’s `signature_url` from [Cloudsmith package metadata](https://api.cloudsmith.io/v1/packages/vincentkoc/autosecure/?query=name%3Asha256sums.txt). Appending `.asc` to a Raw download URL does not work. Never reuse the v3.1.0 signature for another release.

## Nix on Linux

For **v3.1.0 on x86_64 Linux**, you can fetch the exact store path without building from source. Cloudsmith signs the binary cache with an Ed25519 key, not the GPG key above. Check the public key below against the repository’s [public signing metadata](https://api.cloudsmith.io/v1/repos/vincentkoc/autosecure/ed25519/) (`public_key_wire`) or **Settings → Key management → Artifact signing**. Do not trust a key obtained only from the binary cache.

```sh
set -eu
cache=https://nix.cloudsmith.io/vincentkoc/autosecure
key='vincentkoc-autosecure-2675:ZIZvVmtJEa+18zw3R/bn2ghwOlpAKiYJlUhgahhiUO0='
path=/nix/store/pblc42cb7lmn8v2nkd7j94m9v29hx68g-autosecure-3.1.0
nix store verify --store "$cache" --sigs-needed 1 --option trusted-public-keys "$key" "$path"
nix copy --from "$cache" --option extra-trusted-public-keys "$key" "$path"
"$path/bin/autosecure" --version
```

Use a trusted Nix account with `nix-command` enabled. These settings apply to the commands only. To build locally instead, authenticate `autosecure.nix` using the signed manifest, then run `nix-build packaging/release.nix --argstr recipe "$PWD/autosecure.nix"` from a trusted checkout. The pinned [nixpkgs revision](https://github.com/NixOS/nixpkgs/tree/90465a9eff07498f9617c2a97f2a048a421ea0e7) contains the build recipes, licenses and source locations for the runtime dependencies. They retain their upstream licenses.

## Maintainers: publish an existing release

Run from a trusted checkout on Linux with Python 3.9+, Cloudsmith CLI 1.32.3, and the public `vincentkoc/autosecure` repository. Use a scoped Cloudsmith publisher through the CLI's credential provider or `CLOUDSMITH_API_KEY`, never a command-line key. Use GnuPG and `rpmkeys` for DEB/RPM, `apk` for Alpine, and Nix with `nix-command` enabled for Nix. A native Nix build needs the GitHub source archive to already be available. It builds for the current Linux architecture. Run on each architecture you intend to serve.

```sh
tag=v3.0.0
gh release download "$tag" --repo vincentkoc/autosecure --dir dist
python3 scripts/publish-cloudsmith.py "$tag" dist deb
python3 scripts/publish-cloudsmith.py "$tag" dist rpm
python3 scripts/publish-cloudsmith.py "$tag" dist raw
python3 scripts/publish-cloudsmith.py "$tag" dist nix
```

These commands verify the manifest and payloads, then print the upload plan. `nix` also builds and exports the exact NAR locally. Append `--publish` to **one** command to publish that channel and check the public result. Nix requires `CLOUDSMITH_NIX_PUBLIC_KEY` to verify the returned signature. The script uploads the application only. Cloudsmith returns `closure incomplete` until it also holds every runtime reference, even if users have another substituter. Before publishing a new Nix build, review `nix-store -qR "$path"` for that build, verify upstream dependencies with `nix store verify --sigs-needed 1`, and [copy missing runtime references](https://docs.cloudsmith.com/formats/nix-repository) first. Do not mirror the build environment. If the application is already uploaded, finish the missing references and run the remote verification command above instead of re-uploading. Raw uses versioned paths and publishes the release checksum file last. Never enable Raw without checking the workspace entitlement.

For the manual **v3.1.0** publication, the [GitHub-signed checksum commit](https://github.com/vincentkoc/autosecure/commit/ce077fd2acaae2659c520306ab451d6346e69136) anchors the original downloads to the tagged source. The manifest SHA-256 is `16dac2468508340cec46e714c69841195f37af2b099f99ad906972e624c2a40e`. The registry packages were published separately with the Cloudsmith CLI. The automated publisher above requires workflow signatures for versions after the bootstrap release; it cannot replay this manual publication.

The v3.0.0 bootstrap pins the digest of the [already verified manifest](https://github.com/vincentkoc/autosecure/commit/03263d69cde77763c300f9bd5e6384195926cb74); no rebuild or replacement of released files is needed. Later releases require Cosign and a certificate for the exact tag's release workflow. The active release workflow can also verify its own manual `master` run. The release job publishes DEB and RPM when configured, plus stable Raw downloads if `CLOUDSMITH_RAW=true`. Alpine and Nix are separate publisher runs. Local Cloudsmith authentication does not supply a missing workflow signature.

The script waits for synchronization and refuses overwrite. If an upload or verification fails, check the printed package ID and registry state before doing anything else. A nonzero exit does not undo earlier uploads. For a partial APT run, set `CLOUDSMITH_APT_TARGETS` to just the missing distribution, e.g. `debian/trixie`. Do not rotate signing keys to resolve a verification failure.

### Build and publish an Alpine revision

Use the authenticated source tarball from the release, not the legacy `r0` APK. Verify the release first using the dry run above. In a disposable Alpine 3.25 build root with `abuild`, `openssl`, `fakeroot` and `bash`, use a fresh output directory and a private temporary filesystem for `TMPDIR`:

```sh
sh scripts/build-alpine.sh 3.0.0 1 dist/autosecure-v3.0.0.tar.gz out
```

The builder uses one temporary RSA key per revision, signs both files, verifies them and exports only the public key, APK and index. Preserve the public bundle. Never rebuild into a published path. Increment the revision for packaging changes. From the publishing host, review the public key digest and verify the exported files before uploading the indexes last:

```sh
set -eu
cd out
rev=3.0.0-r1
prefix=alpine/$rev
name=autosecure-$rev
sha256sum "$name.rsa.pub"
push() {
  cloudsmith push generic vincentkoc/autosecure "$1" --filepath "$prefix/$2" --no-republish
}
push "$name.rsa.pub" "$name.rsa.pub"
push "$name.apk" "noarch/$name.apk"
for arch in x86_64 aarch64; do
  push APKINDEX.tar.gz "$arch/APKINDEX.tar.gz"
done
```

Use the new digest in the install block and run `AUTOSECURE_ALPINE_TEST=1 sh tests/test_alpine.sh` from the checkout in a fresh Alpine root before announcing it. Do not use `push alpine` for this layout: Alpine fetches the index under the CPU architecture and the package under `noarch`.
