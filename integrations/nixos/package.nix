{ lib, writeShellScriptBin, coreutils, curl, diffutils, gawk, gnugrep, jq, nftables, python3, util-linux, version ? "dev" }:

# Use the checkout's CLI, not a potentially older release archive.
writeShellScriptBin "autosecure" (''
  export AUTOSECURE_VERSION="''${AUTOSECURE_VERSION:-${version}}"
  export PATH="${lib.makeBinPath [ coreutils curl diffutils gawk gnugrep jq nftables python3 util-linux ]}:${nftables}/sbin''${PATH:+:$PATH}"
'' + builtins.readFile ../../autosecure.sh)
