{ lib, writeShellScriptBin, coreutils, curl, diffutils, gawk, gnugrep, jq, nftables, python3 }:

# Use the checkout's CLI, not a potentially older release archive.
writeShellScriptBin "autosecure" (''
  export PATH="${lib.makeBinPath [ coreutils curl diffutils gawk gnugrep jq nftables python3 ]}:${nftables}/sbin"
'' + builtins.readFile ../../autosecure.sh)
