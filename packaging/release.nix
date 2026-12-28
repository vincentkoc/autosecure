# Use the same package set for the publisher and for cache consumers.
{ recipe }:
let
  pkgs = import (builtins.fetchTarball {
    url = "https://codeload.github.com/NixOS/nixpkgs/tar.gz/90465a9eff07498f9617c2a97f2a048a421ea0e7";
    sha256 = "sha256-A6OQcR0uixYqRPYj4NhukmyBaryzfQWWkq9LRHEUMyI=";
  }) { config = {}; overlays = []; };
in pkgs.callPackage (builtins.toPath recipe) {}
