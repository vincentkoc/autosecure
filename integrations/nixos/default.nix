{ config, lib, pkgs, ... }:
let
  cfg = config.services.autosecure;
  nft = config.networking.nftables;
  table = "autosecure";
in
{
  options.services.autosecure = {
    enable = lib.mkEnableOption "AutoSecure threat feed refresh for nftables";
    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "the AutoSecure CLI from this checkout";
      description = "Package providing bin/autosecure with its nftables dependencies.";
    };
    enableIPv6 = lib.mkEnableOption "IPv6 feed entries in addition to IPv4";
    exceptions = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "[0-9a-fA-F.:/]+");
      default = [ ];
      example = [ "192.0.2.10" "2001:db8::/48" ];
      description = "Addresses or CIDRs to exclude from feeds. Visible in the Nix store.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = nft.enable;
        message = "AutoSecure requires networking.nftables.enable = true.";
      }
      {
        assertion = !nft.flushRuleset && nft.ruleset == "" && nft.rulesetFile == null && nft.extraDeletions == "";
        message = "AutoSecure needs table-scoped reloads: disable flushRuleset and use networking.nftables.tables instead of raw rules or extraDeletions.";
      }
      {
        assertion = !lib.any (t: t.enable && t.family == "inet" && t.name == table) (lib.attrValues nft.tables);
        message = "Reserve table inet ${table} for AutoSecure; do not declare it in networking.nftables.tables.";
      }
    ];

    environment.systemPackages = [ cfg.package ];
    systemd.services.autosecure = {
      description = "Refresh AutoSecure nftables sets";
      wants = [ "network-online.target" ];
      requires = [ "nftables.service" ];
      after = [ "network-online.target" "nftables.service" ];
      environment = {
        AUTOSECURE_FIREWALL_BACKEND = "nft";
        NFT_TABLE = table;
        AUTOSECURE_IPV6_ENABLE = if cfg.enableIPv6 then "1" else "0";
        # The CLI rejects symlinks, including the usual environment.etc files.
        AUTOSECURE_EXCEPTIONS_FILE = builtins.toFile "autosecure-exceptions" (lib.concatLines cfg.exceptions);
      };
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${cfg.package}/bin/autosecure";
        StateDirectory = "autosecure";
        StateDirectoryMode = "0700";
        CapabilityBoundingSet = [ "CAP_NET_ADMIN" ];
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "full";
      };
    };
    systemd.timers.autosecure = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "1min";
        OnCalendar = "daily";
        RandomizedDelaySec = "5min";
        Persistent = true;
      };
    };
  };
}
