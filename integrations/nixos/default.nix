{ config, lib, pkgs, ... }:
let
  cfg = config.services.autosecure;
  nft = config.networking.nftables;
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
    table = lib.mkOption {
      type = lib.types.strMatching "[A-Za-z_][A-Za-z0-9_]*";
      default = "autosecure";
      description = "Exclusive inet nftables table name managed by AutoSecure.";
    };
    enableIPv6 = lib.mkEnableOption "IPv6 feed entries in addition to IPv4";
    egf = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable outbound filtering for Spamhaus DROP.";
    };
    cacheHours = lib.mkOption {
      type = lib.types.ints.between 1 168;
      default = 48;
      description = "Per-source fallback cache lifetime in hours (1 to 168).";
    };
    optionalFeeds = lib.mkOption {
      type = lib.types.listOf (lib.types.enum [ "ssh" "web" "cins" "dshield" "binarydefense" ]);
      default = [ ];
      example = [ "ssh" "web" "cins" ];
      description = "Optional built-in feeds to enable.";
    };
    extraFeeds = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "https://[^,[:space:]]+");
      default = [ ];
      description = "Additional inbound-only HTTPS feed URLs.";
    };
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
        assertion = !lib.any (t: t.enable && t.family == "inet" && t.name == cfg.table) (lib.attrValues nft.tables);
        message = "Reserve table inet ${cfg.table} for AutoSecure; do not declare it in networking.nftables.tables.";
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
        NFT_TABLE = cfg.table;
        AUTOSECURE_IPV6_ENABLE = if cfg.enableIPv6 then "1" else "0";
        AUTOSECURE_EGF = if cfg.egf then "1" else "0";
        AUTOSECURE_CACHE_HOURS = toString cfg.cacheHours;
        AUTOSECURE_OPTIONAL_FEEDS = lib.concatStringsSep "," cfg.optionalFeeds;
        AUTOSECURE_EXTRA_FEEDS = lib.concatStringsSep "," cfg.extraFeeds;
        # The CLI rejects symlinks, including the usual environment.etc files.
        AUTOSECURE_EXCEPTIONS_FILE = builtins.toFile "autosecure-exceptions" (lib.concatLines cfg.exceptions);
      };
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${cfg.package}/bin/autosecure -q";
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
