# Evaluate against actual NixOS modules, without building or applying a firewall.
let
  eval = settings: (import <nixpkgs/nixos> {
    configuration = {
      imports = [ ./. settings ];
      boot.isContainer = true;
      system.stateVersion = "25.11";
    };
  }).config;
  disabled = eval { };
  enabled = nftables: eval {
    networking.nftables = { enable = true; } // nftables;
    services.autosecure = {
      enable = true;
      enableIPv6 = true;
      egf = false;
      cacheHours = 24;
      optionalFeeds = [ "ssh" "cins" ];
      extraFeeds = [ "https://feeds.example.org/deny.txt" ];
      exceptions = [ "192.0.2.10" "2001:db8::/48" ];
    };
  };
  cfg = enabled { };
  service = cfg.systemd.services.autosecure;
  timer = cfg.systemd.timers.autosecure;
  rejected = settings: builtins.any
    (a: !a.assertion && builtins.match ".*AutoSecure.*" a.message != null)
    (enabled settings).assertions;
in
assert !(disabled.systemd.services ? autosecure);
assert !(disabled.systemd.timers ? autosecure);
assert builtins.all (a: a.assertion) cfg.assertions;
assert builtins.isString cfg.services.autosecure.package.drvPath;
assert !(cfg.networking.nftables.tables ? autosecure);
assert service.serviceConfig.ExecStart == "${cfg.services.autosecure.package}/bin/autosecure -q";
assert service.serviceConfig.Type == "oneshot";
assert builtins.elem "nftables.service" service.requires;
assert builtins.elem "network-online.target" service.after;
assert service.environment.AUTOSECURE_FIREWALL_BACKEND == "nft";
assert service.environment.NFT_TABLE == "autosecure";
assert service.environment.AUTOSECURE_IPV6_ENABLE == "1";
assert service.environment.AUTOSECURE_EGF == "0";
assert service.environment.AUTOSECURE_CACHE_HOURS == "24";
assert service.environment.AUTOSECURE_OPTIONAL_FEEDS == "ssh,cins";
assert service.environment.AUTOSECURE_EXTRA_FEEDS == "https://feeds.example.org/deny.txt";
assert service.environment.AUTOSECURE_EXCEPTIONS_FILE ==
  builtins.toFile "autosecure-exceptions" "192.0.2.10\n2001:db8::/48\n";
assert builtins.elem "timers.target" timer.wantedBy;
assert timer.timerConfig.OnBootSec == "1min";
assert timer.timerConfig.OnCalendar == "daily";
assert timer.timerConfig.Persistent;
assert rejected { enable = false; };
assert rejected { flushRuleset = true; };
assert rejected { flushRuleset = false; ruleset = "flush ruleset"; };
assert rejected { extraDeletions = "delete table inet autosecure"; };
assert rejected { tables.other = { name = "autosecure"; family = "inet"; content = ""; }; };
true
