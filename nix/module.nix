# NixOS module for maplesyrup, the Matrix <-> Freenet River and Radica bridge.
#
# Secrets (master key, appservice tokens) are passed as systemd credentials from files outside the
# Nix store; the generated config only points at them. On every start the service writes the
# appservice registration to /var/lib/maplesyrup/registration.yaml (root-readable only) for the
# homeserver.
self:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.maplesyrup;
  format = pkgs.formats.toml { };
  credentials = "/run/credentials/maplesyrup.service";
  configFile = format.generate "maplesyrup.toml" cfg.settings;
in
{
  options.services.maplesyrup = {
    enable = lib.mkEnableOption "maplesyrup, the Matrix <-> Freenet River and Radica bridge";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.maplesyrup;
      defaultText = lib.literalExpression "maplesyrup.packages.\${system}.maplesyrup";
      description = "The maplesyrup package.";
    };

    masterKeyFile = lib.mkOption {
      type = lib.types.str;
      example = "/run/secrets/maplesyrup-master.key";
      description = ''
        The 32-byte master key that seals River signing keys and Matrix encryption stores
        (create one with `maplesyrup generate-key <path>`). Passed as a systemd credential, never
        copied to the Nix store. Losing it makes the bridge's River identities unusable.
      '';
    };

    asTokenFile = lib.mkOption {
      type = lib.types.str;
      description = "File holding the appservice `as_token` (passed as a systemd credential).";
    };

    hsTokenFile = lib.mkOption {
      type = lib.types.str;
      description = "File holding the appservice `hs_token` (passed as a systemd credential).";
    };

    settings = lib.mkOption {
      type = format.type;
      default = { };
      example = lib.literalExpression ''
        {
          matrix = { homeserver_url = "http://127.0.0.1:6167"; server_name = "example.org"; };
          permissions = { "example.org" = "user"; "@admin:example.org" = "admin"; };
          encryption.default = true;
        }
      '';
      description = ''
        maplesyrup configuration, see `maplesyrup.example.toml`. `database`, `data_dir`,
        `river.node_url` and `matrix.listen` have defaults; `keys` and the token settings are set
        from the options above.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    services.maplesyrup.settings = {
      database = lib.mkDefault "sqlite:///var/lib/maplesyrup/maplesyrup.db?mode=rwc";
      data_dir = lib.mkDefault "/var/lib/maplesyrup/data";
      river.node_url = lib.mkDefault "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native";
      matrix.listen = lib.mkDefault "127.0.0.1:29330";
      matrix.as_token_file = "${credentials}/as_token";
      matrix.hs_token_file = "${credentials}/hs_token";
      keys.source.file = "${credentials}/master.key";
    };

    systemd.services.maplesyrup = {
      description = "maplesyrup Matrix <-> Freenet River and Radica bridge";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      serviceConfig = {
        ExecStartPre = "${pkgs.runtimeShell} -c '${lib.getExe cfg.package} generate-registration -c ${configFile} > \"$STATE_DIRECTORY/registration.yaml\"'";
        ExecStart = "${lib.getExe cfg.package} run -c ${configFile}";
        Restart = "on-failure";
        RestartSec = 5;
        LoadCredential = [
          "master.key:${cfg.masterKeyFile}"
          "as_token:${cfg.asTokenFile}"
          "hs_token:${cfg.hsTokenFile}"
        ];
        DynamicUser = true;
        StateDirectory = "maplesyrup";
        StateDirectoryMode = "0700";
        UMask = "0077";
        # Hardening: a network daemon with its own state directory, nothing more.
        CapabilityBoundingSet = "";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" "~@privileged" ];
      };
    };
  };
}
