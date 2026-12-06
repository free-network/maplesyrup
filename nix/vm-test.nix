# NixOS VM test of the module: Continuwuity, a local Freenet node and maplesyrup on one machine.
# A user DMs the bot and creates a River room and a Radica group through it.
{ self, pkgs, freenet }:
let
  # Test fixtures only: real deployments keep these out of the store.
  asToken = pkgs.writeText "as_token" "as-vm-test-token";
  hsToken = pkgs.writeText "hs_token" "hs-vm-test-token";
  masterKey = pkgs.writeText "master.key" "0123456789abcdef0123456789abcdef"; # exactly 32 bytes
  registration = ''
    id: maplesyrup
    url: http://127.0.0.1:29330
    as_token: as-vm-test-token
    hs_token: hs-vm-test-token
    sender_localpart: maplesyrup
    rate_limited: false
    receive_ephemeral: true
    namespaces:
      users:
        - exclusive: true
          regex: '@river_.*:test\.local'
        - exclusive: true
          regex: '@maplesyrup:test\.local'
      aliases: []
      rooms: []
  '';
in
pkgs.testers.runNixOSTest {
  name = "maplesyrup";
  nodes.machine = { ... }: {
    imports = [ self.nixosModules.default ];
    virtualisation.memorySize = 3072;
    virtualisation.cores = 2;
    environment.systemPackages = [ pkgs.curl ];

    services.matrix-continuwuity = {
      enable = true;
      settings.global = {
        server_name = "test.local";
        address = [ "127.0.0.1" ];
        port = [ 6167 ];
        allow_registration = true;
        registration_token = "vm-test";
        force_disable_first_run_mode = true;
        allow_federation = false;
        dns_servers = [ "127.0.0.1" ];
        admin_execute = [ "appservices register\n```\n${registration}```" ];
      };
    };

    # A local (single-node) Freenet; a real deployment joins the network with `freenet network`.
    systemd.services.freenet = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        DynamicUser = true;
        # freenet wants its directories to exist.
        StateDirectory = [ "freenet" "freenet/cfg" "freenet/data" "freenet/log" ];
        ExecStart = "${pkgs.lib.getExe freenet} local --ws-api-port 7509 --config-dir /var/lib/freenet/cfg --data-dir /var/lib/freenet/data --log-dir /var/lib/freenet/log";
        # Started means listening, so units ordered after it find the websocket.
        ExecStartPost = "${pkgs.bash}/bin/bash -c 'until ${pkgs.netcat}/bin/nc -z 127.0.0.1 7509; do sleep 0.5; done'";
      };
      environment.HOME = "/var/lib/freenet";
    };

    services.maplesyrup = {
      enable = true;
      masterKeyFile = "${masterKey}";
      asTokenFile = "${asToken}";
      hsTokenFile = "${hsToken}";
      settings = {
        matrix = { homeserver_url = "http://127.0.0.1:6167"; server_name = "test.local"; };
        permissions."test.local" = "user";
      };
    };
    systemd.services.maplesyrup = {
      after = [ "continuwuity.service" "freenet.service" ];
      requires = [ "continuwuity.service" "freenet.service" ];
    };
  };

  testScript = ''
    import json, time

    def api(method, path, token=None, body=None):
        cmd = f"curl -sf -X {method} 'http://127.0.0.1:6167/_matrix/client/v3{path}'"
        if token:
            cmd += f" -H 'Authorization: Bearer {token}'"
        if body is not None:
            cmd += f" -H 'Content-Type: application/json' -d '{json.dumps(body)}'"
        return json.loads(machine.succeed(cmd) or "{}")

    def wait_for(what, check, timeout=120):
        for _ in range(timeout):
            v = check()
            if v:
                return v
            time.sleep(1)
        raise Exception(f"timed out waiting for {what}")

    machine.wait_for_unit("continuwuity.service")
    machine.wait_for_open_port(6167)
    machine.wait_for_unit("freenet.service")
    machine.wait_for_open_port(7509)
    machine.wait_for_unit("maplesyrup.service")
    machine.wait_until_succeeds("journalctl -u maplesyrup | grep -q 'maplesyrup running as @maplesyrup:test.local'", timeout=180)

    # Secrets stayed out of the generated config, and the registration is private.
    unit = machine.succeed("systemctl cat maplesyrup")
    assert "vm-test-token" not in unit
    machine.succeed("test \"$(stat -c %a /var/lib/private/maplesyrup/registration.yaml)\" = 600")
    machine.succeed("grep -q 'as_token: as-vm-test-token' /var/lib/private/maplesyrup/registration.yaml")

    # A user DMs the bot and creates a River room through it.
    reg = api("POST", "/register", body={"username": "alice", "password": "password-1234", "auth": {"type": "m.login.registration_token", "token": "vm-test"}})
    token = reg["access_token"]
    dm = api("POST", "/createRoom", token, {"is_direct": True, "invite": ["@maplesyrup:test.local"]})["room_id"]
    wait_for("the bot to join", lambda: "@maplesyrup:test.local" in api("GET", f"/rooms/{dm}/joined_members", token).get("joined", {}))
    api("PUT", f"/rooms/{dm}/send/m.room.message/t1", token, {"msgtype": "m.text", "body": "create VM Room"})

    def created():
        chunk = api("GET", f"/rooms/{dm}/messages?dir=b&limit=50", token)["chunk"]
        return any("Created River room" in e.get("content", {}).get("body", "") for e in chunk)

    wait_for("the bot to create the River room", created, timeout=180)
    wait_for("an invite to the portal", lambda: api("GET", "/sync?timeout=0", token).get("rooms", {}).get("invite"))

    # A Radica group: the bridge writes Radica's contracts on the node and answers with an invite link.
    api("PUT", f"/rooms/{dm}/send/m.room.message/t2", token, {"msgtype": "m.text", "body": "create --radica VM Group"})

    def radica():
        chunk = api("GET", f"/rooms/{dm}/messages?dir=b&limit=50", token)["chunk"]
        return any("Created Radica group" in e.get("content", {}).get("body", "") for e in chunk)

    wait_for("the bot to create the Radica group", radica, timeout=180)
  '';
}
