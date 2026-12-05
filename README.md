# maplesyrup

A Matrix appservice that bridges [Freenet River](https://github.com/freenet/river) rooms and DMs to Matrix.

- River members appear in Matrix as puppets `@river_<key>:server`; Matrix users appear in River as `name [matrix]` sockpuppets signed by the bridge.
- Talk to the bridge bot `@maplesyrup:server` to link rooms (`link <invitation>`, `create`, `invite`, `unlink`, `list`, `status`, `nick`; prefix `!ms` in group rooms, where changing the bridging needs a room admin).
- River room owners and deputies drive it from River: `!ms bridge`, `status`, `invite @user:server`, `unlink`, or DM the bridge an invitation to bridge a room into a new public Matrix room. Only their invitations can bridge a room, and a room is bridged at most once.
- Matrix display name changes rename the River sockpuppet (unless set with `nick`), and River nickname changes rename the Matrix puppet.
- River DMs ⇄ Matrix direct chats, both directions. River room invitations sent by DM arrive ready to forward to the bot.
- Bans: a River ban kicks on the Matrix side; a Matrix ban or kick bans the user's River account; `unlink --ban` bans everyone the bridge brought in.
- Matrix files reach River as signed links the bridge serves (set `media_url_base`).
- End-to-end encrypted Matrix rooms and DMs (`[encryption] default = true` to create them encrypted), with cross-signed bridge devices.
- Private River rooms, bridged into encrypted Matrix rooms only; `create --private` makes one the bridge owns.
- River signing keys and Matrix encryption stores are encrypted at rest with a master key.
- SQLite or Postgres.

See [DESIGN.md](DESIGN.md) for how it works.

## Run

```sh
nix build                                    # or: cargo build --release
maplesyrup generate-key master.key
cp maplesyrup.example.toml maplesyrup.toml   # edit
maplesyrup generate-registration -c maplesyrup.toml > registration.yaml
maplesyrup run -c maplesyrup.toml
```

Register the appservice with the homeserver. On Continuwuity, send this in the admin room:

````
!admin appservices register
```
<contents of registration.yaml>
```
````

The bridge needs a running Freenet node (`freenet`) on the configured websocket URL.

### NixOS

```nix
{
  inputs.maplesyrup.url = "github:free-network/maplesyrup";
  outputs = { nixpkgs, maplesyrup, ... }: {
    nixosConfigurations.host = nixpkgs.lib.nixosSystem {
      modules = [
        maplesyrup.nixosModules.default
        {
          services.maplesyrup = {
            enable = true;
            masterKeyFile = "/run/secrets/maplesyrup-master.key"; # maplesyrup generate-key
            asTokenFile = "/run/secrets/maplesyrup-as-token";
            hsTokenFile = "/run/secrets/maplesyrup-hs-token";
            settings = {
              matrix = { homeserver_url = "http://127.0.0.1:6167"; server_name = "example.org"; };
              permissions."example.org" = "user";
            };
          };
        }
      ];
    };
  };
}
```

Secrets are passed as systemd credentials and never reach the Nix store. Each start writes the
appservice registration to `/var/lib/maplesyrup/registration.yaml` (root only) to register with the
homeserver. `nix build .#checks.x86_64-linux.nixos` runs the module in a VM.

## Test

```sh
cargo test                       # unit tests
nix develop -c cargo test --features e2e --test e2e   # e2e against real freenet + continuwuity
nix flake check                  # everything, e2e on SQLite and Postgres
nix develop -c cargo test --features e2e-network --test e2e -- network::   # bridge and River on different peers of a local Freenet network (Linux, slow)
```

The e2e suite starts a `freenet local` node and a Continuwuity homeserver per test. Outside `nix develop`, point `FREENET_BIN` and `CONTINUWUITY_BIN` at the binaries; set `MAPLESYRUP_TEST_POSTGRES=postgres://user@host:port` to run it on Postgres.

## Limitations

- The bridge host sees plaintext: encryption keeps messages from the homeserver, not from the bridge.
- One long-poll `/sync` per Matrix user the bridge encrypts as, because the homeserver does not push encryption traffic to appservices.
- Linking does not backfill River history. River keeps only the last 100 messages, so a bridge that is down longer than that loses the gap; the portal gets a notice when that may have happened.
- River has no attachments: Matrix media is sent as a link through the bridge.
- River bans are permanent and River has no kick: a Matrix kick becomes a permanent River ban, and a Matrix unban does not lift it.
- River lets only the recipient delete a DM: redacting your own DM in Matrix cannot remove it from River.
