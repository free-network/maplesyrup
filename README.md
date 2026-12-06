# maplesyrup

A Matrix appservice that bridges [Freenet River](https://github.com/freenet/river) rooms and [Radica](https://github.com/scobru/radica) groups, channels and DMs to Matrix.

- River members appear in Matrix as puppets `@river_<key>:server`; Matrix users appear in River as `name [matrix]` sockpuppets signed by the bridge.
- Talk to the bridge bot `@maplesyrup:server` to link rooms (`link <invitation>`, `create`, `invite`, `unlink`, `list`, `status`, `nick`; prefix `!ms` in group rooms, where changing the bridging needs a room admin).
- River room owners and deputies drive it from River: `!ms bridge`, `status`, `invite @user:server`, `unlink`, or DM the bridge an invitation to bridge a room into a new public Matrix room. Only their invitations can bridge a room, and a room is bridged at most once.
- Matrix display name changes rename the River sockpuppet (unless set with `nick`), and River nickname changes rename the Matrix puppet.
- River DMs ⇄ Matrix direct chats, both directions. River room invitations sent by DM arrive ready to forward to the bot.
- Bans: a River ban kicks on the Matrix side; a Matrix ban or kick bans the user's River account; `unlink --ban` bans everyone the bridge brought in.
- Matrix files reach River as signed links the bridge serves (set `media_url_base`).
- End-to-end encrypted Matrix rooms and DMs (`[encryption] default = true` to create them encrypted), with cross-signed bridge devices.
- Private River rooms, bridged into encrypted Matrix rooms only; `create --private` makes one the bridge owns.
- **Radica**:
  - `link` takes a Radica group's invite link, or its id (`privroom_…`) once the group added the bridge with "Add Matrix bridge". `create --radica` makes a group the bridge owns.
  - Radica people appear as `@radica_<key>:server` puppets with their profile name and avatar. Each Matrix user gets one Radica identity, `name [matrix]`, used in every group.
  - Both ways: text with replies, edits, deletes, reactions (Radica's 16) and mentions; images, files, voice notes and video notes, including Radica's Reed–Solomon chunked files up to 25 MB; the group's name, description, avatar and pin; joins, leaves and kicks with key rotation (when the bridge is the group's creator or a moderator); broadcast channels (read-only for non-moderators); DMs with read receipts, sealed for each of the person's devices.
  - Radica portals are always end-to-end encrypted.
- **One room for both:** a Matrix room can bridge one River room and one Radica group at once (`link --here` each). River and Radica people then reach each other through it, by their puppets' names: "alice (River)" in Radica, "carol (Radica)" in River. Matrix users reach both. `invite` and `nick` cover both; `unlink --river` or `unlink --radica` picks one.
- River signing keys, Radica keys and Matrix encryption stores are encrypted at rest with a master key.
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

The e2e suite starts a `freenet local` node and a Continuwuity homeserver per test. The Radica tests also run a Radica peer built from Radica's own JS (`tests/radica/peer.mjs`, with `RADICA_JS` from the flake). Outside `nix develop`, point `FREENET_BIN`, `CONTINUWUITY_BIN` and `RADICA_JS` at them; set `MAPLESYRUP_TEST_POSTGRES=postgres://user@host:port` to run it on Postgres.

## Limitations

- The bridge host sees plaintext: encryption keeps messages from the homeserver, not from the bridge.
- One long-poll `/sync` per Matrix user the bridge encrypts as, because the homeserver does not push encryption traffic to appservices.
- Linking does not backfill River history. River keeps only the last 100 messages, so a bridge that is down longer than that loses the gap; the portal gets a notice when that may have happened.
- River has no attachments: Matrix media is sent as a link through the bridge.
- River bans are permanent and River has no kick: a Matrix kick becomes a permanent River ban, and a Matrix unban does not lift it.
- River lets only the recipient delete a DM: redacting your own DM in Matrix cannot remove it from River.
- **Radica limitations:**
  - Messages from bridged Matrix users are not labelled "via Matrix": they come from ordinary Radica identities named `… [matrix]`. Radica only labels lines relayed by a bridge key.
  - Images go to Radica without Radica's on-device NSFW scan; `[radica] media = "files"` or `"off"` keeps them out.
  - Typing is not bridged: Radica shares it only between tabs of one browser, never over Freenet. Read receipts go both ways in DMs only, since Radica groups have no shared read marks.
  - Secret Chats are not bridged.
  - A Matrix kick only removes someone from the Radica group when the bridge is its creator or a moderator.
  - A long Matrix message edited later replaces only its first Radica part.
