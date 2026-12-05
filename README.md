# maplesyrup

A Matrix appservice that bridges [Freenet River](https://github.com/freenet/river) rooms and DMs to Matrix.

- River members appear in Matrix as puppets `@river_<key>:server`; Matrix users appear in River as `name [matrix]` sockpuppets signed by the bridge.
- Talk to the bridge bot `@maplesyrup:server` to link rooms (`link <invitation>`, `create`, `invite`, `unlink`, `list`, `status`, `nick`; prefix `!ms` in group rooms).
- River DMs ⇄ Matrix direct chats, both directions. River room invitations sent by DM arrive ready to forward to the bot.
- Bans: a River ban kicks on the Matrix side; a Matrix ban or kick bans the user's River account; `unlink --ban` bans everyone the bridge brought in.
- Matrix files reach River as signed links the bridge serves (set `media_url_base`).
- River signing keys are encrypted at rest with a master key.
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

## Test

```sh
cargo test                       # unit tests
nix develop -c cargo test --features e2e --test e2e   # e2e against real freenet + continuwuity
nix flake check                  # everything, e2e on SQLite and Postgres
nix develop -c cargo test --features e2e-network --test e2e -- network::   # bridge and River on different peers of a local Freenet network (Linux, slow)
```

The e2e suite starts a `freenet local` node and a Continuwuity homeserver per test. Outside `nix develop`, point `FREENET_BIN` and `CONTINUWUITY_BIN` at the binaries; set `MAPLESYRUP_TEST_POSTGRES=postgres://user@host:port` to run it on Postgres.

## Limitations

- Private (encrypted) River rooms are refused; Matrix portals are not end-to-end encrypted.
- Linking does not backfill River history. River keeps only the last 100 messages, so a bridge that is down longer than that loses the gap; the portal gets a notice when that may have happened.
- River has no attachments: Matrix media is sent as a link through the bridge.
- River bans are permanent and River has no kick: a Matrix kick becomes a permanent River ban, and a Matrix unban does not lift it.
- River lets only the recipient delete a DM: redacting your own DM in Matrix cannot remove it from River.
