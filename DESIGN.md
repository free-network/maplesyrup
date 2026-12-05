# maplesyrup — Matrix ⇄ Freenet bridge

Status: implemented; see §13 for where the build differs from the original plan. Version 1 bridges **River** rooms and River DMs. Other Freenet room types come later.

Language: Rust. River is a Rust project (`river-core`, `riverctl` lib), so we link it directly and ship one binary.

## 1. Constraints from River (late 2026; river `1bdf279`, river-core 0.6.0, riverctl 0.2.32)

| Fact | Consequence for the bridge |
|---|---|
| A room is a contract keyed by the owner's ed25519 verifying key plus the room WASM. The WASM generation is resolved through riverctl's pointer records. | Resolve keys with `riverctl::api::ApiClient::contract_key_for`. Never hash a bundled WASM. |
| Members are `AuthorizedMember`s signed by their inviter (an invite tree). Invitations are bearer base58 blobs that carry the invitee's signing key. | The bridge joins once per room as the **bridge member**. It then signs `AuthorizedMember`s for its own sockpuppets, with no human in the loop. |
| A member has one signing key **per room**. There is no global identity. | The same human gets a different key, and so a different Matrix puppet, in every room. Puppets are keyed by `(room, verifying_key)`. |
| `MemberId` is a 64-bit hash with collisions possible. DMs address members by `MemberId`. | Always store and compare full verifying keys. Map `MemberId` → vk through the room's member list. |
| Limits: `max_members` 200, `max_message_size` 1000 bytes, `recent_messages` 100 (older ones roll off). | River puppets are created lazily, on a Matrix user's first message. Long Matrix messages are split. The bridge must stay subscribed; if it is down past 100 messages, history is lost (logged as a gap). |
| Messages support edit, delete, react and reply. | All four map 1:1 to Matrix (`m.replace`, redaction, `m.annotation`, `m.in_reply_to`). |
| DMs are native but **scoped to one room**: E2E (ECIES) between two members of the same room, with no handshake. | A River DM pair `(room, a, b)` ⇄ one Matrix DM room. |
| Private rooms encrypt bodies and nicknames with a room secret that is delivered in the invitation. | Bridging them would put plaintext on the homeserver. v1 refuses them (§12). |
| Node API: websocket `ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native`. `Subscribe` yields `UpdateNotification`s. | One websocket per bridge, subscribed to every linked room. |

## 2. Architecture

```
               appservice txns (axum)                  freenet ws API
 continuwuity ─────────────────────► ┌───────────┐ ◄────────────────── freenet node
   (Matrix)  ◄───────────────────── │ maplesyrup │ ──────────────────► (River contracts)
              ruma client + ?user_id │  core      │  riverctl ApiClient
                                     └─────┬─────┘
                                           │ sqlx
                                        SQLite
```

One tokio process runs these tasks:

1. **matrix_in**: axum server for `PUT /_matrix/app/v1/transactions/{txn}`, `GET /users/{id}`, `GET /rooms/{alias}` and `POST /ping`. It dedupes on txn id, which is persisted.
2. **river_in**: a single node websocket. For each `UpdateNotification` it merges the delta into the cached `ChatRoomStateV1` with river-core's merge, then diffs messages, DMs and member_info against the last-seen sets and emits events.
3. **core**: one ordered queue per portal (`tokio::mpsc` per room key), so events in a room are processed in order while rooms run in parallel. It translates events and calls the other side.
4. **matrix_out**: ruma 0.18 requests (`client-api-c`, `appservice-api-s`) sent over reqwest. Puppets act through `try_into_http_request_with_identity` (the `?user_id=` masquerade).
5. **river_out**: `ApiClient::new_with_signing_key_override` per puppet key, then `send_message_with_key`, `send_state_delta` and `set_nickname`.

We build our own update loop because `subscribe_and_stream` prints to stdout. River-specific code lives in `src/river/`. Everything else talks to a small `RemoteEvent` / `RemoteAction` enum. When a second room type arrives, that boundary becomes a trait (ponytail: no trait with one implementation).

## 3. Identities

### Matrix side (River people → Matrix)

- Appservice registration: exclusive user namespace `@river_.*:server`, alias namespace `#river_.*:server`, bot `@maplesyrup:server`, and `receive_ephemeral: true` (for typing and read receipts later; not used in v1).
- A **Matrix puppet** for River member `vk` in room `R` is `@river_<base32(vk)>:server`. The 52-character lowercase localpart contains the full key, so it cannot collide. Its display name is the River nickname plus ` (River)`, kept in sync from `member_info` changes. Puppets are registered on demand with `m.login.application_service`.
- Because the localpart is unique per room key, a puppet always identifies its River room. DM routing relies on this (§6).

### River side (Matrix people → River)

- **Bridge member**: one key per linked River room, created when the bridge accepts an invitation. Nickname `maplesyrup bridge`.
- **River sockpuppet** for Matrix user `@u:s` in room `R`: a fresh ed25519 key, admitted with an `AuthorizedMember` signed by the bridge member and stored with nickname `<displayname> [matrix]`. It is created on the user's first message, reaction or DM in that room. Matrix users who only read never use a member slot.
- Banning: the sockpuppets are in the bridge member's invite subtree, so River moderators above the bridge can ban them, and the bridge can ban them too (`!unlink` or a Matrix kick).
- Keys are encrypted at rest with a master key (§7a). The database file is created owner-only.

### Echo suppression

- Ignore River events authored by any vk in `river_puppets` or `bridge_members`.
- Ignore Matrix events whose sender matches the namespace or is the bot.
- No content-based dedupe.

## 4. Linking: the bridge bot

Users talk to `@maplesyrup:server` in a DM. Inside a portal, the same commands work with a `!ms` prefix. Commands are parsed with `clap` (`try_parse_from` on shell-split words via `shlex`), so `help` comes for free.

| Command | Where | Effect |
|---|---|---|
| `link <river-invite>` | DM with bot | Accept the invitation as the bridge member, create a portal Matrix room (bot as creator, `m.bridge` and `uk.half-shot.bridge` state, name and topic from River config), invite the user. |
| `link <river-invite>` | existing Matrix room | Same, but use this room as the portal. The bot must have PL ≥ 50. |
| `create [name]` | existing Matrix room or DM | Create a new River room owned by a bridge key, link it, and reply with a River invite. |
| `invite` | portal | Mint a River invitation from the bridge member for a River-side person. |
| `unlink` | portal | Unsubscribe, have the puppets leave, mark the portal dead. River puppets stay as members (River has no self-leave for non-owners; documented). |
| `list` | DM with bot | Your portals. |
| `status` | anywhere | Node connection, room count, last River update per room. |
| `nick <name>` | portal | Set your River sockpuppet's nickname in this room. |

Access control: config `permissions = { "example.org" = "user", "@admin:example.org" = "admin" }`. Users get `link`, `create`, `invite` and `nick`; `unlink` needs the portal creator or an admin. Everyone else gets a polite refusal. Invitations are bearer secrets, so the bot redacts the message that contained one after accepting it.

## 5. Room message mapping

| River | Matrix |
|---|---|
| `message` (text, ≤ 1000 B) | `m.room.message` `m.text`. Markdown is rendered into `formatted_body` by ruma (`RoomMessageEventContent::text_markdown`). |
| `edit` | `m.replace` relation |
| `delete` | redaction (by the puppet) |
| `react` / `unreact` | `m.annotation` / redaction of the annotation |
| `reply` | `m.in_reply_to` |
| `member_info` nickname change | puppet displayname |
| new member | puppet join; no notice |
| ban | puppet kicked with reason |

In the other direction (Matrix → River):

- Text: the body, or `formatted_body` converted back to markdown with `html2md` when present. If it is over the limit, split on UTF-8 boundaries into several River messages and map every part to the event.
- `m.emote`: `* name text`.
- Media and files: `[file] <name> <https media download URL>`. This needs `media_url_base` in config, because River has no attachments.
- Redactions, edits, reactions and replies: through the mapping table. If the target has no mapping (it rolled off, or predates the bridge), the action is dropped with a warning log.

Message IDs: the `messages` table maps `matrix_event_id` ⇄ `(room, river_message_id)`. The River id is the message signature. Edits keep their original ids.

Catch-up after a restart: `get_room` for every portal, then diff against stored seen-ids, then bridge whatever is missing in timestamp order. Timestamps are sent with the appservice `ts` param, so Matrix shows River's time.

## 6. DMs (both directions)

A DM portal is keyed by `(river_room, vk_river_human, vk_matrix_sockpuppet)` and maps to one Matrix room with `is_direct: true` and preset `trusted_private_chat`.

**River → Matrix.** A River human sends a DM to Matrix user U's sockpuppet in room R. If there is no DM portal yet, the Matrix puppet for the sender creates a direct room and invites U. Messages then flow both ways. The bridge decrypts with the sockpuppet's key.

**Matrix → River.** U invites puppet `@river_<vk>:server`. The puppet's key pins room R, so the bridge looks up the member with that vk in R:

- U must be joined to R's portal. Otherwise the puppet rejects the invite with a reason.
- If U has no sockpuppet in R yet, one is created.
- The puppet joins and the DM portal is stored.
- Matrix messages are sent as River DMs from U's sockpuppet to vk.

DMs to the bridge member from River are answered with a short help text, because the bridge member has no human behind it.

River DM `Invite` bodies (room invites sent over DM) are shown in Matrix as a notice. U can forward the invite to the bot with `link`.

Not mapped: DM purges (River-side retention). Matrix redaction of a DM is sent as a purge only for the sender's own messages, if river-core allows it; otherwise it is dropped and logged.

## 7. Persistence

SQLite via `sqlx` with embedded `sqlx::migrate!()` migrations (`migrations/0001_init.sql`). Schema changes only go through new migrations.

```
portals(id, kind TEXT /*'river'*/, river_owner_vk BLOB, matrix_room_id, private BOOL, created_by, state)
bridge_members(portal_id, signing_key BLOB)
river_puppets(portal_id, matrix_user_id, signing_key BLOB, nickname)   -- Matrix → River
matrix_puppets(portal_id, river_vk BLOB, matrix_user_id, displayname)   -- River → Matrix
dm_portals(id, portal_id, river_vk BLOB, river_puppet_vk BLOB, matrix_room_id)
messages(portal_id, dm_portal_id NULL, river_id BLOB, matrix_event_id, part INT)
seen(portal_id, river_id BLOB)          -- catch-up diff
appservice_txns(txn_id)
```

The `kind` column is the only nod to future room types. Every `signing_key` column holds a sealed blob (§7a), never a raw key.

## 7a. Key encryption at rest

- **Master key:** 32 random bytes, loaded at startup through `[keys] source`. v1 has one source, `file`: a raw 32-byte file. `maplesyrup generate-key <path>` writes it owner-only (0600 on Unix; on Windows the default per-user ACL of a file under the user profile). The source is an enum with a single variant, so TPM (e.g. `tss-esapi` unsealing) or a KMS becomes one more variant later, with nothing else changing.
- **Sealing:** XChaCha20-Poly1305 (`chacha20poly1305` crate). Blob = `version(1) ‖ key_id(1) ‖ nonce(24) ‖ ciphertext+tag`. AAD = `table ‖ portal_id ‖ owner` (owner = Matrix user id or `bridge`), so a blob copied into another row fails to open.
- **Key id:** the first byte of BLAKE3(master key). A mismatch at startup means the wrong master key; the bridge refuses to start instead of failing on every row. This also leaves room for a later `rekey` command (decrypt with old, seal with new, one transaction).
- **In memory:** decrypted signing keys live in `ed25519_dalek::SigningKey` (zeroized on drop) and the master key in `zeroize::Zeroizing`.
- **Not covered:** an attacker who can read process memory or the key file. That is the TPM upgrade's job.

## 8. Config (`maplesyrup.toml`, parsed with serde and `toml`)

```toml
[matrix]
homeserver_url = "http://localhost:6167"
server_name    = "example.org"
as_token = "…"; hs_token = "…"
listen = "127.0.0.1:29330"
bot_localpart = "maplesyrup"
puppet_prefix = "river_"
media_url_base = "https://example.org"

[river]
node_url = "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native"

[permissions]
"example.org" = "user"

database = "maplesyrup.db"

[keys]
source = { file = "master.key" }   # later: { tpm = { handle = "0x81000001" } }
```

`maplesyrup generate-registration` writes the appservice YAML with random tokens. Paths are resolved with `std::path`; the default data dir comes from `directories`.

## 9. Test suite

These run against real software: a `freenet local` node and a real continuwuity, with no mocks of either.

**Layout**

- `cargo test`: unit tests for command parsing, message splitting, markdown round-trip, localpart codec, River state diffing (on river-core states built in memory) and DB migrations (in-memory SQLite).
- `cargo test --features e2e`: the integration suite in `tests/e2e/`. If a binary is missing it **fails** with a clear message rather than skipping.

**Harness** (`tests/e2e/harness.rs`, one instance per test, all in a temp dir from `tempfile`, ports from binding `:0`):

1. Spawn `freenet local --ws-api-port P --config-dir … --data-dir … --log-dir …`, with the binary from `FREENET_BIN` or `PATH`, and wait for the websocket. This mirrors River's own `cli/tests/short_handles.rs`.
2. Spawn continuwuity, from `CONTINUWUITY_BIN` or `PATH`, with env config: `CONTINUWUITY_SERVER_NAME=test.local`, a database in the tempdir, `allow_registration=true` and a `registration_token`. Register the appservice through `CONTINUWUITY_ADMIN_EXECUTE`, using the `appservices register` command with the YAML in a fenced block, so no admin room is needed. Readiness = `GET /_matrix/client/versions`.
3. Start maplesyrup in-process (`maplesyrup::run(config)` on the test runtime).
4. Actors:
   - River humans are `riverctl::api::ApiClient` instances with their own config dirs (alice is the room owner, bob a member).
   - Matrix humans are `matrix-sdk` clients registered with the token.
   - Helper `eventually(|| …)` polls with a timeout; the tests never sleep.
5. Binaries come from a `flake.nix` devShell (`freenet`, `riverctl` and continuwuity pinned) and from CI. On non-Nix machines the env vars point at the binaries.

**Scenarios** (one `#[tokio::test]` each):

| # | Scenario |
|---|---|
| 1 | `link <invite>` from the bot DM creates a portal and invites the user. The bridge member shows in River's member list. |
| 2 | River → Matrix text. The puppet displayname matches the River nickname, and a nickname change propagates. |
| 3 | Matrix → River text creates a sockpuppet signed by the bridge member, with nickname `… [matrix]`. |
| 4 | Edit, delete, react, unreact and reply, both directions. |
| 5 | A 3000-byte Matrix message arrives as 3 River messages. |
| 6 | Echo: a message bridged once yields exactly one event on each side after settling. |
| 7 | Restart: stop the bridge, send 5 River messages, start it; exactly those 5 arrive, in order, with River timestamps. |
| 8 | `create` from Matrix: a River human accepts the returned invite and messages flow. |
| 9 | `link` inside an existing Matrix room; `unlink` stops traffic. |
| 10 | River DM → Matrix creates an `is_direct` room from the puppet, and the reply arrives as a River DM. |
| 11 | Matrix DM → River: invite puppet → join → River DM; a stranger's invite is rejected. |
| 12 | A private room is refused when disabled and bridged with decrypted content when enabled. |
| 13 | Permissions: an unlisted server is refused; non-creator `unlink` is refused. |
| 14 | A River ban of a sockpuppet kicks it from the portal and future messages from that user get an error notice. |
| 15 | Two portals, the same Matrix user: distinct River keys, distinct puppets, no cross-talk. |

Optional `e2e-network` feature: the same scenario 2 over `freenet-test-network` (1 gateway + 2 peers), with bridge and alice on different peers, to exercise real propagation. It is not run by default because it needs a freenet-core checkout.

## 10. Dependencies

`river-core`, `riverctl` (lib), `freenet-stdlib`, `ruma` 0.18 (`appservice-api-s`, `client-api-c`, `markdown`, `html`, `rand`), `axum`, `reqwest` (rustls), `tokio`, `sqlx` (sqlite, postgres, migrate), `serde`, `toml`, `clap`, `shlex`, `html2md`, `data-encoding` (base32), `ed25519-dalek`, `chacha20poly1305`, `blake3`, `zeroize`, `tracing`, `directories`, `rand`.

Dev: `matrix-sdk`, `tempfile`.

No mautrix-equivalent crate exists for Rust, so the appservice layer is a thin axum + ruma module (~300 lines).

## 11. Build order (one commit each)

1. Skeleton: config, `generate-registration`, `generate-key`, key sealing, migrations, harness boot test (both servers up, appservice registered).
2. Bot plus `link` and River → Matrix text.
3. Matrix → River text and sockpuppets; echo suppression.
4. Edit, delete, react, reply; splitting; catch-up.
5. `create`, `invite`, `unlink`, `nick`, permissions.
6. DMs, both directions.
7. Private rooms, bans, multi-portal; `e2e-network`.

## 12. Decisions and open questions

Decided (2026-12-04):
1. **DMs** use River's native in-room DMs, mapped to Matrix DM rooms (§6).
2. **Private rooms** stay off by default. E2EE Matrix portals via appservice crypto are deferred to a later version.
3. **Keys at rest** are encrypted with a master key from a file, with the source pluggable for TPM later (§7a).

Open:
1. **River rate limits and PoW admission**: does adding many sockpuppets trip any of these? This needs a test against a real network.

## 13. As built

Where the implementation differs from the plan above:

- **Matrix client:** ruma 0.18 typed requests sent over `reqwest` through one generic helper (`Matrix::send`), with paths chosen from the homeserver's `/versions`. Puppets act through ruma's appservice identity assertion (`?user_id=`). Transactions are parsed as ruma `push_events` requests and events as `AnyTimelineEvent`; events that fail to decode are logged and skipped. Only the `m.bridge` state content (no ruma type) is plain JSON. Reply fallbacks are stripped and HTML sanitized by ruma; HTML → markdown still uses `html2md`.
- **Processing:** one task handles all Matrix events and River updates in order, instead of per-portal queues. It runs on a dedicated thread with a current-thread runtime, because riverctl's futures are not `Send`.
- **River updates:** each portal has its own subscription websocket (`WebApi::recv` is not cancel-safe, so one socket cannot also take new subscriptions). A notification triggers a full `get_room` and a diff against the `seen` table, instead of merging deltas into a cached state.
- **River writes:** deltas are built with river-core and sent with `ApiClient::send_state_delta`; riverctl's storage never sees a key. `create` uses riverctl's `create_room` (the only path that can PUT the bundled contract WASM) in a throwaway owner-only directory, takes the key out and deletes the directory.
- **Membership:** every write carries the author's invite chain (bridge member + sockpuppet), so members River pruned for inactivity are re-added. River prunes members that never posted, so a `nick` set before a user's first message takes effect with that message.
- **Linking:** `link <invite>` and `create [name]` make a new portal room; `--here` bridges the current room. No backfill: items present at link time are marked seen.
- **Database:** sqlx `Any` with separate migration sets for SQLite and Postgres (`migrations/{sqlite,postgres}`). Messages map `(matrix_event, part)` ⇄ River id, so split messages can be edited and deleted as a whole.
- **Private rooms:** refused outright; there is no `allow_private_rooms` switch.
- **Tests:** Matrix actors use a small raw-HTTP client instead of matrix-sdk; River actors use riverctl's `ApiClient`. Continuwuity is configured with a TOML file (`admin_execute` registers the appservice, `force_disable_first_run_mode` lets the registration token work). `nix flake check` runs the suite on SQLite and on a sandboxed Postgres. Scenario 12 tests refusal only; scenario 14 tests the kick.
- **freenet in Nix:** nixpkgs' `freenet` is the old Java Freenet, so the flake builds freenet-core 0.2.171 from crates.io.
