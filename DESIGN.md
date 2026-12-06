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
| Private rooms encrypt bodies and nicknames with a room secret that is delivered in the invitation. | Bridged only into end-to-end encrypted Matrix rooms, so the homeserver never sees plaintext (§7b). The bridge host does. |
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

We build our own update loop because `subscribe_and_stream` prints to stdout. River-specific code lives in `src/river.rs` and the bridge core calls it directly. When a second room type arrives, that boundary becomes a trait (ponytail: no trait with one implementation).

## 3. Identities

### Matrix side (River people → Matrix)

- Appservice registration: exclusive user namespace `@river_.*:server`, alias namespace `#river_.*:server`, bot `@maplesyrup:server`, and `receive_ephemeral: true` (for typing and read receipts later; not used in v1).
- A **Matrix puppet** for River member `vk` in room `R` is `@river_<base32(vk)>:server`. The 52-character lowercase localpart contains the full key, so it cannot collide. Its display name is the River nickname plus ` (River)`, kept in sync from `member_info` changes. Puppets are registered on demand with `m.login.application_service`.
- Because the localpart is unique per room key, a puppet always identifies its River room. DM routing relies on this (§6).

### River side (Matrix people → River)

- **Bridge member**: one key per linked River room, created when the bridge accepts an invitation. Nickname `maplesyrup bridge`.
- **River sockpuppet** for Matrix user `@u:s` in room `R`: a fresh ed25519 key, admitted with an `AuthorizedMember` signed by the bridge member and stored with nickname `<displayname> [matrix]`. It is created on the user's first message, reaction or DM in that room. Matrix users who only read never use a member slot.
- Banning: the sockpuppets are in the bridge member's invite subtree, so River moderators above the bridge can ban them, and the bridge bans them too: on a Matrix ban or kick in the portal, and for everyone on `unlink --ban`. River has no temporary removal and its bans cannot be lifted, so a kicked user who rejoins the Matrix room can no longer post to River (they get a notice); the portal is told this when it happens.
- Keys are encrypted at rest with a master key (§7a). The database file is created owner-only.

### Echo suppression

- Ignore River events authored by any vk in `river_puppets` or `bridge_members`.
- Ignore Matrix events whose sender matches the namespace or is the bot.
- No content-based dedupe.

## 4. Linking: the bridge bot

Users talk to `@maplesyrup:server` in a DM. Inside a portal, the same commands work with a `!ms` prefix. Commands are parsed with `clap` (`try_parse_from` on the line's whitespace-separated words; arguments with spaces, like room names and nicknames, take the remaining words), so `help` comes for free.

| Command | Where | Effect |
|---|---|---|
| `link <river-invite>` | DM with bot | Accept the invitation as the bridge member, create a portal Matrix room (bot as creator, `m.bridge` and `uk.half-shot.bridge` state, name and topic from River config), invite the user. |
| `link <river-invite>` | existing Matrix room | Same, but use this room as the portal. The bot must have PL ≥ 50. |
| `create [name]` | existing Matrix room or DM | Create a new River room owned by a bridge key, link it, and reply with a River invite. |
| `invite` | portal | Mint a River invitation from the bridge member for a River-side person. |
| `unlink [--ban]` | portal | Have the puppets leave and mark the portal unlinked. The bridge member and the sockpuppets stay in River (River has no self-leave for non-owners), and the bridge keeps following the room for `!ms bridge`; linking the room again reuses them instead of adding new members. `--ban` bans the sockpuppets in River first. |
| `list` | DM with bot | Your portals. |
| `status` | anywhere | Node connection, room count, and per room (your rooms; all for admins): name, last River message, whether it is subscribed. |
| `nick <name>` | portal | Set your River sockpuppet's nickname in this room. |

Access control: config `permissions = { "example.org" = "user", "@admin:example.org" = "admin" }`; `"*"` matches any server, and the most specific entry wins. Everyone else gets a polite refusal. In a group room (a portal, or a room with more than the user and the bot), `link`, `create`, `invite` and `unlink` also need a room admin: power level 100 there (room version 12 creators included), the person who bridged it, or a bridge admin. `nick`, `list`, `status` and `help` stay open. The bot gives whoever bridges a room into a new Matrix room power level 100 in it. Invitations are bearer secrets, so the bot redacts the message that contained one after accepting it.

Only an invitation issued by the River room's owner or one of the owner's deputies (`invited_by`, checked against the owner's `member_info.deputies`) can bridge a room; one a plain member minted is refused. A River room is bridged at most once: linking it again is an error that names its Matrix room.

Display names: a Matrix user's River nickname follows their Matrix display name (a join-over-join member event; Continuwuity sends no `prev_content`, so every self-join is compared) unless they chose one with `nick`, which is recognised by the missing ` [matrix]` suffix.

### River admins

The owner and deputies of a River room (River's admins) drive the bridge from River:

| Where | What | Effect |
|---|---|---|
| River room with the bridge | `!ms bridge` | Bridge an unlinked room into a new public Matrix room with an alias `#river_<name>:server` (invite-only and encrypted for private River rooms). |
| | `!ms status` | The Matrix room's matrix.to link. |
| | `!ms invite @user:server` | The bot invites a Matrix user into the bridged room. |
| | `!ms unlink [--ban]` | As the Matrix `unlink`. |
| DM to the bridge member, in any bridged room | a River room invitation | Bridge that room into a new public Matrix room, if its owner or a deputy issued the invitation; the bridge answers by DM with the link. |

Commands are parsed like the Matrix ones and answered by the bridge member in River; they are not bridged to Matrix. Anyone else gets a refusal.

## 5. Room message mapping

| River | Matrix |
|---|---|
| `message` (text, ≤ 1000 B) | `m.room.message` `m.text`. Markdown is rendered into `formatted_body` by ruma (`RoomMessageEventContent::text_markdown`). River mentions (`@[Name](rv:ID)`) of portal members become pills to their Matrix user (puppet, or the real user behind a sockpuppet) plus `m.mentions`; unknown members become `@Name`. |
| `edit` | `m.replace` relation |
| `delete` | redaction (by the puppet) |
| `react` / `unreact` | `m.annotation` / redaction of the annotation |
| `reply` | `m.in_reply_to` |
| `member_info` nickname change | puppet displayname |
| new member | puppet join; no notice |
| ban | the banned member's puppet, or the Matrix user behind a banned sockpuppet, is kicked with a reason |

In the other direction (Matrix → River):

- Text: the body, or `formatted_body` converted back to markdown with `html2md` when present. Pills (`matrix.to` or `matrix:` links) of portal members become River mention tokens. If it is over the limit, split on UTF-8 boundaries into several River messages and map every part to the event.
- `m.emote`: `* name text`.
- Media and files: `[file] <name> <link>`, because River has no attachments. The link is `<media_url_base>/_maplesyrup/media/<server>/<id>/<sig>`, served by the bridge: `sig` is a keyed BLAKE3 hash (key derived from the master key), so only files the bridge linked can be fetched, and the bridge downloads them through authenticated media, since River users have no homeserver login. Files are served with `nosniff` and a sandbox CSP. Without `media_url_base`, River sees the file name and a note.
- A Matrix event that cannot reach River (banned sockpuppet, full room, River rejecting the write) gets a notice in its room.
- A Matrix ban or kick in a portal bans the user's sockpuppet in River. Leaving on your own does not.
- Redactions, edits, reactions and replies: through the mapping table. If the target has no mapping (it rolled off, or predates the bridge), the action is dropped with a warning log.

Message IDs: the `messages` table maps `matrix_event_id` ⇄ `(room, river_message_id)`. The River id is River's message id (a hash of the signed message). Edits keep their original ids.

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

River DM `Invite` bodies (room invites sent over DM) are shown in Matrix as a notice carrying the invitation as `link <invitation>`, ready to forward to the bot.

Redactions: River lets only a DM's recipient delete it (a recipient-signed purge envelope). Redacting a River member's DM in Matrix purges it, since the bridge holds the recipient's sockpuppet key. Redacting your own sent DM cannot be done in River; the DM room gets a notice saying so. River-side purges are not mirrored to Matrix.

## 7. Persistence

SQLite or Postgres via `sqlx` (`Any` driver), with embedded migrations per backend (`migrations/{sqlite,postgres}`). Schema changes only go through new migrations.

```
portals(room_owner PK, kind /*'river'*/, matrix_room UNIQUE NULL /*NULL = unlinked*/,
        bridge_key BLOB, bridge_chain BLOB, created_by, unlinked_at, last_river_at)
river_puppets(room_owner, matrix_user, river_vk, signing_key BLOB, nickname)   -- Matrix → River
matrix_puppets(mxid PK, room_owner, river_vk, displayname)                     -- River → Matrix
dm_portals(matrix_room PK, room_owner, river_vk, matrix_user)
messages(matrix_event, part, matrix_room, room_owner, river_id)                -- river_id: message id or dm:<purge token>
reactions(matrix_event PK, room_owner, target, emoji, river_vk)
seen(room_owner, river_id)      -- message ids, dm:<token>, member:<vk>, ban:<vk> already handled
txns(id); meta(k, v)            -- appservice transactions; master key id
```

The `kind` column is the only nod to future room types. Every signing key column holds a sealed blob (§7a), never a raw key. A new SQLite file is created owner-only (0600), as is the data dir (0700).

## 7b. End-to-end encryption

**Matrix side.** Every Matrix user the bridge acts as in an encrypted room (the bot, River members' puppets) gets an Olm/Megolm identity from `matrix-sdk-crypto`: a device `MAPLESYRUP` created by appservice login, and a SQLite crypto store in `data_dir/crypto/<localpart>` (whatever the main database is), opened with a key derived from the master key. Each identity is cross-signed, so clients show its device as verified by its owner.

- Continuwuity does not push to-device messages, device lists or one-time-key counts to appservices (MSC2409, MSC3202), so each identity runs a `/sync` masquerading as its device, filtered to no room events (`tests/e2e/capabilities.rs` checks both facts). ponytail: one long-poll per identity; when the homeserver pushes that traffic in transactions, feed the identities from there and drop the loops.
- Decrypting: with the River member's puppet's keys in DM portals, otherwise with the bot's keys in any room it is in (portals, encrypted DMs with the bot, a group before `link --here`, so commands work there too). An event whose room key has not arrived waits and is retried when keys arrive; after 10 minutes the room is told it could not be bridged.
- Encrypting: whoever sends shares its room key with everyone joined or invited (a DM's first message is sent before the other side joins), then sends `m.room.encrypted`. Notices, edits and reactions are encrypted like messages.
- A puppet's device is created after it joins a Matrix user's DM: the homeserver announces new devices only to rooms the owner has joined, so a device made while invited stays unknown to the other side.
- Files from encrypted rooms: the event's `EncryptedFile` (key, iv, hashes) is kept sealed in `encrypted_media`, and the media proxy decrypts before serving.
- `[encryption] default = true` makes new portals and DMs encrypted. DMs follow their portal.

**River side.** Private River rooms seal bodies, nicknames and the room name with a versioned room secret. The bridge collects the secrets its member can read: blobs the owner addresses to the bridge member, plus the secrets its invitation carried (`portals.invitation_secrets`, sealed). Every body it writes is sealed under the current version; a message it cannot open is bridged as a notice. When the bridge owns the room (`create --private`), it also does the owner's part: it addresses the secret to new members, puts it in invitations, and rotates to a new secret after a ban.

A private room is bridged only into an encrypted portal: new portals are encrypted regardless of `[encryption]`, and `link --here` into an unencrypted room is refused. The bridge host still sees plaintext; encryption keeps it from the homeserver, not from the bridge.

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

`maplesyrup generate-registration` writes the appservice YAML from the configured tokens. Relative paths (`data_dir`, the key file) are resolved against the config file's directory. Unknown keys are errors.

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
| 12 | A private room is bridged only into an encrypted portal, both ways, sealed in River; a bridge-owned private room rotates its secret after a ban. |
| 16 | Encrypted portals and DMs with an E2EE client: both directions, edits, files, encrypted notices, cross-signed bridge devices, a restart in between. |
| 13 | Permissions: an unlisted server is refused; non-creator `unlink` is refused. |
| 14 | A River ban of a sockpuppet kicks it from the portal and future messages from that user get an error notice. |
| 15 | Two portals, the same Matrix user: distinct River keys, distinct puppets, no cross-talk. |

Optional `e2e-network` feature: scenario 2 over a local multi-peer Freenet network (1 gateway + 2 peers on separate 127.0.x.1 addresses), with the bridge and alice on different peers, plus a bridge-free control. The harness starts the nodes itself, the way `freenet-test-network` does; that crate cannot be linked alongside freenet-stdlib 0.12 (clashing `#[no_mangle]` symbols). Linux only.

## 10. Dependencies

`river-core`, `riverctl` (lib), `freenet-stdlib`, `ruma` 0.18 (`appservice-api-s`, `client-api-c`, `markdown`, `html-matrix`, `rand`), `axum`, `reqwest` (rustls), `tokio`, `sqlx` (sqlite, postgres, migrate), `serde`, `toml`, `clap`, `html2md`, `data-encoding` (base32), `ed25519-dalek`, `chacha20poly1305`, `blake3`, `zeroize`, `tracing`, `rand`.

Dev: `tempfile`, `urlencoding`, `x25519-dalek` (transport keys for the network test's nodes).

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
2. **Private rooms** are bridged into end-to-end encrypted Matrix portals only (§7b; built 2026-12-05, after first being deferred).
3. **Keys at rest** are encrypted with a master key from a file, with the source pluggable for TPM later (§7a).

Answered:
1. **River rate limits and PoW admission**: PoW admission (`river-core` `admission`) only applies to joining a public room without an invitation; sockpuppets are invited by the bridge member, so it never applies. The hard limit is `max_members` (default 200): a write that would exceed it fails with a notice instead of being dropped.

Open:
1. **Many updates across peers**: on a local 3-node network with freenet-core 0.2.171, updates from one peer stop reaching another after the first few, bridge or not (`many_updates_across_peers`, ignored until a node fixes it). A busy portal is exactly that traffic, so this needs checking against newer freenet-core and the real network.

Spike (2026-12-05), encrypted portals on Continuwuity 26.11 (`tests/e2e/capabilities.rs`): a device per bridged user without a password, device masquerading, key upload and cross-signing all work for appservices; to-device traffic, device lists and key counts are not pushed in transactions, but a masqueraded `/sync` carries them. §7b is built on that.

## 13. As built

Where the implementation differs from the plan above:

- **Matrix client:** ruma 0.18 typed requests sent over `reqwest` through one generic helper (`Matrix::send`), with paths chosen from the homeserver's `/versions`. Puppets act through ruma's appservice identity assertion (`?user_id=`). Transactions are parsed as ruma `push_events` requests and events as `AnyTimelineEvent`; events that fail to decode are logged and skipped. Only the `m.bridge` state content (no ruma type) is plain JSON. Reply fallbacks are stripped and HTML sanitized by ruma; HTML → markdown still uses `html2md`.
- **Processing:** one task handles all Matrix events and River updates in order, instead of per-portal queues. It runs on a dedicated thread with a current-thread runtime, because riverctl's futures are not `Send`.
- **River updates:** each portal has its own subscription websocket (`WebApi::recv` is not cancel-safe, so one socket cannot also take new subscriptions). A notification triggers a full `get_room` and a diff against the `seen` table, instead of merging deltas into a cached state.
- **River writes:** deltas are built with river-core and sent with `ApiClient::send_state_delta`; riverctl's storage never sees a key. `create` uses riverctl's `create_room` (the only path that can PUT the bundled contract WASM) in a throwaway owner-only directory, takes the key out and deletes the directory.
- **Membership:** every write carries the author's invite chain (bridge member + sockpuppet), so members River pruned for inactivity are re-added. River prunes members that never posted, so a `nick` set before a user's first message takes effect with that message.
- **Linking:** `link <invite>` and `create [name]` make a new portal room; `--here` bridges the current room. No backfill: items and members present at link time are marked seen. Linking a previously unlinked room reuses the stored bridge member; the new invitation is not used.
- **New members:** a River member gets a Matrix puppet when they appear in the member list after the link; members already there get one when they first speak.
- **History gaps:** detected when River's window is full and its oldest message is unseen and newer than the newest message the bridge saw (`portals.last_river_at`). Exactly `max_recent_messages` new messages also trigger it, so the notice says messages *may* be missing.
- **Bans:** a Matrix unban does not lift the River ban (River bans are permanent).
- **Encrypted rooms:** one `/sync` per encrypting identity (§7b), because the homeserver does not push to-device traffic to appservices. Crypto stores are SQLite files under `data_dir/crypto` even when the main database is Postgres.
- **Tests:** Matrix actors use a small raw-HTTP client instead of matrix-sdk; River actors use riverctl's `ApiClient`. Continuwuity is configured with a TOML file (`admin_execute` registers the appservice, `force_disable_first_run_mode` lets the registration token work) and the harness waits for its "Appservice registered" log line. The bridge runs in-process via `bridge::start`. `nix flake check` runs the suite on SQLite and on a sandboxed Postgres. Scenario 12 tests refusal only.
- **NixOS:** `nixosModules.default` (`services.maplesyrup`) renders the settings to TOML and passes the master key and tokens as systemd credentials (`as_token_file`, `hs_token_file`), so no secret reaches the store; each start writes the registration to the state directory. `checks.nixos` runs it in a VM with Continuwuity and a Freenet node.
- **freenet in Nix:** nixpkgs' `freenet` is the old Java Freenet, so the flake builds freenet-core 0.2.171 from crates.io. `riverctl` is used as a library only, so no binary is pinned.

## 14. Radica (planned and built 2026-12-06)

maplesyrup also bridges [Radica](https://github.com/scobru/radica) (Freenet edition, `ca8547f`) native groups and broadcast channels, both ways, with the same portal model as River.
Radica dropped River for rooms. Its groups are entries in a log contract, sealed with an AES room key. Radica ships a text-only relay bot, `bridge-matrix/`. This design goes further:
- puppets on both sides;
- media;
- replies, edits, deletes, reactions and mentions;
- DMs;
- encrypted Matrix portals.

### 14.1 What Radica is, on the wire

Facts from the Radica source; paths are relative to `scobru/radica`.

**Logs.** A log is one contract per name.
- Parameters are the UTF-8 string `radica/<name>|<app path>`. The app path is `/v1/contract/web/Ex88TLL48HQPA6CuYQuhc2zKFjcEdUeHbreNBrfVL2Sw/` (`ui/src/network.ts:88`, `ui/src/whoiam.ts:122`).
- The code is the committed `ui/src/wasm/log.wasm` (BLAKE3 `1435c72b…`).
- State: `{"entries": {"<author>:<id>": Entry}}`. An `Entry` has `author` (hex Ed25519), `id`, `ts`, `body` (a JSON string, at most 64 KiB), `sig`, `v: 2` and `nonce`.
- The signature covers `lp("radica/log/v2", [params_hex, author, id, ts, blake3(body), nonce])`.
- Every write to a log that is not the author's own `<name>/<their key>` needs a 12-bit BLAKE3 proof of work. That is about 4k hashes.
- The contract checks only signatures, PoW, sizes (10,000 entries, 38 MiB) and timestamps at most 10 minutes ahead. Everything else is client convention (`log-contract/src/lib.rs`).

**Groups and channels.**
- Both live in `room/privroom_<ms>_<32 hex>`. A channel is a group with `is_channel`.
- `foldRoom` (`shared/roomFold.js`) reads these entry kinds:
  - `private_room` (the descriptor, creator only)
  - `room_join {encrypted_key, key_proof}`, a self-join with the key
  - `room_leave`
  - `room_kick`, which rotates the key, re-seals it and sets `keys_enc_pub`
  - `room_bridge` (creator or moderator only)
  - `room_info`, `room_avatar`, `room_pin`
- Roles are the `creator` and the `moderators` set in the descriptor. There is no ban, but a kicked key cannot self-join again.

**Crypto.**
- The room key is 32 random bytes.
- Text is sealed as `sym:<iv>:<ct‖tag>` with AES-256-GCM.
- A key copy for one member is `e2e:<iv>:<ct>`. Its AES key is the raw X25519 result of the sealer's and the recipient's Ed25519 keys converted to X25519; there is no KDF.
- The recipient's key is `enc_pub` from their signed profile. Without one it is the persona key itself.
- Messages carry no key id. After a rotation, history only opens with the old keys, by trial decryption.

**Messages.** These are entries in the same room log (`ui/src/logfold.ts`):

| Kind | Body |
|---|---|
| Message | `chat {message: {id: msg_<ms>_<rand>, room_id, private_room_id, sender, text: sym:…, timestamp, sig, reply_to?}}`. The message signature covers the plaintext. |
| Edit | `chat_edit {messageId, text}`, sender only |
| Delete | `chat_delete` / `chat_burn`, by the sender, or by the creator or a moderator |
| Reaction | `chat_react {messageId, emoji, on}`, from a fixed set of 16 emoji |

- Mentions are `@<64-hex key>`.
- Formatting is a markdown subset: code, headings, bold, italic, strike, quotes and links.

**Media** (`ui/src/chatMedia.ts`).
- Media are tokens inside the text:
  - `[radica-cm1:img:<mime>:<hash>:<key>:<w>x<h>]`
  - `voice`, `audio` (duration and waveform)
  - `file` (size and hex file name)
  - `vnote` (a square MP4 of at most 60 s, with an optional poster)
- Each file has its own AES-GCM key. The sealed blob `iv‖ct‖tag` is stored in `media-contract`, addressed by the BLAKE3 hash of the sealed bytes (code `ui/src/wasm/media.wasm`, at most 768 KiB).
- Files up to 25 MiB are split with freenet-blob Reed–Solomon. The token's hash then names a sealed `radica-fec1` manifest that lists the shard hashes.

**People.**
- A persona's profile lives in its own feed contract (`contract.wasm`; parameters are the key followed by the app path). It holds `display_name`, `avatar_url` (a 64×64 data URI) and `enc_pub`, signed as `radica/profile/v4`.
- A key with a profile shows its name and avatar everywhere. Handles and the `directory` log are shared and capped, so puppets stay out of both.

**DMs.**
- A DM lives in the log `dm/<low key>:<high key>`.
- Messages are sealed `e2e:` to the peer's encryption key and device keys (`copies`).
- The sender also writes a `dm_ref` into `inbox/<peer>`.
- Secret Chats use a Double Ratchet with per-device sessions and burn timers. They are not bridged: bridging them would break what they promise.

**The bridge role** (`addBridgeToPrivateRoom`, `ui/src/privateRooms.ts:583`).
- Any 64-hex key can be added to a group as a bridge, by its creator or a moderator.
- Radica seals the room key for it, appends `room_bridge {net: "matrix"}` and drops a `room_invite` into `inbox/<bridge key>`.
- Radica then shows "Bridged to Matrix" on the group and "🌉 Matrix bridge" on the key's member tile. It renders `[Matrix] Name: text` lines from that key as "Name · via Matrix".
- A key that already joined by link is refused, and a key that is a bridge member is never a moderator (`CONTEXT.md:124-129`).

### 14.2 Linking: one `link`, auto-detected

`link <text>` (and `link --here`) classifies its argument before doing anything:

| Input | Detected as | What the bridge does |
|---|---|---|
| A URL or bare fragment with `join_room=privroom_…` and `key=<64 hex>` (plus `creator=`, `chan=1`/`is_channel`, `lr=`/`lr_key=`; `nativeRooms.ts:53-169`) | Radica invite | Join with the key (below), link a portal |
| `privroom_<ts>_<32 hex>` alone | Radica group id | Link only if the group already added the bridge key (a `room_invite` in `inbox/<bridge key>`); otherwise reply with the bridge key and how to add it in Radica (Info → Add Matrix bridge) |
| `#join_room=…&river_owner=…` | old Radica-wrapped River invite | Refuse, as Radica does ("River invites no longer work") |
| `?invitation=…`, `#river_invite=…`, or bare base58 (decodes as a River `Invitation`) | River invite | As today (§4) |
| `radica:c1:…` contact card, `#user=…` | Radica person | Refuse: names a person, not a room ("send the group's invite link") |

**Command.** The function is `link::classify(&str) -> LinkTarget::{River(Invitation), RadicaInvite{room, key, creator, channel, linked}, RadicaRoom(id)}` in a new `src/link.rs`. Unit tests cover each form, including the shell-iframe form whose origin is `null`. As with River invitations, the message that carried a key is redacted.

**Key.**
- One Radica bridge key per installation, sealed under `radica|bridge` like other keys (§7a).
- `status` prints its public half.
- At start it publishes a profile ("maplesyrup bridge") whose `enc_pub` is the key itself.

**How the bridge joins.** A link only reaches the bridge from someone who can already read the group: an invite holder, or the creator or a moderator through Add Matrix bridge.
- **Inbox (preferred):** the creator or a moderator added the bridge key. The bridge opens its key copy (sealer = `bridges[me]`) and gets the badge and the "🌉 Matrix bridge" tile.
- **Invite link:** the bridge key self-joins with `room_join` and a `key_proof`. This works without the owner, but there is then no badge. The owner cannot add the key as a bridge afterwards without kicking it first (`roomFold.js:130`).
  - So the bridge does **not** use its bridge key for link joins. It uses a per-portal relay member key, and posts an announcement in the group: "This group is now bridged to Matrix room <alias> by maplesyrup".
  - When the owner later adds the bridge key, the bridge switches to it. The relay member leaves.

### 14.3 Identities

**Radica people → Matrix.**
- One Matrix puppet per persona: `@radica_<base32 key>:server`. It needs its own namespace prefix, so the registration gets one more regex.
- Display name `<profile name> (Radica)`; without a profile, `<8 hex> (Radica)`. The avatar comes from the profile data URI, uploaded once and re-uploaded when it changes.
- A puppet is created on its persona's first message or join, and left on `room_leave` or `room_kick`.

**Matrix people → Radica.**
- One Radica persona per Matrix user, global rather than per room, unlike River sockpuppets. Radica identity is per persona, and DMs are persona to persona. Its key is sealed in a new table `radica_personas(matrix_user PK, pubkey UNIQUE, signing_key, profile_hash)`.
- The bridge publishes the persona's profile in its own feed contract: `display_name = "<Matrix name> [matrix]"`, the avatar shrunk to a 64×64 WebP data URI, and `enc_pub` = its key. The owner writes their own feed, so this needs no PoW.
- The profile follows Matrix renames and avatar changes, like River nicknames (§4).
- On a persona's first message in a group, the persona self-joins: `room_join` with its key copy and `key_proof` (the HMAC of the room key, `shared/protocol.js:181`).
- Radica re-keys link-joiners whose `key_proof` checks out, so personas survive kicks of other members.

**Echo suppression.** Ignore Radica entries by the bridge key, relay keys and personas. Ignore Matrix events from `radica_` puppets and the bot. Matrix messages the bridge sends carry `org.radica.bridge {room, msg_id}`, so Radica's own relay bot does not echo them back.

### 14.4 Mapping

| Radica | Matrix |
|---|---|
| `chat` text (markdown subset) | `m.text`, markdown → HTML by ruma |
| `reply_to` | `m.relates_to` reply |
| `chat_edit` (sender's newest wins) | `m.replace` |
| `chat_delete` / `chat_burn` | redaction. Deletes by the creator or a moderator are redacted by the bot. |
| `chat_react` (16 emoji, newest per author/message/emoji) | `m.reaction`. Matrix reactions outside the set are dropped with a one-time notice per room. |
| `@<hex>` | a pill and `m.mentions`. Pills of known people become `@<hex>`, as `format::Person` does for River. |
| `cm1:img` | `m.image` (w/h) |
| `cm1:voice` | `m.audio` with `org.matrix.msc3245.voice` and an MSC1767 waveform |
| `cm1:audio` | `m.audio` |
| `cm1:file` | `m.file` (name, size, mime) |
| `cm1:vnote` | `m.video` (square, duration, thumbnail from the poster) |
| a caption next to media tokens | a separate `m.text` after the media events, all mapped to the one Radica message |
| `private_room.name_encrypted`, `room_info`, `room_avatar` | `m.room.name`, `m.room.topic`, `m.room.avatar`, both ways when the bridge identity is creator or moderator; otherwise Radica → Matrix only |
| `room_pin` | `m.room.pinned_events` |
| `room_join` / `room_leave` / `room_kick` of a persona | the puppet joins, leaves or is kicked. A kicked Matrix user's persona leads to a Matrix kick, as River bans do (§5). |
| Matrix kick or ban | `room_kick` when the bridge identity is creator or moderator. Otherwise a notice that only Radica's creator or moderators can remove people. |

**Media, Radica → Matrix.**
- Fetch the blob, or the FEC manifest and any k shards, from `media-contract` and check its hash. Then decrypt with the token key and upload to the media repo.
- In an encrypted portal the file is re-encrypted as an `EncryptedFile`, as it is for Matrix sends now.

**Media, Matrix → Radica.**
- Download (and decrypt) the file.
- Images are downscaled to ≤1280 px and ≤750 KB, like Radica senders do.
- The file is sealed with a fresh key and PUT as one blob, or as FEC shards plus a manifest for anything up to 25 MiB. Anything larger becomes a link, as River does today with `media_url_base`.
- Radica's own clients scan images on upload (Desert Ant); received media is never scanned. That rule is for Radica's code, not ours. maplesyrup instead has `radica.media = "all" | "files" | "off"` (default `"all"`), and the operator decides. See open question 3.

**Size.** A Radica entry body is at most 64 KiB. Matrix text longer than about 60 KiB after sealing is split like River messages.

**Rate.** Every write grinds 12-bit PoW, which is cheap. There is no time-based limit in any contract.

**Channels.**
- Radica → Matrix needs only read access.
- The Matrix portal is read-only for users (send power level 50) unless the bridge identity is a channel moderator.
- Matrix messages in a read-only portal get a notice.

**Catch-up.** Entries carry `ts`. The `seen` table (keyed `room id`, `entry author:id`) and `last_river_at` work unchanged for Radica, and gaps are reported the same way.

### 14.5 DMs

- A Radica persona DMs a `[matrix]` persona: the bridge sees a `dm_ref` in that persona's `inbox/` and opens a Matrix DM between the Radica person's puppet and the Matrix user. This is like River DMs (§6).
- A Matrix user DMs a `radica_` puppet: the bridge writes to `dm/<pair>`, sealed to the peer's `enc_pub` and device keys (`ui/src/freenet.ts:2662-2680`), and appends a `dm_ref` to `inbox/<peer>`.
- Read receipts in DMs (`chat_read {room, upto}`) map to `m.read` both ways. Typing is not bridged; Radica never sends it over Freenet.
- A Secret Chat request to a persona gets one plain DM back: "Secret Chats cannot cross the bridge."

### 14.6 Code

**New `src/radica/` modules** (an analogue of `river.rs`):
- `log.rs`: contract keys, get/subscribe/update and PUT-if-missing over `freenet-stdlib`'s WebSocket API, entry signing and PoW. `Entry`, `lp`, `entry_msg2` and the PoW check are ported, about 40 lines. Radica's `log-contract` crate pulls in `freenet-stdlib` 0.8, which clashes with our 0.12. Vectors from Radica's own JS keep the port honest.
- `wasm/`: the committed `log.wasm`, `contract.wasm` and `media.wasm` from the same revision, as a flake input. A test checks their BLAKE3 against `ui/src/legacy.ts` `CURRENT`.
- `crypto.rs`:
  - Ed25519 → X25519 conversion (`ed25519-dalek` `to_montgomery`, `x25519-dalek`)
  - `sym:` / `e2e:` sealing with the `aes-gcm` crate
  - `key_proof`
  - key history with trial decryption
- `room.rs`: a port of `foldRoom` and the room parts of `foldChat`.
- `media.rs`:
  - token grammar
  - blob get/put
  - `radica-fec1`, using `reed-solomon-erasure` if it matches freenet-blob's systematic Vandermonde layout over GF(2^8)/0x11d; otherwise a ~100-line port of `fec.js`
- `profile.rs`: the feed contract profile, read and publish (`radica/profile/v4`).

**Shared parts.**
- The Radica side of the bridge is `src/bridge/radica.rs`, a child module of `bridge.rs` with its own portal table, so River code paths stay as they are. Both share `create_portal` (the Matrix room) and the Matrix event plumbing.
- `format.rs` gains the Radica markdown subset and `@<hex>` mentions next to River's tokens.
- `e2ee.rs` and the Matrix side are reused unchanged.

**Schema** (migration 0005, sqlite and postgres):
- `radica_portals(room_id, matrix_room, member_key sealed, via 'bridge'|'link', created_by, last_entry_at, unlinked_at)`. `member_key` is the bridge key for groups that added the bridge, a per-group key for groups joined by link.
- `radica_room_keys(room_id, key_id, room_key sealed, first_seen)`, the key history
- `radica_personas(matrix_user, pubkey, signing_key sealed, profile)` and `radica_puppets(mxid, pubkey, displayname, avatar)`
- `messages`, `reactions` and `seen` are shared with River, keyed by the Radica room id.
- The bridge key lives in `meta` (`radica_bridge_key`, sealed).

**Config.**
```toml
[radica]
app_path = "/v1/contract/web/Ex88TLL48HQPA6CuYQuhc2zKFjcEdUeHbreNBrfVL2Sw/"
puppet_prefix = "radica_"
media = "all"
```

**NixOS.** The module only grows the registration regex. The VM test adds a Radica link.

### 14.7 Tests

**Unit tests.**
- `classify` on every invite form
- sealing, key copies and `key_proof` against vectors produced by Radica's own JS (`attester/src/roomCrypto.js`, `shared/protocol.js`)
- `foldRoom` on recorded room logs
- the media token grammar
- FEC on vectors from freenet-blob `6164cc5`

**e2e** (`tests/e2e/radica.rs`).
- A Radica peer that is not our code: a small Node script (`tests/radica-peer.mjs`) using Radica's `attester/src/freenetLog.js`, `roomCrypto.js` and `shared/*.js` from the pinned revision. It runs against the test Freenet node, creates a group, posts, reacts, uploads media and reads.
- Scenarios:
  - link by invite link and by group id after the bridge was added
  - text, reply, edit, delete and reaction both ways
  - mentions
  - an image and a 2 MiB file (FEC) both ways
  - a kick with key rotation (the persona stays, the kicked person's puppet leaves)
  - a channel as a read-only portal
  - a DM both ways
  - an encrypted portal
  - River and Radica portals side by side

### 14.8 Build order (one commit each)

1. `link::classify` and the River path moved behind it, with no behaviour change.
2. `radica::{log, crypto}` with JS vectors; the WASM flake input; the Node test peer.
3. Fold, the bridge key, linking (inbox and invite link), the announcement and migration 0005. Text from Radica to Matrix.
4. Personas and profiles. Text from Matrix to Radica; echo suppression.
5. Replies, edits, deletes, reactions, mentions and catch-up.
6. Media both ways, including FEC.
7. Room name, topic, avatar, pins, joins, kicks and key rotation; the Matrix kick mapping.
8. Channels.
9. DMs.
10. `create --radica`: a group created and owned by the bridge key, so it is creator. It invites by link and rotates keys on Matrix kicks.
11. Docs and NixOS module; deploy.

### 14.9 Decisions (2026-12-06)

1. **Persona puppets**, not relay lines (§14.3). Radica shows bridged people by their `[matrix]` name suffix and the group's "Bridged to Matrix" badge (bridge key, inbox path).
2. **Images** go to Radica unscanned under `radica.media = "all"` (default); operators can choose `"files"` or `"off"`.
3. **Linking by group id works at once** after "Add Matrix bridge": `link privroom_…` reads the group's own log, where the `room_bridge` entry and the bridge's key copy are, so it needs no inbox. Personas' `inbox/` logs are watched for DM refs (§14.5).
4. **Portals are encrypted**: Radica groups are end-to-end encrypted, so their Matrix rooms are too (like private River rooms); `link --here` needs an encrypted room. Radica's own relay bot does the opposite (unencrypted rooms only) and relies on its badge to warn members.
5. **Long-lived groups** (open): at 10,000 entries the log drops the oldest, possibly the descriptor; the bridge keeps the last descriptor and key history it saw, a Radica client joining later may not.

### 14.10 As built

Where the build differs from the plan above:

- **No Radica crates.** `log-contract` pulls freenet-stdlib 0.8, so entries, PoW and keys are ported (`src/radica/log.rs`). The FEC is a port of freenet-blob's `fec.js` rather than `reed-solomon-erasure`. Both are checked against vectors from Radica's and freenet-blob's own JS.
- **Linking by group id** reads the group's own log, where the `room_bridge` entry and the bridge's key copy are; no inbox is needed. Persona inboxes are watched, for DMs.
- **Own portal table.** Radica portals live in `radica_portals`, and `via` records how the bridge is in the group:
  - `bridge`: added with "Add Matrix bridge";
  - `link`: joined by invite link, with its own key;
  - `owner`: made with `create --radica`.

  DMs have their own table too (`radica_dms`, migration 0006).
- **Channels** stay writable in Matrix. A Matrix user's message reaches the channel only if their persona is a moderator; otherwise the bridge answers with a notice. The planned send power level of 50 was not built, because puppets would have needed power level changes.
- **Media.**
  - Images are not downscaled before they go to Radica. Radica reads chunked images like any other file.
  - Video notes reach Matrix as `m.video`, with the poster frame as the thumbnail.
  - Matrix videos reach Radica as files, because a `vnote` must be a square MP4 of at most 60 s.
- **Read receipts** in DMs go both ways. Continuwuity pushes public read receipts to the appservice (`ephemeral`), and a Matrix user's receipt on a DM message becomes their persona's `chat_read` in the conversation. Radica groups keep read marks in each reader's own inbox, so there is nothing to bridge there. Typing never leaves a Radica browser.
- **Personas.**
  - A persona's DMs (and edits) are sealed to the peer's profile `enc_pub`, with a copy for each device key in the peer's `devices/` log that is not revoked (`encPubsOf`).
  - A Matrix leave writes `room_leave`.
  - `nick` sets a Radica name that the Matrix display name no longer overrides.
- **Subscriptions.** One subscription socket per group and per persona inbox (as River: fine for tens, multiplex for hundreds).
- **River and Radica in one room** (built after first deploy): a Matrix room may hold one River portal and one Radica portal. Each network's puppets count as people to the other network: a River puppet's events go to the Radica handler only, a Radica puppet's to the River handler only. So the relayed copy (from a Radica persona or a River sockpuppet) is the bridge's own on arrival and never comes back. The bot decrypts puppet events in such rooms. Relayed people keep their puppet's name, without ` [matrix]`. `messages` and `reactions` are keyed by portal too (migration 0007), since one Matrix event can stand for a message on each network.

