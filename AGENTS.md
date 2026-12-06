# Agent notes

- Rust, single crate. Design and rationale: DESIGN.md.
- Schema changes go through new files in both `migrations/sqlite` and `migrations/postgres`; queries use `$1, $2, …` in ascending order (both backends accept that through sqlx `Any`).
- riverctl futures are not `Send`: the bridge core runs on its own current-thread runtime (`bridge::start`).
- `cargo test` runs unit tests. The e2e suite needs `--features e2e` plus `freenet` and continuwuity binaries (`nix develop`); `nix flake check` runs it on SQLite and Postgres.
- End-to-end encryption lives in `src/e2ee.rs` (matrix-sdk-crypto, one identity per bridged Matrix user, fed by a masqueraded `/sync`); private River rooms in `src/river.rs` (`RoomAccess`, `seal_body`). DESIGN.md §7b has the why.
- The e2e suite uses `matrix-sdk` as an encrypting client; its futures need `#![recursion_limit = "256"]` in `tests/e2e/main.rs`.

## Skills

- [maplesyrup-update](.agents/skills/maplesyrup-update/SKILL.md): deploy to production (maplesyrup.space on incus atlas:freenet-prod-mkg via free-network/nixos-infra).
