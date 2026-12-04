# Agent notes

- Rust, single crate. Design and rationale: DESIGN.md.
- Schema changes go through new files in both `migrations/sqlite` and `migrations/postgres`; queries use `$1, $2, …` in ascending order (both backends accept that through sqlx `Any`).
- riverctl futures are not `Send`: the bridge core runs on its own current-thread runtime (`bridge::start`).
- `cargo test` runs unit tests. The e2e suite needs `--features e2e` plus `freenet` and continuwuity binaries (`nix develop`); `nix flake check` runs it on SQLite and Postgres.
