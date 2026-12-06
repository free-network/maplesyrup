Radica's contract code, copied unchanged from scobru/radica `ca8547f` `ui/src/wasm/` (MIT). A contract's key depends on
the BLAKE3 of its code, so these must be the bytes Radica ships; `radica::tests::wasm_is_radicas` checks them against
Radica's `ui/src/legacy.ts` `CURRENT`. Update all three together when Radica moves to a new generation.
