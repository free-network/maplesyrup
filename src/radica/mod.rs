//! Radica (scobru/radica, Freenet edition): logs, room crypto and the node client (DESIGN §14).
pub mod crypto;
pub mod log;
pub mod net;
pub mod media;
pub mod profile;
pub mod room;

pub const LOG_WASM: &[u8] = include_bytes!("../../radica-wasm/log.wasm");
pub const FEED_WASM: &[u8] = include_bytes!("../../radica-wasm/contract.wasm");
pub const MEDIA_WASM: &[u8] = include_bytes!("../../radica-wasm/media.wasm");

/// The path Radica is served at; part of every log and feed key (`ui/src/whoiam.ts` `RADICA_APP_PATH`).
pub const DEFAULT_APP_PATH: &str = "/v1/contract/web/Ex88TLL48HQPA6CuYQuhc2zKFjcEdUeHbreNBrfVL2Sw/";

#[cfg(test)]
mod tests {
    #[test]
    fn wasm_is_radicas() {
        // ui/src/legacy.ts CURRENT at scobru/radica ca8547f
        let hash = |b: &[u8]| blake3::hash(b).to_hex().to_string();
        assert_eq!(hash(super::LOG_WASM), "1435c72b0274a050c127e452cb84659516d025c29d2a605053ef1297563e956f");
        assert_eq!(hash(super::FEED_WASM), "e2809fdacbeeccd70a43a9651d6d59b8591a2d35ca0581ef709dd02f17a53367");
        assert_eq!(hash(super::MEDIA_WASM), "393faa96c8109d08700643c3bc419266dce25a0f380db6e16ce4ee6a125d0762");
    }
}
