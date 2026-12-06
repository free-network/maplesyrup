//! Radica chat media (`ui/src/chatMedia.ts`): attachments travel as `[radica-cm1:…]` tokens in the message text. Each
//! file has its own AES-256-GCM key; the sealed blob (`iv ‖ ciphertext ‖ tag`) lives in a media contract named by its
//! BLAKE3 hash. Files over one blob are cut into Reed–Solomon shards (freenet-blob `fec.js`) behind a sealed
//! `radica-fec1` manifest that the token's hash names.
use super::log::Contract;
use super::net::Node;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};

/// `media-contract` `MAX_MEDIA`.
pub const MAX_SEALED: usize = 768 * 1024;
pub const MAX_PLAIN: usize = MAX_SEALED - 28;
/// `MAX_CHAT_FILE_BYTES`.
pub const MAX_FILE: usize = 25 * 1024 * 1024;
const FEC_MAGIC: &str = "radica-fec1\n";
const CHUNKS_MAGIC: &str = "radica-chunks1\n";

pub const IMAGE_MIMES: [&str; 4] = ["image/webp", "image/jpeg", "image/png", "image/gif"];
pub const AUDIO_MIMES: [&str; 6] = ["audio/webm", "audio/ogg", "audio/mp4", "audio/mpeg", "audio/wav", "audio/aac"];
pub const VIDEO_MIMES: [&str; 2] = ["video/mp4", "video/webm"];

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Img { width: u32, height: u32 },
    /// `voice` (a recorded note) or `audio`; waveform: up to 32 levels 0–15.
    Audio { voice: bool, duration: f64, waveform: Vec<u8> },
    File { size: u64, name: String },
    /// A round video note (square MP4, ≤ 60 s), with its poster image.
    Vnote { duration: f64, poster: Option<String> },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub kind: Kind,
    pub mime: String,
    /// Hex BLAKE3 of the sealed blob (or manifest).
    pub hash: String,
    pub key: [u8; 32],
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Token {
    pub fn encode(&self) -> String {
        let (h, k) = (&self.hash, hex::encode(self.key));
        match &self.kind {
            Kind::Img { width, height } => format!("[radica-cm1:img:{}:{h}:{k}:{}x{}]", self.mime, width.min(&9999), height.min(&9999)),
            Kind::File { size, name } => {
                let name: String = name.chars().take(120).collect();
                format!("[radica-cm1:file:{}:{h}:{k}:{size}:{}]", self.mime, hex::encode(if name.is_empty() { "file" } else { &name }))
            }
            Kind::Audio { voice, duration, waveform } => {
                let wf: String = waveform.iter().take(32).map(|v| format!("{:x}", v.min(&15))).collect();
                let kind = if *voice { "voice" } else { "audio" };
                format!("[radica-cm1:{kind}:{}:{h}:{k}:{}{}]", self.mime, dur(duration.clamp(0.0, 3600.0)), if wf.is_empty() { String::new() } else { format!(":{wf}") })
            }
            Kind::Vnote { duration, poster } => format!("[radica-cm1:vnote:{}:{h}:{k}:{}{}]", self.mime, dur(duration.clamp(0.0, 60.0)), poster.as_ref().map(|p| format!(":{p}")).unwrap_or_default()),
        }
    }

    fn parse(kind: &str, mime: &str, hash: &str, key: &str, meta1: &str, meta2: Option<&str>) -> Option<Self> {
        let mime = mime.to_ascii_lowercase();
        let key: [u8; 32] = hex::decode(key).ok()?.try_into().ok()?;
        let duration = |max: f64| meta1.parse::<f64>().ok().filter(|d| d.is_finite() && (0.0..=max).contains(d));
        let kind = match kind.to_ascii_lowercase().as_str() {
            "img" if IMAGE_MIMES.contains(&mime.as_str()) => {
                let (w, h) = meta1.split_once('x').and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?))).unwrap_or((0, 0));
                Kind::Img { width: w, height: h }
            }
            "file" => Kind::File {
                size: meta1.parse().unwrap_or(0),
                name: meta2.and_then(|n| String::from_utf8(hex::decode(n).ok()?).ok()).unwrap_or_else(|| "file".into()),
            },
            k @ ("voice" | "audio") if AUDIO_MIMES.contains(&mime.as_str()) => Kind::Audio {
                voice: k == "voice",
                duration: duration(3600.0)?,
                waveform: meta2.filter(|w| w.len() <= 32).map(|w| w.chars().filter_map(|c| c.to_digit(16).map(|d| d as u8)).collect()).unwrap_or_default(),
            },
            "vnote" if VIDEO_MIMES.contains(&mime.as_str()) => Kind::Vnote { duration: duration(60.0)?, poster: meta2.filter(|p| hex64(p)).map(str::to_ascii_lowercase) },
            _ => return None,
        };
        Some(Self { kind, mime, hash: hash.to_ascii_lowercase(), key })
    }
}

/// A duration as Radica writes it: tenths of a second, without a trailing `.0`.
fn dur(d: f64) -> String {
    let r = (d * 10.0).round() / 10.0;
    if r.fract() == 0.0 { format!("{}", r as u64) } else { format!("{r}") }
}

/// The media tokens of a message and the caption around them (`parseChatMedia`).
pub fn parse(text: &str) -> (Vec<Token>, String) {
    let mut tokens = Vec::new();
    let mut caption = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("[radica-cm1:") {
        let body = &rest[at + "[radica-cm1:".len()..];
        let parsed = body.find(']').and_then(|end| {
            let f: Vec<&str> = body[..end].split(':').collect();
            let ok = (5..=6).contains(&f.len())
                && f[1].bytes().all(|b| b.is_ascii_alphanumeric() || b"/+.-".contains(&b))
                && hex64(f[2])
                && hex64(f[3])
                && f[4].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
                && f.get(5).is_none_or(|m| m.bytes().all(|b| b.is_ascii_hexdigit()));
            ok.then(|| Token::parse(f[0], f[1], f[2], f[3], f[4], f.get(5).copied())).flatten().map(|t| (t, end))
        });
        match parsed {
            Some((t, end)) => {
                caption.push_str(&rest[..at]);
                tokens.push(t);
                rest = &body[end + 1..];
            }
            None => {
                caption.push_str(&rest[..at + 1]);
                rest = &rest[at + 1..];
            }
        }
    }
    caption.push_str(rest);
    if tokens.is_empty() {
        return (tokens, text.to_string());
    }
    (tokens, caption.trim_matches('\n').trim().to_string())
}

fn seal(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let ct = Aes256Gcm::new(key.into()).encrypt(Nonce::from_slice(&iv), plain).expect("AES-GCM encryption cannot fail");
    [&iv[..], &ct].concat()
}

/// A sealed blob's plaintext, if it hashes to `hash` and opens with `key`.
pub fn open(sealed: &[u8], hash: &str, key: &[u8; 32]) -> Option<Vec<u8>> {
    if sealed.len() <= 28 || sealed.len() > MAX_SEALED || blake3::hash(sealed).to_hex().as_str() != hash {
        return None;
    }
    Aes256Gcm::new(key.into()).decrypt(Nonce::from_slice(&sealed[..12]), &sealed[12..]).ok()
}

fn hash_of(sealed: &[u8]) -> String {
    blake3::hash(sealed).to_hex().to_string()
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    k: usize,
    m: usize,
    total: usize,
    shard_size: usize,
    original_size: usize,
    hashes: Vec<String>,
}

/// The blobs to publish for a file, and the (hash, key) its token names (`sealChatMediaChunked`).
pub fn seal_file(plain: &[u8]) -> Result<(Vec<Vec<u8>>, String, [u8; 32])> {
    if plain.is_empty() {
        bail!("the file is empty");
    }
    if plain.len() > MAX_FILE {
        bail!("the file is {} MB, over Radica's {} MB limit", plain.len() / 1024 / 1024, MAX_FILE / 1024 / 1024);
    }
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    if plain.len() <= MAX_PLAIN {
        let sealed = seal(&key, plain);
        let hash = hash_of(&sealed);
        return Ok((vec![sealed], hash, key));
    }
    let (k, m, shard_size, shards) = fec::encode(plain, MAX_PLAIN);
    let mut blobs: Vec<Vec<u8>> = shards.iter().map(|s| seal(&key, s)).collect();
    let manifest = Manifest { k, m, total: k + m, shard_size, original_size: plain.len(), hashes: blobs.iter().map(|b| hash_of(b)).collect() };
    let sealed = seal(&key, format!("{FEC_MAGIC}{}", serde_json::to_string(&manifest)?).as_bytes());
    let hash = hash_of(&sealed);
    blobs.push(sealed);
    Ok((blobs, hash, key))
}

/// Publish a file's blobs; returns what its token names.
pub async fn publish(node: &Node, plain: &[u8]) -> Result<(String, [u8; 32])> {
    let (blobs, hash, key) = seal_file(plain)?;
    for b in blobs {
        let h: [u8; 32] = *blake3::hash(&b).as_bytes();
        let c = Contract::media(&h);
        if node.put(&c, b.clone()).await.is_err() {
            node.put(&c, b).await?; // one retry, as Radica does
        }
    }
    Ok((hash, key))
}

async fn get_blob(node: &Node, hash: &str, key: &[u8; 32]) -> Result<Option<Vec<u8>>> {
    let Some(h) = hex::decode(hash).ok().and_then(|h| <[u8; 32]>::try_from(h).ok()) else { return Ok(None) };
    Ok(node.get(&Contract::media(&h)).await?.and_then(|sealed| open(&sealed, hash, key)))
}

/// A file a token names, following FEC and legacy chunk manifests. `None` if pieces are missing.
pub async fn fetch(node: &Node, hash: &str, key: &[u8; 32]) -> Result<Option<Vec<u8>>> {
    let Some(plain) = get_blob(node, hash, key).await? else { return Ok(None) };
    if let Some(json) = plain.strip_prefix(FEC_MAGIC.as_bytes()) {
        let m: Manifest = serde_json::from_slice(json)?;
        if m.k == 0 || m.hashes.len() != m.k + m.m || m.original_size > MAX_FILE || m.shard_size * m.k < m.original_size {
            bail!("malformed Radica media manifest");
        }
        let mut got = Vec::new();
        for (i, h) in m.hashes.iter().enumerate() {
            if got.len() == m.k {
                break;
            }
            if let Some(s) = get_blob(node, h, key).await?.filter(|s| s.len() == m.shard_size) {
                got.push((i, s));
            }
        }
        return Ok(fec::decode(&got, m.k, m.m, m.shard_size, m.original_size));
    }
    if let Some(list) = plain.strip_prefix(CHUNKS_MAGIC.as_bytes()) {
        let mut out = Vec::new();
        for h in String::from_utf8_lossy(list).lines().map(str::trim).filter(|h| hex64(h)) {
            let Some(part) = get_blob(node, h, key).await? else { return Ok(None) };
            out.extend(part);
            if out.len() > MAX_FILE {
                bail!("Radica chunked file over the size limit");
            }
        }
        return Ok(Some(out));
    }
    Ok(Some(plain))
}

/// Systematic Reed–Solomon over GF(2^8) (polynomial 0x11d), exactly as freenet-blob `src/fec.js` (scobru/freenet-blob
/// 6164cc5): a Vandermonde matrix with rows `r^c`, times the inverse of its top K×K block.
pub mod fec {
    struct Gf {
        exp: [u8; 512],
        log: [u8; 256],
    }

    fn gf() -> &'static Gf {
        static GF: std::sync::OnceLock<Gf> = std::sync::OnceLock::new();
        GF.get_or_init(|| {
            let (mut exp, mut log) = ([0u8; 512], [0u8; 256]);
            let mut x: u16 = 1;
            for i in 0..255 {
                exp[i] = x as u8;
                exp[i + 255] = x as u8;
                log[x as usize] = i as u8;
                x <<= 1;
                if x & 0x100 != 0 {
                    x ^= 0x11d;
                }
            }
            Gf { exp, log }
        })
    }

    fn mul(a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            return 0;
        }
        let g = gf();
        g.exp[g.log[a as usize] as usize + g.log[b as usize] as usize]
    }

    fn inv(a: u8) -> u8 {
        let g = gf();
        g.exp[255 - g.log[a as usize] as usize]
    }

    type Matrix = Vec<Vec<u8>>;

    fn invert(mut a: Matrix) -> Option<Matrix> {
        let n = a.len();
        let mut r: Matrix = (0..n).map(|i| (0..n).map(|j| u8::from(i == j)).collect()).collect();
        for c in 0..n {
            let p = (c..n).find(|&row| a[row][c] != 0)?;
            a.swap(c, p);
            r.swap(c, p);
            let s = inv(a[c][c]);
            for j in 0..n {
                a[c][j] = mul(a[c][j], s);
                r[c][j] = mul(r[c][j], s);
            }
            for row in 0..n {
                if row != c && a[row][c] != 0 {
                    let f = a[row][c];
                    for j in 0..n {
                        a[row][j] ^= mul(f, a[c][j]);
                        r[row][j] ^= mul(f, r[c][j]);
                    }
                }
            }
        }
        Some(r)
    }

    fn generator(k: usize, m: usize) -> Matrix {
        let g = gf();
        let v: Matrix = (0..k + m)
            .map(|alpha| {
                (0..k)
                    .map(|c| match (c, alpha) {
                        (0, _) => 1,
                        (_, 0) => 0,
                        _ => g.exp[(g.log[alpha] as usize * c) % 255],
                    })
                    .collect()
            })
            .collect();
        let top = invert(v[..k].to_vec()).expect("a Vandermonde top block is invertible");
        v.iter().map(|row| (0..k).map(|j| (0..k).fold(0, |s, i| s ^ mul(row[i], top[i][j]))).collect()).collect()
    }

    /// `calculateParityCount`.
    fn parity(k: usize) -> usize {
        if k <= 1 { 1 } else { (k as f64 * 0.33).ceil().clamp(2.0, 64.0) as usize }
    }

    fn combine(rows: &[u8], shards: &[&[u8]], size: usize) -> Vec<u8> {
        let mut out = vec![0u8; size];
        for (coeff, shard) in rows.iter().zip(shards) {
            if *coeff == 0 {
                continue;
            }
            let table: Vec<u8> = (0..=255u8).map(|b| mul(*coeff, b)).collect();
            for (o, b) in out.iter_mut().zip(shard.iter()) {
                *o ^= table[*b as usize];
            }
        }
        out
    }

    /// (k, m, shard size, the k data then m parity shards) for `data` cut at `target` bytes (`encodeFEC`).
    pub fn encode(data: &[u8], target: usize) -> (usize, usize, usize, Vec<Vec<u8>>) {
        let k = data.len().div_ceil(target).max(1);
        let size = data.len().div_ceil(k).max(1);
        let m = parity(k);
        let mut shards: Vec<Vec<u8>> = (0..k)
            .map(|i| {
                let mut s = vec![0u8; size];
                let start = (i * size).min(data.len());
                let end = ((i + 1) * size).min(data.len());
                s[..end - start].copy_from_slice(&data[start..end]);
                s
            })
            .collect();
        let g = generator(k, m);
        let parity: Vec<Vec<u8>> = (0..m).map(|p| combine(&g[k + p], &shards.iter().map(Vec::as_slice).collect::<Vec<_>>(), size)).collect();
        shards.extend(parity);
        (k, m, size, shards)
    }

    /// The original bytes from any k shards `(index, bytes)` (`decodeFEC`).
    pub fn decode(got: &[(usize, Vec<u8>)], k: usize, m: usize, size: usize, original: usize) -> Option<Vec<u8>> {
        if got.len() < k || got.iter().any(|(i, s)| *i >= k + m || s.len() != size) {
            return None;
        }
        let mut data: Vec<Option<&[u8]>> = vec![None; k];
        for (i, s) in got {
            if *i < k {
                data[*i] = Some(s);
            }
        }
        let shards: Vec<Vec<u8>> = if data.iter().all(Option::is_some) {
            data.iter().map(|s| s.unwrap().to_vec()).collect()
        } else {
            let sel = &got[..k];
            let g = generator(k, m);
            let invm = invert(sel.iter().map(|(i, _)| g[*i].clone()).collect())?;
            let ins: Vec<&[u8]> = sel.iter().map(|(_, s)| s.as_slice()).collect();
            invm.iter().map(|row| combine(row, &ins, size)).collect()
        };
        let mut out: Vec<u8> = shards.concat();
        out.truncate(original);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_round_trip_and_parse_like_radica() {
        let key = [7u8; 32];
        let h = "ab".repeat(32);
        let toks = [
            Token { kind: Kind::Img { width: 640, height: 480 }, mime: "image/jpeg".into(), hash: h.clone(), key },
            Token { kind: Kind::Audio { voice: true, duration: 3.5, waveform: vec![1, 15, 0] }, mime: "audio/webm".into(), hash: h.clone(), key },
            Token { kind: Kind::File { size: 12, name: "plan ü.txt".into() }, mime: "text/plain".into(), hash: h.clone(), key },
            Token { kind: Kind::Vnote { duration: 12.0, poster: Some("cd".repeat(32)) }, mime: "video/mp4".into(), hash: h.clone(), key },
        ];
        let text = format!("look {}\n{} done", toks[0].encode(), toks.iter().skip(1).map(Token::encode).collect::<String>());
        let (got, caption) = parse(&text);
        assert_eq!(got, toks);
        assert_eq!(caption, "look \n done");
        assert_eq!(toks[1].encode(), format!("[radica-cm1:voice:audio/webm:{h}:{}:3.5:1f0]", hex::encode(key)));
        assert_eq!(toks[3].encode(), format!("[radica-cm1:vnote:video/mp4:{h}:{}:12:{}]", hex::encode(key), "cd".repeat(32)));
        // Unknown kinds and image MIMEs Radica refuses stay text.
        let odd = format!("[radica-cm1:img:image/bmp:{h}:{}:1x1]", hex::encode(key));
        assert_eq!(parse(&odd), (vec![], odd.clone()));
    }

    #[test]
    fn fec_matches_freenet_blob() {
        // tests/radica/fec.json: freenet-blob fec.js output for a fixed buffer, shard size 1000.
        let v: serde_json::Value = serde_json::from_str(include_str!("../../tests/radica/fec.json")).unwrap();
        let data: Vec<u8> = (0..v["size"].as_u64().unwrap()).map(|i| (i * 7 % 251) as u8).collect();
        let (k, m, size, shards) = fec::encode(&data, 1000);
        assert_eq!((k, m, size), (v["k"].as_u64().unwrap() as usize, v["m"].as_u64().unwrap() as usize, v["shardSize"].as_u64().unwrap() as usize));
        let hashes: Vec<String> = shards.iter().map(|s| blake3::hash(s).to_hex().to_string()).collect();
        assert_eq!(serde_json::json!(hashes), v["shardHashes"]);
        // Any k shards rebuild the data: drop the first m data shards.
        let got: Vec<(usize, Vec<u8>)> = shards.iter().cloned().enumerate().skip(m).collect();
        assert_eq!(fec::decode(&got, k, m, size, data.len()).unwrap(), data);
        // A file over one blob: shards plus a manifest; the token's hash names the manifest.
        let big: Vec<u8> = (0..MAX_PLAIN * 2 + 5).map(|i| i as u8).collect();
        let (blobs, hash, key) = seal_file(&big).unwrap();
        assert_eq!(blobs.len(), 3 + 2 + 1);
        let manifest = open(blobs.last().unwrap(), &hash, &key).unwrap();
        assert!(manifest.starts_with(FEC_MAGIC.as_bytes()));
    }
}
