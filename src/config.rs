use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

// Unknown keys are errors, so a misspelt or retired option is not silently ignored.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub matrix: MatrixConfig,
    pub river: RiverConfig,
    /// sqlx URL: `sqlite://path?mode=rwc` or `postgres://…`.
    pub database: String,
    pub keys: KeysConfig,
    /// Server name or full user id → level. Anyone unmatched is refused.
    #[serde(default)]
    pub permissions: HashMap<String, Level>,
    /// riverctl keeps its contract-pointer floor here, and `crypto/` the sealed Matrix
    /// encryption stores.
    pub data_dir: PathBuf,
    #[serde(default)]
    pub encryption: EncryptionConfig,
    #[serde(default)]
    pub radica: RadicaConfig,
}

/// Radica (scobru/radica) groups, on the same Freenet node as River (DESIGN §14).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RadicaConfig {
    /// The path Radica is opened at; part of every Radica contract key, so it must match the Radica users'.
    #[serde(default = "default_radica_app")]
    pub app_path: String,
    /// Matrix puppets of Radica people are `@<prefix><key>:server`.
    #[serde(default = "default_radica_prefix")]
    pub puppet_prefix: String,
    /// What Matrix media reaches Radica as files: `all`, `files` (no images), or `off` (links only).
    #[serde(default)]
    pub media: RadicaMedia,
}

impl Default for RadicaConfig {
    fn default() -> Self {
        Self { app_path: default_radica_app(), puppet_prefix: default_radica_prefix(), media: RadicaMedia::default() }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RadicaMedia {
    #[default]
    All,
    Files,
    Off,
}

fn default_radica_app() -> String {
    crate::radica::DEFAULT_APP_PATH.into()
}
fn default_radica_prefix() -> String {
    "radica_".into()
}

/// End-to-end encryption of Matrix rooms. Encrypted rooms are always bridged; this decides
/// whether the rooms the bridge creates start encrypted.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionConfig {
    #[serde(default)]
    pub default: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixConfig {
    pub homeserver_url: String,
    pub server_name: String,
    /// Appservice tokens, inline or read from `*_file` (keeps them out of world-readable configs,
    /// e.g. the Nix store). Exactly one of each pair.
    #[serde(default)]
    pub as_token: String,
    #[serde(default)]
    pub hs_token: String,
    pub as_token_file: Option<PathBuf>,
    pub hs_token_file: Option<PathBuf>,
    /// Address the appservice HTTP server binds to.
    pub listen: String,
    #[serde(default = "default_bot")]
    pub bot_localpart: String,
    #[serde(default = "default_prefix")]
    pub puppet_prefix: String,
    /// Public URL of this bridge's `listen` address (behind a reverse proxy, only
    /// `/_maplesyrup/media/` needs exposing). Matrix files reach River as signed links under it;
    /// without it, River sees file names only.
    pub media_url_base: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiverConfig {
    pub node_url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysConfig {
    pub source: KeySource,
}

/// Where the master key comes from. One variant today; TPM later.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeySource {
    File(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    User,
    Admin,
}

fn default_bot() -> String {
    "maplesyrup".into()
}
fn default_prefix() -> String {
    "river_".into()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        // Relative paths are relative to the config file, not the cwd.
        let base = path.parent().unwrap_or(Path::new("."));
        cfg.data_dir = base.join(&cfg.data_dir);
        let KeySource::File(p) = &mut cfg.keys.source;
        *p = base.join(&*p);
        let m = &mut cfg.matrix;
        m.as_token = token(std::mem::take(&mut m.as_token), m.as_token_file.as_deref(), "as_token", base)?;
        m.hs_token = token(std::mem::take(&mut m.hs_token), m.hs_token_file.as_deref(), "hs_token", base)?;
        Ok(cfg)
    }

    /// Permission level of a Matrix user: exact user id beats server name beats `"*"` (any server).
    pub fn level(&self, user: &str) -> Option<Level> {
        if let Some(l) = self.permissions.get(user) {
            return Some(*l);
        }
        let server = user.split_once(':')?.1;
        self.permissions.get(server).or_else(|| self.permissions.get("*")).copied()
    }

    pub fn bot_mxid(&self) -> String {
        format!("@{}:{}", self.matrix.bot_localpart, self.matrix.server_name)
    }

    /// Appservice registration YAML for the homeserver.
    pub fn registration_yaml(&self) -> String {
        let m = &self.matrix;
        let url = format!("http://{}", m.listen);
        let server = regex_escape(&m.server_name);
        format!(
            "id: maplesyrup\nurl: {url}\nas_token: {as_token}\nhs_token: {hs_token}\nsender_localpart: {bot}\nrate_limited: false\nreceive_ephemeral: true\nnamespaces:\n  users:\n    - exclusive: true\n      regex: '@{prefix}.*:{server}'\n    - exclusive: true\n      regex: '@{radica}.*:{server}'\n    - exclusive: true\n      regex: '@{bot}:{server}'\n  aliases:\n    - exclusive: true\n      regex: '#{prefix}.*:{server}'\n    - exclusive: true\n      regex: '#{radica}.*:{server}'\n  rooms: []\n",
            as_token = m.as_token,
            hs_token = m.hs_token,
            bot = m.bot_localpart,
            prefix = m.puppet_prefix,
            radica = self.radica.puppet_prefix,
        )
    }
}

/// A token given inline or as `<name>_file`, exactly one of the two.
fn token(inline: String, file: Option<&Path>, name: &str, base: &Path) -> Result<String> {
    match (inline.is_empty(), file) {
        (false, None) => Ok(inline),
        (true, Some(f)) => {
            let f = base.join(f);
            let t = std::fs::read_to_string(&f).with_context(|| format!("reading {name}_file {}", f.display()))?.trim().to_string();
            anyhow::ensure!(!t.is_empty(), "{name}_file {} is empty", f.display());
            Ok(t)
        }
        (false, Some(_)) => anyhow::bail!("[matrix] sets both {name} and {name}_file; keep one"),
        (true, None) => anyhow::bail!("[matrix] needs {name} or {name}_file"),
    }
}

fn regex_escape(s: &str) -> String {
    s.chars().fold(String::new(), |mut o, c| {
        if !c.is_ascii_alphanumeric() && c != '-' && c != '_' {
            o.push('\\');
        }
        o.push(c);
        o
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_resolves_levels() {
        let cfg: Config = toml::from_str(
            r#"
database = "sqlite::memory:"
data_dir = "data"
[matrix]
homeserver_url = "http://localhost:6167"
server_name = "example.org"
as_token = "a"
hs_token = "h"
listen = "127.0.0.1:29330"
[river]
node_url = "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native"
[keys]
source = { file = "master.key" }
[permissions]
"example.org" = "user"
"@root:other.org" = "admin"
"#,
        )
        .unwrap();
        assert_eq!(cfg.level("@a:example.org"), Some(Level::User));
        assert_eq!(cfg.level("@root:other.org"), Some(Level::Admin));
        assert_eq!(cfg.level("@x:other.org"), None);
        assert_eq!(cfg.bot_mxid(), "@maplesyrup:example.org");
        assert!(cfg.registration_yaml().contains(r"'@river_.*:example\.org'"));
        assert!(cfg.registration_yaml().contains(r"'@radica_.*:example\.org'"));

        let mut open = cfg;
        open.permissions.insert("*".into(), Level::User);
        assert_eq!(open.level("@x:other.org"), Some(Level::User));
        assert_eq!(open.level("@root:other.org"), Some(Level::Admin));
    }

    #[test]
    fn tokens_from_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("as"), "secret-as\n").unwrap();
        std::fs::write(dir.path().join("hs"), "secret-hs").unwrap();
        let base = include_str!("../maplesyrup.example.toml");
        let write = |text: String| {
            let p = dir.path().join("c.toml");
            std::fs::write(&p, text).unwrap();
            Config::load(&p)
        };
        let files = base.replace("as_token = \"change-me-as\"", "as_token_file = \"as\"").replace("hs_token = \"change-me-hs\"", "hs_token_file = \"hs\"");
        let cfg = write(files.clone()).unwrap();
        assert_eq!((cfg.matrix.as_token.as_str(), cfg.matrix.hs_token.as_str()), ("secret-as", "secret-hs"));
        assert!(write(files.replace("as_token_file", "as_token = \"x\"\nas_token_file")).unwrap_err().to_string().contains("both"));
        assert!(write(base.replace("as_token = \"change-me-as\"", "")).unwrap_err().to_string().contains("needs as_token"));
    }

    #[test]
    fn example_config_parses_and_unknown_keys_fail() {
        toml::from_str::<Config>(include_str!("../maplesyrup.example.toml")).unwrap();
        let stale = include_str!("../maplesyrup.example.toml").replace("[river]\n", "[river]\nallow_private_rooms = true\n");
        assert!(toml::from_str::<Config>(&stale).unwrap_err().to_string().contains("allow_private_rooms"));
    }
}
