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
    pub as_token: String,
    pub hs_token: String,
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
        Ok(cfg)
    }

    /// Permission level of a Matrix user: exact user id beats server name.
    pub fn level(&self, user: &str) -> Option<Level> {
        if let Some(l) = self.permissions.get(user) {
            return Some(*l);
        }
        let server = user.split_once(':')?.1;
        self.permissions.get(server).copied()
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
            "id: maplesyrup\nurl: {url}\nas_token: {as_token}\nhs_token: {hs_token}\nsender_localpart: {bot}\nrate_limited: false\nreceive_ephemeral: true\nnamespaces:\n  users:\n    - exclusive: true\n      regex: '@{prefix}.*:{server}'\n    - exclusive: true\n      regex: '@{bot}:{server}'\n  aliases:\n    - exclusive: true\n      regex: '#{prefix}.*:{server}'\n  rooms: []\n",
            as_token = m.as_token,
            hs_token = m.hs_token,
            bot = m.bot_localpart,
            prefix = m.puppet_prefix,
        )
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
    }

    #[test]
    fn example_config_parses_and_unknown_keys_fail() {
        toml::from_str::<Config>(include_str!("../maplesyrup.example.toml")).unwrap();
        let stale = include_str!("../maplesyrup.example.toml").replace("[river]\n", "[river]\nallow_private_rooms = true\n");
        assert!(toml::from_str::<Config>(&stale).unwrap_err().to_string().contains("allow_private_rooms"));
    }
}
