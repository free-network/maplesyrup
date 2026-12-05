//! Bridge bot commands. In a portal they need the `!ms` prefix; in other rooms with the bot none.
use clap::{Parser, Subcommand};

pub const PREFIX: &str = "!ms";

#[derive(Parser, Debug, PartialEq)]
#[command(name = "!ms", no_binary_name = true, disable_version_flag = true, help_template = "{subcommands}")]
pub struct Line {
    #[command(subcommand)]
    pub cmd: Command,
}

#[derive(Subcommand, Debug, PartialEq)]
pub enum Command {
    /// Join a River room with an invitation and bridge it.
    Link {
        invitation: String,
        /// Bridge this Matrix room instead of creating a new one.
        #[arg(long)]
        here: bool,
    },
    /// Create a new River room and bridge it.
    Create {
        #[arg(default_value = "Matrix room")]
        name: Vec<String>,
        /// Bridge this Matrix room instead of creating a new one.
        #[arg(long)]
        here: bool,
        /// A private (encrypted) River room; its Matrix room is end-to-end encrypted too.
        #[arg(long)]
        private: bool,
    },
    /// Mint a River invitation for this portal.
    Invite,
    /// Stop bridging this portal.
    Unlink {
        /// Also ban the Matrix users' River accounts in the River room (permanent).
        #[arg(long)]
        ban: bool,
    },
    /// List your portals.
    List,
    /// Bridge status.
    Status,
    /// Set your River nickname in this portal.
    Nick { name: Vec<String> },
}

/// Parse a message. `Ok(None)` = not a command; `Err(text)` = help or usage error to show the user.
pub fn parse(body: &str, in_portal: bool) -> Result<Option<Command>, String> {
    let body = body.trim();
    let rest = match body.strip_prefix(PREFIX) {
        Some(r) if r.is_empty() || r.starts_with(char::is_whitespace) => r,
        _ if in_portal => return Ok(None),
        _ => body,
    };
    let words = shlex::split(rest).ok_or_else(|| "unbalanced quotes".to_string())?;
    if words.is_empty() {
        return Err(help());
    }
    Line::try_parse_from(words).map(|l| Some(l.cmd)).map_err(|e| e.to_string())
}

pub fn help() -> String {
    use clap::CommandFactory;
    Line::command().render_long_help().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_with_and_without_prefix() {
        assert_eq!(parse("link abc", false).unwrap(), Some(Command::Link { invitation: "abc".into(), here: false }));
        assert_eq!(parse("!ms link --here abc", true).unwrap(), Some(Command::Link { invitation: "abc".into(), here: true }));
        assert_eq!(parse("hello there", true).unwrap(), None);
        assert_eq!(parse("!msfoo", true).unwrap(), None);
        assert_eq!(parse("create My Room", false).unwrap(), Some(Command::Create { name: vec!["My".into(), "Room".into()], here: false, private: false }));
        assert_eq!(parse("create --private Den", false).unwrap(), Some(Command::Create { name: vec!["Den".into()], here: false, private: true }));
        assert_eq!(parse("nick \"Big Bob\"", false).unwrap(), Some(Command::Nick { name: vec!["Big Bob".into()] }));
        assert_eq!(parse("!ms unlink --ban", true).unwrap(), Some(Command::Unlink { ban: true }));
        assert!(parse("bogus", false).is_err());
        assert!(parse("help", false).unwrap_err().contains("link"));
        assert!(parse("!ms", true).unwrap_err().contains("unlink"));
    }
}
