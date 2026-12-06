//! Bridge bot commands. In a portal they need the `!ms` prefix; in other rooms with the bot none.
//! River admins (the room owner and deputies) send their own set in River, always prefixed.
use clap::{Parser, Subcommand};

pub const PREFIX: &str = "!ms";

#[derive(Parser, Debug, PartialEq)]
#[command(
    name = "!ms",
    no_binary_name = true,
    disable_version_flag = true,
    help_template = "{subcommands}\n{after-help}",
    after_help = "In a DM with me, send commands as they are; in a bridged room, start them with !ms.\n`help <command>` (e.g. `help link`) explains a command in full."
)]
pub struct Line {
    #[command(subcommand)]
    pub cmd: Command,
}

#[derive(Subcommand, Debug, PartialEq)]
pub enum Command {
    /// Bridge a River room or a Radica group to Matrix.
    ///
    /// The kind of room is recognised from what you paste:
    ///
    ///   - a River invitation (the base58 text, or a link with ?invitation= or #river_invite=),
    ///     from the room's owner or one of their deputies;
    ///   - a Radica group's invite link (…#join_room=privroom_…&key=…);
    ///   - a Radica group id (privroom_…, from Info → Group ID), once the group's owner or a
    ///     moderator added this bridge (Info → Add Matrix bridge); I tell you the key to add.
    ///
    /// Without --here I create a new Matrix room and invite you. The message with the invitation
    /// is removed afterwards: whoever has it can join the room.
    #[command(verbatim_doc_comment, after_help = "Examples:\n  link 3vQB7B…               a River invitation\n  link #join_room=privroom_…  a Radica invite link\n  !ms link --here privroom_…  this room, for a Radica group that added the bridge")]
    Link {
        /// River invitation, Radica invite link, or Radica group id.
        #[arg(value_name = "INVITATION")]
        invitation: String,
        /// Bridge this Matrix room instead of creating a new one (needs power level 50 for me).
        #[arg(long)]
        here: bool,
    },
    /// Create a new River room (or with --radica a Radica group) and bridge it.
    ///
    /// The bridge owns the new room and I reply with an invitation to share (a River invitation, or a Radica invite
    /// link).
    Create {
        /// The room's name.
        #[arg(default_value = "Matrix room", value_name = "NAME")]
        name: Vec<String>,
        /// Bridge this Matrix room instead of creating a new one.
        #[arg(long)]
        here: bool,
        /// A private (encrypted) River room; its Matrix room is end-to-end encrypted too.
        #[arg(long, conflicts_with = "radica")]
        private: bool,
        /// A Radica group instead of a River room (always end-to-end encrypted, on both sides).
        #[arg(long)]
        radica: bool,
    },
    /// Mint an invitation for this portal: a River invitation, or a Radica invite link.
    ///
    /// Anyone with it can join (and read) the room, so share it only with whom you mean.
    Invite,
    /// Stop bridging this portal (in a room bridged to both River and Radica, say which).
    ///
    /// The bridge's own River members stay in the River room, so linking it again reuses them.
    Unlink {
        /// Also ban the Matrix users' River accounts in the River room (permanent).
        #[arg(long)]
        ban: bool,
        /// In a room bridged to both: unlink only the River room.
        #[arg(long, conflicts_with = "radica")]
        river: bool,
        /// In a room bridged to both: unlink only the Radica group.
        #[arg(long)]
        radica: bool,
    },
    /// List your portals.
    List,
    /// Bridge status: the Freenet node, and your portals (all of them for bridge admins).
    Status,
    /// Set your River nickname in this portal, or your Radica name (one for all Radica groups).
    ///
    /// Without it, your name follows your Matrix display name with " [matrix]" added.
    Nick {
        /// The nickname.
        #[arg(required = true, value_name = "NAME")]
        name: Vec<String>,
    },
}

impl Command {
    /// Changes what is bridged, so in a group room only its admins may send it.
    pub fn needs_room_admin(&self) -> bool {
        matches!(self, Command::Link { .. } | Command::Create { .. } | Command::Invite | Command::Unlink { .. })
    }

    pub fn name(&self) -> &'static str {
        match self {
            Command::Link { .. } => "link",
            Command::Create { .. } => "create",
            Command::Invite => "invite",
            Command::Unlink { .. } => "unlink",
            Command::List => "list",
            Command::Status => "status",
            Command::Nick { .. } => "nick",
        }
    }
}

#[derive(Parser, Debug, PartialEq)]
#[command(name = "!ms", no_binary_name = true, disable_version_flag = true, help_template = "{subcommands}")]
pub struct RiverLine {
    #[command(subcommand)]
    pub cmd: RiverCommand,
}

/// What the owner and deputies of a River room can ask the bridge from inside it.
#[derive(Subcommand, Debug, PartialEq)]
pub enum RiverCommand {
    /// Bridge this River room into a new public Matrix room (when it is not bridged).
    Bridge,
    /// Show the Matrix room this River room is bridged to.
    Status,
    /// Invite a Matrix user (@name:server) into the bridged Matrix room.
    Invite { user: String },
    /// Stop bridging this River room to Matrix.
    Unlink {
        /// Also ban the Matrix users' River accounts in this room (permanent).
        #[arg(long)]
        ban: bool,
    },
}

/// Parse a River message: `Ok(None)` without the `!ms` prefix, `Err(text)` = help or usage error.
pub fn parse_river(body: &str) -> Result<Option<RiverCommand>, String> {
    let Some(rest) = body.trim().strip_prefix(PREFIX).filter(|r| r.is_empty() || r.starts_with(char::is_whitespace)) else {
        return Ok(None);
    };
    let words = words(rest);
    if words.is_empty() {
        return Err(river_help());
    }
    RiverLine::try_parse_from(words).map(|l| Some(l.cmd)).map_err(|e| e.to_string())
}

pub fn river_help() -> String {
    use clap::CommandFactory;
    RiverLine::command().render_long_help().to_string()
}

/// Parse a message. `Ok(None)` = not a command; `Err(text)` = help or usage error to show the user.
pub fn parse(body: &str, in_portal: bool) -> Result<Option<Command>, String> {
    let body = body.trim();
    let rest = match body.strip_prefix(PREFIX) {
        Some(r) if r.is_empty() || r.starts_with(char::is_whitespace) => r,
        _ if in_portal => return Ok(None),
        _ => body,
    };
    let words = words(rest);
    if words.is_empty() {
        return Err(help());
    }
    Line::try_parse_from(words).map(|l| Some(l.cmd)).map_err(|e| e.to_string())
}

/// Words for clap, split on whitespace. No quoting: the arguments that hold spaces (room names,
/// nicknames) take all remaining words, and invitations and links never contain spaces.
fn words(s: &str) -> Vec<&str> {
    s.split_whitespace().collect()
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
        assert_eq!(parse("link #join_room=x&key=y", false).unwrap(), Some(Command::Link { invitation: "#join_room=x&key=y".into(), here: false }));
        assert_eq!(parse("hello there", true).unwrap(), None);
        assert_eq!(parse("!msfoo", true).unwrap(), None);
        assert_eq!(parse("create My Room", false).unwrap(), Some(Command::Create { name: vec!["My".into(), "Room".into()], here: false, private: false, radica: false }));
        assert_eq!(parse("create --private Den", false).unwrap(), Some(Command::Create { name: vec!["Den".into()], here: false, private: true, radica: false }));
        assert_eq!(parse("nick Big  Bob", false).unwrap(), Some(Command::Nick { name: vec!["Big".into(), "Bob".into()] }));
        assert_eq!(parse("!ms unlink --ban", true).unwrap(), Some(Command::Unlink { ban: true, river: false, radica: false }));
        assert!(parse("bogus", false).is_err());
        assert!(parse("help", false).unwrap_err().contains("link"));
        assert!(parse("!ms", true).unwrap_err().contains("unlink"));
    }

    #[test]
    fn river_commands_need_the_prefix() {
        assert_eq!(parse_river("status").unwrap(), None);
        assert_eq!(parse_river("!ms status").unwrap(), Some(RiverCommand::Status));
        assert_eq!(parse_river("!ms invite @a:b.c").unwrap(), Some(RiverCommand::Invite { user: "@a:b.c".into() }));
        assert_eq!(parse_river("!ms unlink --ban").unwrap(), Some(RiverCommand::Unlink { ban: true }));
        assert!(parse_river("!ms").unwrap_err().contains("bridge"));
        assert!(parse_river("!ms link x").is_err(), "Matrix-only commands are not River commands");
    }

    #[test]
    fn room_admin_commands() {
        assert!(Command::Invite.needs_room_admin());
        assert!(!Command::Status.needs_room_admin());
        assert!(!Command::Nick { name: vec![] }.needs_room_admin());
    }
}
