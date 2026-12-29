// SPDX-License-Identifier: MIT OR Apache-2.0

//! Discover pre-v7 console commands through local, nonexecuting CLI help.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;
use std::time::Instant;

use mikrotik_qemu_runner::MikrotikDConfig;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tracing::info;

use super::CommandCoverage;
use super::CommandFailure;
use super::CommandFailureKind;
use super::CommandInventory;
use super::CommandOrigin;
use super::DiscoveryStatus;
use super::Probe;
use super::empty_coverage;

/// One serial help path and the API readback approval needed to continue.
type Checkpoint = (String, oneshot::Sender<bool>);

/// Console help is bounded independently of the binary API probe deadline.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Login may wait for `RouterOS` serial terminal detection.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(30);
/// A bounded help query must not stall the whole version audit.
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
/// Quiet time marking the end of a CLI help response.
const READ_IDLE: Duration = Duration::from_millis(90);
/// Property grammar can pause between terminal echo and the help body on v6.
const PROPERTY_READ_IDLE: Duration = Duration::from_millis(300);
/// Bound guest output from each console exchange.
const MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// Limit recursive menu discovery.
const MAX_MENUS: usize = 10_000;
/// Limit nested console paths.
const MAX_DEPTH: usize = 32;

/// Enumerate help without sending Enter on any command path.
///
/// The API checkpoint also keeps the probe connection active during the long
/// v6 console walk. An idle walk previously ended with configured DHCP pools
/// absent, so discovery fails if a checkpoint cannot verify their row count.
pub(super) async fn discover(
    socket: PathBuf,
    config: &MikrotikDConfig,
    username: String,
    password: String,
    probe: &mut Probe<'_>,
    pool_rows_before: Option<usize>,
) -> CommandInventory {
    let router = config.name.clone();
    let version = config.version.as_str().to_owned();
    let (checkpoints, mut pending) = mpsc::unbounded_channel::<Checkpoint>();
    let mut worker = tokio::task::spawn_blocking(move || {
        discover_blocking(&socket, &router, &version, &username, &password, &checkpoints)
    });
    let result = loop {
        tokio::select! {
            result = &mut worker => break result,
            Some((command, reply)) = pending.recv() => {
                let rows = probe.call("/ip/pool/print", &[]).await.ok().map(|rows| rows.len());
                let unchanged = matches!((pool_rows_before, rows), (Some(before), Some(after)) if before == after);
                if !unchanged {
                    info!(router = %config.name, version = config.version.as_str(), command, ?pool_rows_before, ?rows, "serial help changed IP pool rows");
                }
                if reply.send(unchanged).is_err() {
                    info!(router = %config.name, command, "serial discovery stopped before checkpoint reply");
                }
            }
        }
    };
    match result {
        Ok(inventory) => inventory,
        Err(error) => CommandInventory {
            router: config.name.clone(),
            router_os_version: config.version.as_str().to_owned(),
            discovery: DiscoveryStatus::Incomplete,
            discovery_failures: vec![failure("/", CommandFailureKind::Transport, error.to_string())],
            commands: Vec::new(),
        },
    }
}

/// One release-local CLI property grammar, including endpoint-specific failure.
#[derive(Clone)]
pub(in crate::schema_audit) enum LocalPropertyGrammar {
    /// Literal field names advertised by this menu's help.
    Fields(BTreeSet<String>),
    /// This menu's help could not be decoded; other menus can still be inspected.
    Failed(String),
}

/// Local grammar indexed by exact menu path.
type PropertyGrammars = BTreeMap<String, LocalPropertyGrammar>;

/// Inspect multiple menus within one authenticated console session.
pub(in crate::schema_audit) async fn unset_grammars(
    socket: PathBuf,
    username: String,
    password: String,
    menus: Vec<String>,
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    property_grammars(socket, username, password, menus, "unset")
        .await?
        .into_iter()
        .map(|(menu, grammar)| match grammar {
            LocalPropertyGrammar::Fields(fields) => Ok((menu, fields)),
            LocalPropertyGrammar::Failed(message) => Err(format!("{menu}/unset: {message}")),
        })
        .collect()
}

/// Read getter property names through local help without submitting a command.
pub(in crate::schema_audit) async fn getter_grammars(
    socket: PathBuf,
    username: String,
    password: String,
    menus: Vec<String>,
) -> Result<PropertyGrammars, String> {
    property_grammars(socket, username, password, menus, "get").await
}

/// Share bounded console transport, keeping getter and unset entry points explicit.
async fn property_grammars(
    socket: PathBuf,
    username: String,
    password: String,
    menus: Vec<String>,
    operation: &'static str,
) -> Result<PropertyGrammars, String> {
    tokio::task::spawn_blocking(move || {
        let mut console = Console::connect(&socket, &username, &password)?;
        let mut grammars = BTreeMap::new();
        for menu in menus {
            let mut path: Vec<String> = menu.trim_start_matches('/').split('/').map(str::to_owned).collect();
            path.push(operation.into());
            let grammar = match console.property_help(&path) {
                Ok(fields) => LocalPropertyGrammar::Fields(fields),
                Err(message) => LocalPropertyGrammar::Failed(message),
            };
            grammars.insert(menu, grammar);
        }
        Ok(grammars)
    })
    .await
    .map_err(|error| error.to_string())?
}

/// Walk each menu exactly once; a child query also supplies its argument names.
#[allow(
    clippy::too_many_lines,
    reason = "the bounded traversal owns menu state and stops immediately on a failed API checkpoint"
)]
fn discover_blocking(
    socket: &PathBuf,
    router: &str,
    version: &str,
    username: &str,
    password: &str,
    checkpoints: &mpsc::UnboundedSender<Checkpoint>,
) -> CommandInventory {
    let mut inventory = CommandInventory {
        router: router.to_owned(),
        router_os_version: version.to_owned(),
        discovery: DiscoveryStatus::Complete,
        discovery_failures: Vec::new(),
        commands: Vec::new(),
    };
    let mut console = match Console::connect(socket, username, password) {
        Ok(console) => console,
        Err(error) => {
            inventory.discovery = DiscoveryStatus::Incomplete;
            inventory
                .discovery_failures
                .push(failure("/", CommandFailureKind::Authentication, error));
            return inventory;
        }
    };
    let root = match console.help(&[]) {
        Ok(root) => root,
        Err(error) => {
            inventory.discovery = DiscoveryStatus::Incomplete;
            inventory
                .discovery_failures
                .push(failure("/", CommandFailureKind::Transport, error));
            return inventory;
        }
    };
    if !check_config(checkpoints, "/") {
        inventory.discovery_failures.push(failure(
            "/",
            CommandFailureKind::ValueMismatch,
            "serial help could not preserve or verify configured IP pools".to_owned(),
        ));
        inventory.discovery = DiscoveryStatus::Incomplete;
        return inventory;
    }
    let mut pending = vec![(Vec::<String>::new(), root)];
    let mut menus = BTreeSet::new();
    'traversal: while let Some((path, help)) = pending.pop() {
        if !menus.insert(path.clone()) {
            continue;
        }
        if menus.len() > MAX_MENUS || path.len() > MAX_DEPTH {
            inventory.discovery_failures.push(failure(
                &format!("/{}", path.join("/")),
                CommandFailureKind::TraversalLimit,
                format!("serial discovery exceeds {MAX_MENUS} menus or {MAX_DEPTH} levels"),
            ));
            break;
        }
        if menus.len() % 50 == 0 {
            info!(
                router,
                version,
                menus = menus.len(),
                commands = inventory.commands.len(),
                "serial command discovery progressing"
            );
        }
        let mut commands = Vec::new();
        let mut readable_properties = BTreeSet::new();
        for name in help.names.into_iter().filter(|name| name != ".." && name != "/") {
            let mut child = path.clone();
            child.push(name);
            let command = format!("/{}", child.join("/"));
            match console.help(&child) {
                Ok(child_help) if child_help.is_menu => pending.push((child, child_help)),
                Ok(child_help) => {
                    commands.push(discovered_leaf(
                        &mut console,
                        &child,
                        command.clone(),
                        child_help,
                        &mut readable_properties,
                        &mut inventory.discovery_failures,
                    ));
                }
                Err(error) => {
                    inventory
                        .discovery_failures
                        .push(failure(&command, CommandFailureKind::Transport, error));
                }
            }
            if !check_config(checkpoints, &command) {
                inventory.discovery_failures.push(failure(
                    &command,
                    CommandFailureKind::ValueMismatch,
                    "serial help could not preserve or verify configured IP pools".to_owned(),
                ));
                break 'traversal;
            }
        }
        for command in &mut commands {
            if command.command.ends_with("/print") || command.command.ends_with("/get") {
                command.readable_properties.clone_from(&readable_properties);
            }
        }
        inventory.commands.extend(commands);
    }
    if !inventory.discovery_failures.is_empty() {
        inventory.discovery = DiscoveryStatus::Incomplete;
    }
    inventory
        .commands
        .sort_by(|left, right| left.command.cmp(&right.command));
    inventory.commands.dedup_by(|left, right| left.command == right.command);
    inventory
}

/// Continue only after the async API task confirms the seeded pool still exists.
fn check_config(checkpoints: &mpsc::UnboundedSender<Checkpoint>, command: &str) -> bool {
    let (reply, result) = oneshot::channel();
    checkpoints.send((command.to_owned(), reply)).is_ok() && result.blocking_recv().unwrap_or(false)
}

/// Capture command arguments and the two kinds of `value-name` grammar.
fn discovered_leaf(
    console: &mut Console,
    path: &[String],
    command: String,
    help: Help,
    readable_properties: &mut BTreeSet<String>,
    discovery_failures: &mut Vec<CommandFailure>,
) -> CommandCoverage {
    let mut entry = empty_coverage(command, CommandOrigin::Discovered);
    entry.arguments = help.names;
    let leaf = path.last().map(String::as_str);
    if entry.arguments.contains("value-name") && matches!(leaf, Some("get" | "unset")) {
        let properties = console.property_help(path);
        match (leaf, properties) {
            (Some("get"), Ok(properties)) => *readable_properties = properties,
            (Some("unset"), Ok(properties)) => entry.unsettable_properties = properties,
            (Some("get" | "unset"), Err(error)) => {
                discovery_failures.push(failure(&entry.command, CommandFailureKind::Transport, error));
            }
            _ => {}
        }
    }
    entry
}

/// One parsed help page. `..` is the CLI's parent-menu marker.
struct Help {
    /// Child menu or command argument names.
    names: BTreeSet<String>,
    /// Whether this page has the parent-menu marker.
    is_menu: bool,
}

/// Read the guest's serial console without logging credentials or raw output.
struct Console {
    /// Local QEMU serial socket.
    stream: UnixStream,
}

impl Console {
    /// Connect after the QEMU socket appears and authenticate a temporary user.
    fn connect(socket: &PathBuf, username: &str, password: &str) -> Result<Self, String> {
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let stream = loop {
            match UnixStream::connect(socket) {
                Ok(stream) => break stream,
                Err(_) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(100));
                }
                Err(error) => return Err(format!("connect serial socket: {error}")),
            }
        };
        stream
            .set_read_timeout(Some(READ_IDLE))
            .map_err(|error| error.to_string())?;
        let mut console = Self { stream };
        console.send(b"\r")?;
        console.read_until(b"Login:", LOGIN_TIMEOUT)?;
        // Narrow terminal redraws truncate grammar alternatives into ambiguous API names.
        // Use RouterOS login options to keep literal field names intact without executing configuration.
        console.send(format!("{username}+ct1024w\r").as_bytes())?;
        console.read_until(b"Password:", LOGIN_TIMEOUT)?;
        console.send(format!("{password}\r").as_bytes())?;
        // The license prompt appears after the first authenticated CLI login.
        if console.read_until_any(&[b"] >", b"Do you want to see the software license?"], LOGIN_TIMEOUT)? == 1 {
            console.send(b"n\r")?;
            console.read_until(b"] >", LOGIN_TIMEOUT)?;
        }
        Ok(console)
    }

    /// Request help without the Enter key that would execute a command.
    fn help(&mut self, path: &[String]) -> Result<Help, String> {
        let query = if path.is_empty() {
            "?".to_owned()
        } else {
            format!("/{} ?", path.join(" "))
        };
        let output = self.query(&query)?;
        let mut help = parse_help(&output);
        if path.is_empty() {
            help.is_menu = true;
        }
        if help.names.is_empty() && path.is_empty() {
            return Err("console help returned no usable entries".to_owned());
        }
        Ok(help)
    }

    /// Ask the CLI's value-name grammar for readable properties of `get`.
    fn property_help(&mut self, path: &[String]) -> Result<BTreeSet<String>, String> {
        let output = self.query_with_idle(&format!("/{} value-name=?", path.join(" ")), PROPERTY_READ_IDLE)?;
        let mut fields = parse_property_help(&output)?;
        // Question-mark help abbreviates the grammar to five alternatives. Tab completion
        // exposes the remaining literal fields without submitting the command.
        let completion = self.query_with_idle(&format!("/{} value-name=\t\t", path.join(" ")), PROPERTY_READ_IDLE)?;
        fields.extend(parse_property_completion(&completion));
        Ok(fields)
    }

    /// Send a help expression, then clear it without submitting a command.
    fn query(&mut self, expression: &str) -> Result<Vec<u8>, String> {
        self.query_with_idle(expression, READ_IDLE)
    }

    /// Read slow property-help pages through their final quiet interval.
    fn query_with_idle(&mut self, expression: &str, idle: Duration) -> Result<Vec<u8>, String> {
        self.send(expression.as_bytes())?;
        let output = self.read_idle(QUERY_TIMEOUT, idle)?;
        self.send(b"\x03")?;
        self.read_idle(QUERY_TIMEOUT, READ_IDLE)?;
        Ok(output)
    }

    /// Write only the caller's bytes; no command text enters reports or logs.
    fn send(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream.write_all(bytes).map_err(|error| error.to_string())
    }

    /// Wait for one login marker, with a strict maximum transcript size.
    fn read_until(&mut self, marker: &[u8], timeout: Duration) -> Result<(), String> {
        self.read_until_any(&[marker], timeout).map(|_| ())
    }

    /// Return the first recognized login or first-login prompt.
    fn read_until_any(&mut self, markers: &[&[u8]], timeout: Duration) -> Result<usize, String> {
        let deadline = Instant::now() + timeout;
        let mut output = Vec::new();
        while Instant::now() < deadline {
            let mut buffer = [0_u8; 8192];
            match self.stream.read(&mut buffer) {
                Ok(0) => return Err("serial console closed during login".to_owned()),
                Ok(count) => output.extend_from_slice(&buffer[..count]),
                Err(error) if error.kind() == ErrorKind::TimedOut || error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.to_string()),
            }
            for (index, marker) in markers.iter().enumerate() {
                if output.windows(marker.len()).any(|window| window == *marker) {
                    return Ok(index);
                }
            }
            if output.len() > MAX_OUTPUT_BYTES {
                return Err("serial login output exceeded limit".to_owned());
            }
        }
        Err("serial login prompt timed out".to_owned())
    }

    /// Read help and prompt redraws until the output has been quiet briefly.
    fn read_idle(&mut self, timeout: Duration, idle: Duration) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + timeout;
        let mut output = Vec::new();
        let mut last_data = Instant::now();
        while Instant::now() < deadline {
            let mut buffer = [0_u8; 8192];
            match self.stream.read(&mut buffer) {
                Ok(0) => return Err("serial console closed".to_owned()),
                Ok(count) => {
                    output.extend_from_slice(&buffer[..count]);
                    last_data = Instant::now();
                }
                Err(error) if error.kind() == ErrorKind::TimedOut || error.kind() == ErrorKind::WouldBlock => {
                    if !output.is_empty() && last_data.elapsed() >= idle {
                        break;
                    }
                }
                Err(error) => return Err(error.to_string()),
            }
            if output.len() > MAX_OUTPUT_BYTES {
                return Err("serial help output exceeded limit".to_owned());
            }
        }
        if output.is_empty() {
            return Err("serial help produced no output".to_owned());
        }
        Ok(output)
    }
}

/// Extract the CLI's `name -- description` lines, ignoring prompt redraws.
fn parse_help(output: &[u8]) -> Help {
    let plain = strip_terminal_controls(output);
    let text = String::from_utf8_lossy(&plain);
    let names = text
        .split(['\r', '\n'])
        .filter_map(|line| {
            line.trim().split_once(" --").map(|(name, _)| {
                let name = name.trim();
                name.strip_prefix('<')
                    .and_then(|name| name.strip_suffix('>'))
                    .unwrap_or(name)
                    .to_owned()
            })
        })
        .filter(|name| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || "_-./".contains(character))
        })
        .collect::<BTreeSet<_>>();
    let is_menu = names.contains("..");
    Help { names, is_menu }
}

/// Include both explained names and short grammar alternatives.
fn parse_property_names(output: &[u8]) -> BTreeSet<String> {
    let mut names = parse_help(output).names;
    let plain = strip_terminal_controls(output);
    let text = String::from_utf8_lossy(&plain);
    for line in text.split(['\r', '\n']) {
        if let Some((_, alternatives)) = line.split_once("::=") {
            names.extend(
                alternatives
                    .split('|')
                    .map(str::trim)
                    .filter(|name| {
                        !name.is_empty()
                            && *name != "..."
                            && name
                                .chars()
                                .all(|character| character.is_ascii_alphanumeric() || "_-./".contains(character))
                    })
                    .map(str::to_owned),
            );
        }
    }
    names.remove("..");
    names
}

/// Completion rows appear after the first newline; prompt redraws are never field evidence.
fn parse_property_completion(output: &[u8]) -> BTreeSet<String> {
    let plain = strip_terminal_controls(output);
    let text = String::from_utf8_lossy(&plain);
    let Some((_, body)) = text.split_once('\n') else {
        return BTreeSet::new();
    };
    body.split(['\r', '\n'])
        .filter(|line| !line.contains('>') && !line.contains('['))
        .flat_map(str::split_whitespace)
        .filter(|name| {
            name.chars()
                .all(|character| character.is_ascii_alphanumeric() || "_-./".contains(character))
        })
        .map(str::to_owned)
        .collect()
}

/// An empty grammar is complete metadata for menus with no readable fields.
fn parse_property_help(output: &[u8]) -> Result<BTreeSet<String>, String> {
    let names = parse_property_names(output);
    let plain = strip_terminal_controls(output);
    if !names.is_empty()
        || plain
            .windows(b"ValueName ::=".len())
            .any(|window| window == b"ValueName ::=")
    {
        Ok(names)
    } else {
        Err("value-name help returned no readable properties or grammar".to_owned())
    }
}

/// Remove VT color and cursor sequences before parsing help names.
fn strip_terminal_controls(output: &[u8]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(output.len());
    let mut index = 0;
    while index < output.len() {
        if output[index] == 0x1b {
            index += 1;
            if output.get(index) == Some(&b'[') {
                index += 1;
                while index < output.len() && !(0x40..=0x7e).contains(&output[index]) {
                    index += 1;
                }
            }
        } else {
            plain.push(output[index]);
        }
        index += 1;
    }
    plain
}

/// Preserve the exact path but never retain raw guest output or credentials.
fn failure(command: &str, kind: CommandFailureKind, message: String) -> CommandFailure {
    CommandFailure {
        command: command.to_owned(),
        kind,
        message,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io::Read;
    use std::io::Write;
    use std::os::unix::net::UnixListener;
    use std::os::unix::net::UnixStream;
    use std::thread;
    use std::time::Duration;

    use mikrotik_qemu_runner::MikrotikD;
    use mikrotik_qemu_runner::MikrotikDConfig;
    use mikrotik_qemu_runner::RouterOsVersion;

    use super::Console;
    use super::Help;
    use super::discovered_leaf;
    use super::parse_help;
    use super::parse_property_completion;
    use super::parse_property_help;
    use super::parse_property_names;

    #[test]
    fn help_parser_distinguishes_menus_from_command_arguments() {
        let menu = parse_help(
            b"\r\n.. -- go up to ip\r\n\x1b[m\x1b[36maddress\x1b[m\x1b[33m -- \x1b[mManage addresses\r\nprint -- Print\r\n[admin@MikroTik] > /ip ?",
        );
        assert!(menu.is_menu);
        assert!(menu.names.contains("address"));
        let command = parse_help(
            b"\r\nPrint values\r\nwhere -- Filter\r\nwithout-paging -- \r\n<numbers> -- List of item numbers\r\n[admin@MikroTik] > /ip address print ?",
        );
        assert!(!command.is_menu);
        assert!(command.names.contains("without-paging"));
        assert!(command.names.contains("numbers"));
    }

    #[test]
    fn truncated_serial_help_cannot_establish_an_empty_grammar() {
        for reply in [
            b"".as_slice(),
            b"[admin@CHR] > /ip pool get value-name=",
            b"\x1b[31mValueNam\x1b[",
        ] {
            assert!(parse_property_help(reply).is_err());
        }
        assert!(
            parse_property_help(b"\x1b[32mValueName ::=\x1b[0m\r\n")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn value_name_help_supplies_readable_properties_missing_from_print() {
        let names = parse_property_names(
            b"ValueName ::= actual-interface | address | ...\r\n  actual-interface -- Actual interfaces\r\n  broadcast -- Broadcast address\r\n  disabled -- Defines whether item is ignored\r\n",
        );
        assert!(names.contains("actual-interface"));
        assert!(names.contains("broadcast"));
        assert!(names.contains("disabled"));
        assert!(!names.contains("..."));
        assert!(parse_property_help(b"ValueName ::= \r\n").unwrap().is_empty());
        assert!(parse_property_help(b"unrelated console output").is_err());
    }

    #[test]
    fn captured_v6_completions_include_alternatives_omitted_by_question_mark_help() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/chr-v6-property-completion.json")).unwrap();
        assert_eq!(fixture["router_os_version"], "6.49.22");
        for row in fixture["rows"].as_array().unwrap() {
            let fields = parse_property_completion(row["transcript"].as_str().unwrap().as_bytes());
            match row["menu"].as_str().unwrap() {
                "/dude/ros/health" => {
                    assert!(fields.contains("voltage"));
                    assert!(fields.contains("board-temperature3"));
                }
                "/interface/wireless" => {
                    assert!(fields.contains("wps-mode"));
                    assert!(fields.contains("basic-rates-a/g"));
                }
                "/ip/proxy/cache-contents" => {
                    assert_eq!(fields.len(), 6);
                    assert!(fields.contains("uri"));
                }
                menu => panic!("unexpected captured menu {menu}"),
            }
        }
    }

    #[test]
    fn completion_fields_exclude_echo_and_prompt_and_preserve_full_names() {
        let fields = parse_property_completion(b"d\r[audit@R] > /dude ros health get value-name=\r\nboard-temperature1  board-temperature2  voltage\r\n[audit@R] > value-name=");
        assert_eq!(
            fields,
            BTreeSet::from([
                "board-temperature1".into(),
                "board-temperature2".into(),
                "voltage".into()
            ])
        );
        assert!(parse_property_completion(b"[audit@R] > value-name=").is_empty());
    }

    fn reply_to_completion(stream: &mut UnixStream, operation: &str) {
        let completion = format!("/ip address {operation} value-name=\t\t");
        let mut received = vec![0; completion.len()];
        stream.read_exact(&mut received).unwrap();
        assert_eq!(received, completion.as_bytes());
        stream
            .write_all(b"[audit@R] > value-name=\r\naddress  disabled  network\r\n[audit@R] > value-name=")
            .unwrap();
        let mut cancel = [0];
        stream.read_exact(&mut cancel).unwrap();
        assert_eq!(cancel, [3]);
        stream.write_all(b"[audit@R] >").unwrap();
        thread::sleep(Duration::from_millis(150));
    }

    #[test]
    fn serial_help_uses_question_mark_without_executing_command() {
        let socket = std::env::temp_dir().join(format!("chr-help-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&socket).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = [0_u8; 64];
            stream.read_exact(&mut received[..1]).unwrap();
            assert_eq!(&received[..1], b"\r");
            stream.write_all(b"MikroTik Login:").unwrap();
            stream.read_exact(&mut received[..14]).unwrap();
            assert_eq!(&received[..14], b"audit+ct1024w\r");
            stream.write_all(b"Password:").unwrap();
            stream.read_exact(&mut received[..7]).unwrap();
            assert_eq!(&received[..7], b"secret\r");
            stream.write_all(b"Do you want to see the software license?").unwrap();
            stream.read_exact(&mut received[..2]).unwrap();
            assert_eq!(&received[..2], b"n\r");
            stream.write_all(b"[audit@R] >").unwrap();
            stream.read_exact(&mut received[..1]).unwrap();
            assert_eq!(&received[..1], b"?");
            stream.write_all(b"\r\n\x1b[36mip\x1b[m -- IP menu\r\n").unwrap();
            stream.read_exact(&mut received[..1]).unwrap();
            assert_eq!(&received[..1], b"\x03");
            stream.write_all(b"[audit@R] >").unwrap();
            thread::sleep(Duration::from_millis(150));
            stream.read_exact(&mut received[..5]).unwrap();
            assert_eq!(&received[..5], b"/ip ?");
            stream
                .write_all(b"\r\n.. -- go up\r\naddress -- Addresses\r\n")
                .unwrap();
            stream.read_exact(&mut received[..1]).unwrap();
            assert_eq!(&received[..1], b"\x03");
            stream.write_all(b"[audit@R] >").unwrap();
            thread::sleep(Duration::from_millis(150));
            let property_query = b"/ip address get value-name=?";
            stream.read_exact(&mut received[..property_query.len()]).unwrap();
            assert_eq!(&received[..property_query.len()], property_query);
            stream.write_all(b"[audit@R] > /ip address get value").unwrap();
            thread::sleep(Duration::from_millis(150));
            stream
                .write_all(b"-name=\r\nValueName ::= address | ...\r\n  actual-interface -- Interface\r\n")
                .unwrap();
            stream.read_exact(&mut received[..1]).unwrap();
            assert_eq!(&received[..1], b"\x03");
            stream.write_all(b"[audit@R] >").unwrap();
            thread::sleep(Duration::from_millis(150));
            reply_to_completion(&mut stream, "get");
            let unset_query = b"/ip address unset value-name=?";
            stream.read_exact(&mut received[..unset_query.len()]).unwrap();
            assert_eq!(&received[..unset_query.len()], unset_query);
            stream
                .write_all(b"\r\nValueName ::= address | ...\r\n  disabled -- Reset field\r\n")
                .unwrap();
            stream.read_exact(&mut received[..1]).unwrap();
            assert_eq!(&received[..1], b"\x03");
            stream.write_all(b"[audit@R] >").unwrap();
            thread::sleep(Duration::from_millis(150));
            reply_to_completion(&mut stream, "unset");
        });
        let mut console = Console::connect(&socket, "audit", "secret").unwrap();
        let root = console.help(&[]).unwrap();
        assert!(root.names.contains("ip"));
        let menu = console.help(&["ip".to_owned()]).unwrap();
        assert!(menu.is_menu);
        assert!(menu.names.contains("address"));
        let properties = console
            .property_help(&["ip".to_owned(), "address".to_owned(), "get".to_owned()])
            .unwrap();
        assert!(properties.contains("actual-interface"));
        assert!(properties.contains("network"));
        let mut failures = Vec::new();
        let entry = discovered_leaf(
            &mut console,
            &["ip".to_owned(), "address".to_owned(), "unset".to_owned()],
            "/ip/address/unset".to_owned(),
            Help {
                names: BTreeSet::from(["value-name".to_owned()]),
                is_menu: false,
            },
            &mut BTreeSet::new(),
            &mut failures,
        );
        assert!(entry.unsettable_properties.contains("disabled"));
        assert!(failures.is_empty());
        server.join().unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[tokio::test]
    #[ignore = "boots a RouterOS 6.49.10 CHR to verify slow serial property help"]
    async fn oldest_v6_console_screen_property_help_completes() {
        let config = MikrotikDConfig::new("CHR_SCREEN_HELP")
            .with_version(RouterOsVersion::V6_49_10)
            .with_serial_console(true);
        let device = MikrotikD::spawn(&config).await.unwrap();
        let client = device.client().await.unwrap();
        client
            .call(
                "/user/add",
                &[
                    ("name", Some("chr-help-check")),
                    ("group", Some("full")),
                    ("password", Some("temporary-help-check")),
                ],
            )
            .await
            .unwrap();
        let socket = device.serial_socket().unwrap().to_path_buf();
        let properties = tokio::task::spawn_blocking(move || {
            let mut console = Console::connect(&socket, "chr-help-check", "temporary-help-check")?;
            console.property_help(&[
                "system".to_owned(),
                "console".to_owned(),
                "screen".to_owned(),
                "get".to_owned(),
            ])
        })
        .await
        .unwrap()
        .unwrap();
        assert!(!properties.is_empty());
    }
    #[tokio::test]
    #[ignore = "boots a local v6 CHR to inspect Ethernet unset property grammar"]
    async fn v6_ethernet_unset_property_grammar() {
        let config = MikrotikDConfig::new("CHR_ETHERNET_HELP")
            .with_version(RouterOsVersion::V6_49_22)
            .with_serial_console(true);
        let device = MikrotikD::spawn(&config).await.unwrap();
        let client = device.client().await.unwrap();
        client
            .call(
                "/user/add",
                &[
                    ("name", Some("chr-help-check")),
                    ("group", Some("full")),
                    ("password", Some("temporary-help-check")),
                ],
            )
            .await
            .unwrap();
        let socket = device.serial_socket().unwrap().to_path_buf();
        let properties = tokio::task::spawn_blocking(move || {
            let mut console = Console::connect(&socket, "chr-help-check", "temporary-help-check")?;
            console.property_help(&["interface".into(), "ethernet".into(), "unset".into()])
        })
        .await
        .unwrap()
        .unwrap();
        println!("Ethernet unset properties: {properties:?}");
    }
}
