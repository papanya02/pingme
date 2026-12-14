//! TUI state and rendering. No networking, crypto or storage code lives here:
//! it only displays snapshots produced by `pingme-core` and exposes user intents
//! (compose, accept contact) that the binary executes against the core.

use pingme_core::{
    App, ContactRecord, ContactStatus, DeliveryState, Diagnostics, Direction, MessageRecord,
    Status, MAX_BODY_BYTES,
};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Direction as LayoutDirection, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Text};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Welcome,
    Conversations,
    Network,
    Privacy,
    Tor,
    I2p,
    Diagnostics,
    About,
}

impl Screen {
    pub const ALL: [Screen; 8] = [
        Screen::Welcome,
        Screen::Conversations,
        Screen::Network,
        Screen::Privacy,
        Screen::Tor,
        Screen::I2p,
        Screen::Diagnostics,
        Screen::About,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Screen::Welcome => "Welcome",
            Screen::Conversations => "Conversations",
            Screen::Network => "Network settings",
            Screen::Privacy => "Privacy",
            Screen::Tor => "Tor status",
            Screen::I2p => "I2P status",
            Screen::Diagnostics => "Diagnostics",
            Screen::About => "About",
        }
    }

    fn hotkey(self) -> char {
        match self {
            Screen::Welcome => 'w',
            Screen::Conversations => 'c',
            Screen::Network => 'n',
            Screen::Privacy => 'p',
            Screen::Tor => 't',
            Screen::I2p => 'i',
            Screen::Diagnostics => 'd',
            Screen::About => 'b',
        }
    }

    fn index(self) -> usize {
        Screen::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactView {
    pub fingerprint: String,
    pub display_name: String,
    pub status: ContactStatus,
    pub peer_id: Option<String>,
    pub peer_addr: Option<String>,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageView {
    pub id: String,
    pub direction: Direction,
    pub state: DeliveryState,
    pub body: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingAction {
    Accept(String),
    Reject(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSend {
    pub fingerprint: String,
    pub body: String,
}

pub struct TuiState {
    pub screen: Screen,
    /// `None` when PINGME has not been initialized in the data directory.
    pub status: Option<Status>,
    pub diagnostics: Option<Diagnostics>,
    pub identity_fingerprint: Option<String>,
    pub contacts: Vec<ContactView>,
    pub selected: usize,
    pub messages: Vec<MessageView>,
    pub input: String,
    pub editing: bool,
    pub notice: Option<String>,
    pub should_quit: bool,
    pending_send: Option<PendingSend>,
    pending_action: Option<PendingAction>,
}

impl TuiState {
    pub fn new(status: Option<Status>, diagnostics: Option<Diagnostics>) -> Self {
        let screen = if status.is_some() {
            Screen::Conversations
        } else {
            Screen::Welcome
        };
        TuiState {
            screen,
            identity_fingerprint: status.as_ref().and_then(|s| s.identity_fingerprint.clone()),
            status,
            diagnostics,
            contacts: Vec::new(),
            selected: 0,
            messages: Vec::new(),
            input: String::new(),
            editing: false,
            notice: None,
            should_quit: false,
            pending_send: None,
            pending_action: None,
        }
    }

    /// Build a TUI snapshot from a core application (real identity, contacts, messages).
    pub fn from_app(app: &App) -> pingme_core::Result<Self> {
        let mut state = TuiState::new(Some(app.status()?), Some(app.diagnostics()?));
        state.reload(app)?;
        Ok(state)
    }

    /// Reload contacts and the selected conversation from storage.
    pub fn reload(&mut self, app: &App) -> pingme_core::Result<()> {
        self.status = Some(app.status()?);
        self.diagnostics = Some(app.diagnostics()?);
        self.identity_fingerprint = self
            .status
            .as_ref()
            .and_then(|s| s.identity_fingerprint.clone());
        self.contacts = app.list_contacts()?.into_iter().map(contact_view).collect();
        if self.selected >= self.contacts.len() {
            self.selected = self.contacts.len().saturating_sub(1);
        }
        self.load_messages(app)?;
        Ok(())
    }

    fn load_messages(&mut self, app: &App) -> pingme_core::Result<()> {
        self.messages = match self.contacts.get(self.selected) {
            Some(contact) => app
                .list_messages(&contact.fingerprint)?
                .into_iter()
                .map(message_view)
                .collect(),
            None => Vec::new(),
        };
        Ok(())
    }

    pub fn selected_contact(&self) -> Option<&ContactView> {
        self.contacts.get(self.selected)
    }

    pub fn take_pending_send(&mut self) -> Option<PendingSend> {
        self.pending_send.take()
    }

    pub fn take_pending_action(&mut self) -> Option<PendingAction> {
        self.pending_action.take()
    }

    pub fn set_notice(&mut self, notice: impl Into<String>) {
        self.notice = Some(notice.into());
    }

    /// Handle one key press. Returns `true` when the caller should reload messages and
    /// contacts from the core (selection changed, action requested or send composed).
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if key.kind != KeyEventKind::Press {
            return false;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.should_quit = true;
            return false;
        }

        if self.editing {
            match key.code {
                KeyCode::Esc => {
                    self.editing = false;
                }
                KeyCode::Enter => {
                    let body = self.input.trim().to_owned();
                    if body.is_empty() {
                        self.editing = false;
                        return false;
                    }
                    if let Some(contact) = self.contacts.get(self.selected) {
                        if contact.status != ContactStatus::Accepted {
                            self.notice =
                                Some("accept the contact before sending a message".to_owned());
                            return false;
                        }
                        if body.len() > MAX_BODY_BYTES {
                            self.notice =
                                Some(format!("message is too long (max {MAX_BODY_BYTES} bytes)"));
                            return false;
                        }
                        self.pending_send = Some(PendingSend {
                            fingerprint: contact.fingerprint.clone(),
                            body,
                        });
                        self.input.clear();
                        self.editing = false;
                        return true;
                    }
                }
                KeyCode::Backspace => {
                    self.input.pop();
                }
                KeyCode::Char(ch) if self.input.len() < MAX_BODY_BYTES => {
                    self.input.push(ch);
                }
                KeyCode::Char(_) => {}
                _ => {}
            }
            return false;
        }

        let n = Screen::ALL.len();
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
            KeyCode::Tab => self.screen = Screen::ALL[(self.screen.index() + 1) % n],
            KeyCode::BackTab => self.screen = Screen::ALL[(self.screen.index() + n - 1) % n],
            KeyCode::Enter if self.screen == Screen::Conversations => {
                if self.selected_contact().is_some() {
                    self.editing = true;
                    self.notice = None;
                }
                return false;
            }
            KeyCode::Char(ch) => {
                if self.screen == Screen::Conversations {
                    match ch {
                        'j' | 'J' => return self.select_offset(1),
                        'k' | 'K' => return self.select_offset(-1),
                        'i' | 'I' => {
                            self.editing = true;
                            self.notice = None;
                            return false;
                        }
                        'a' | 'A' => {
                            if let Some(contact) = self.contacts.get(self.selected) {
                                if contact.status == ContactStatus::Pending {
                                    self.pending_action =
                                        Some(PendingAction::Accept(contact.fingerprint.clone()));
                                    return true;
                                }
                                self.notice = Some("contact is not pending".to_owned());
                            }
                            return false;
                        }
                        'r' | 'R' => {
                            if let Some(contact) = self.contacts.get(self.selected) {
                                if contact.status != ContactStatus::Rejected {
                                    self.pending_action =
                                        Some(PendingAction::Reject(contact.fingerprint.clone()));
                                    return true;
                                }
                            }
                            return false;
                        }
                        _ => {}
                    }
                }
                if let Some(s) = Screen::ALL.iter().find(|s| s.hotkey() == ch) {
                    self.screen = *s;
                }
            }
            KeyCode::Down => return self.select_offset(1),
            KeyCode::Up => return self.select_offset(-1),
            _ => {}
        }
        false
    }

    fn select_offset(&mut self, delta: i32) -> bool {
        if self.contacts.is_empty() {
            return false;
        }
        let len = self.contacts.len() as i32;
        let next = (self.selected as i32 + delta).clamp(0, len - 1);
        if next as usize == self.selected {
            return false;
        }
        self.selected = next as usize;
        self.messages.clear();
        true
    }
}

fn contact_view(contact: ContactRecord) -> ContactView {
    ContactView {
        fingerprint: contact.fingerprint,
        display_name: contact.display_name,
        status: contact.status,
        peer_id: contact.peer_id,
        peer_addr: contact.peer_addr,
        verified: contact.verified,
    }
}

fn message_view(message: MessageRecord) -> MessageView {
    MessageView {
        id: message.id,
        direction: message.direction,
        state: message.state,
        body: message.body,
        created_at: message.created_at,
    }
}

fn short(fingerprint: &str) -> &str {
    &fingerprint[..fingerprint.len().min(12)]
}

fn network_label(state: &TuiState) -> String {
    match &state.status {
        Some(s) => {
            let identity = s
                .identity_fingerprint
                .as_deref()
                .map(short)
                .unwrap_or("no identity");
            format!(
                "ID {} | NETWORK: {} | {}",
                identity,
                s.network_mode,
                if s.network_active {
                    "LISTENING"
                } else {
                    "offline"
                }
            )
        }
        None => "NETWORK: not initialized".to_owned(),
    }
}

pub fn draw(frame: &mut Frame, state: &TuiState) {
    let show_input = state.screen == Screen::Conversations;
    let rows = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(if show_input { 3 } else { 0 }),
            Constraint::Length(1),
        ])
        .split(frame.area());

    let header = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([Constraint::Length(8), Constraint::Min(10)])
        .split(rows[0]);
    frame.render_widget(
        Paragraph::new(Line::styled(
            "PINGME",
            Style::new().add_modifier(Modifier::BOLD),
        ))
        .block(Block::new().borders(Borders::TOP | Borders::LEFT | Borders::BOTTOM)),
        header[0],
    );
    frame.render_widget(
        Paragraph::new(network_label(state))
            .right_aligned()
            .block(Block::new().borders(Borders::TOP | Borders::RIGHT | Borders::BOTTOM)),
        header[1],
    );

    draw_body(frame, state, rows[1]);

    if show_input {
        if state.editing {
            frame.render_widget(
                Paragraph::new(format!("> {}", state.input))
                    .block(Block::bordered().title("MESSAGE (Enter: send, Esc: cancel)")),
                rows[2],
            );
        } else {
            frame.render_widget(
                Paragraph::new("i or Enter: compose | j/k: select contact | a: accept | r: reject")
                    .block(Block::bordered().title("MESSAGE INPUT")),
                rows[2],
            );
        }
    }
    let footer = state
        .notice
        .clone()
        .unwrap_or_else(|| "Tab/Shift-Tab: next/prev | w c n p t i d b: jump | q: quit".to_owned());
    frame.render_widget(Paragraph::new(footer), rows[3]);
}

fn draw_body(frame: &mut Frame, state: &TuiState, area: Rect) {
    if state.screen == Screen::Conversations {
        let cols = Layout::default()
            .direction(LayoutDirection::Horizontal)
            .constraints([Constraint::Percentage(32), Constraint::Percentage(68)])
            .split(area);
        let contact_lines: Vec<Line> = if state.contacts.is_empty() {
            vec![
                Line::from("No contacts yet."),
                Line::from(""),
                Line::from("`pingme invite` and share the token,"),
                Line::from("then `pingme add <token>`."),
            ]
        } else {
            state
                .contacts
                .iter()
                .enumerate()
                .map(|(i, contact)| {
                    let marker = if i == state.selected { ">" } else { " " };
                    let status = match contact.status {
                        ContactStatus::Accepted => "",
                        ContactStatus::Pending => " [pending]",
                        ContactStatus::Rejected => " [rejected]",
                    };
                    let badge = if contact.verified { "✓" } else { "✗" };
                    Line::from(format!(
                        "{marker} {badge} {}{status} ({})",
                        contact.display_name,
                        short(&contact.fingerprint)
                    ))
                })
                .collect()
        };
        frame.render_widget(
            Paragraph::new(contact_lines)
                .wrap(Wrap { trim: true })
                .block(Block::bordered().title("CONTACTS / CONVERSATIONS")),
            cols[0],
        );

        let title = match state.selected_contact() {
            Some(contact) => format!("{} ({})", contact.display_name, short(&contact.fingerprint)),
            None => "CURRENT CONVERSATION".to_owned(),
        };
        let lines: Vec<Line> = if state.messages.is_empty() {
            match state.selected_contact() {
                None => vec![Line::from(
                    "No conversation selected. Add a contact to start.",
                )],
                Some(contact) if contact.status != ContactStatus::Accepted => vec![Line::from(
                    "This contact is not accepted. Press `a` to accept it before messaging.",
                )],
                Some(_) => vec![Line::from("No messages yet. Press `i` to compose.")],
            }
        } else {
            let skip = state.messages.len().saturating_sub(200);
            state
                .messages
                .iter()
                .skip(skip)
                .map(|message| {
                    let arrow = match message.direction {
                        Direction::Outgoing => "->",
                        Direction::Incoming => "<-",
                    };
                    Line::from(format!(
                        "{arrow} [{}] {}",
                        message.state.as_str(),
                        message.body
                    ))
                })
                .collect()
        };
        let scroll = state.messages.len().saturating_sub(12) as u16;
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .scroll((scroll, 0))
                .block(Block::bordered().title(title)),
            cols[1],
        );
        return;
    }
    let text = screen_text(state);
    frame.render_widget(
        Paragraph::new(text)
            .wrap(Wrap { trim: false })
            .block(Block::bordered().title(state.screen.title())),
        area,
    );
}

fn screen_text(state: &TuiState) -> Text<'static> {
    let lines: Vec<String> = match state.screen {
        Screen::Welcome => match &state.status {
            None => vec![
                "Welcome to PINGME.".into(),
                String::new(),
                "PINGME is not initialized here. Quit and run `pingme init`.".into(),
            ],
            Some(_) => vec![
                "Welcome to PINGME.".into(),
                String::new(),
                "Your identity is stored locally and is independent from libp2p PeerIds.".into(),
                "Create an invitation with `pingme invite`.".into(),
            ],
        },
        Screen::Network => match &state.status {
            Some(s) => vec![
                format!("Mode: {}", s.network_mode),
                format!("Policy: {}", s.network_mode.description()),
                format!("Node running: {}", s.network_active),
                String::new(),
                "Change it with `pingme net direct`.".into(),
                "Only direct-p2p (with opt-in) has an implemented transport.".into(),
            ],
            None => vec!["Not initialized.".into()],
        },
        Screen::Privacy => {
            let locked = state
                .status
                .as_ref()
                .map(|s| s.database_encrypted_at_rest)
                .unwrap_or(false);
            vec![
                "Direct libp2p transport: TCP + Noise + Yamux, opt-in only.".into(),
                "PINGME adds a Noise XX end-to-end session with identity proofs.".into(),
                "No telemetry or analytics.".into(),
                if locked {
                    "At rest: identity seed and message bodies are encrypted.".into()
                } else {
                    "At rest: NOT encrypted. Use `pingme lock on` to encrypt seed and bodies."
                        .into()
                },
                "Metadata (names, timestamps, delivery states) stays readable.".into(),
                "Tor and I2P are not implemented; failures never fall back to direct.".into(),
            ]
        }
        Screen::Tor => {
            vec!["Tor: not implemented (planned via Arti's public API).".into()]
        }
        Screen::I2p => {
            vec!["I2P: not implemented (planned adapter or separate process).".into()]
        }
        Screen::Diagnostics => match &state.diagnostics {
            Some(d) => vec![
                format!("version: {}", d.version),
                format!("platform: {}/{}", d.os, d.arch),
                format!("schema version: {}", d.schema_version),
                format!(
                    "database encrypted at rest: {}",
                    d.database_encrypted_at_rest
                ),
                format!("identity present: {}", d.identity_present),
                format!("network components active: {}", d.network_components_active),
            ],
            None => vec!["Not initialized.".into()],
        },
        Screen::About => vec![
            format!("PINGME {}", pingme_core::VERSION),
            "Privacy-first peer-to-peer terminal messenger (MIT).".into(),
            "Direct libp2p transport and Snow-based end-to-end sessions.".into(),
        ],
        Screen::Conversations => Vec::new(),
    };
    Text::from(lines.into_iter().map(Line::from).collect::<Vec<_>>())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pingme_core::{Config, NetworkMode};
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::KeyEventState;
    use ratatui::Terminal;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    fn status() -> Status {
        Status {
            version: "0.0.0",
            schema_version: 4,
            network_mode: NetworkMode::TorOnly,
            direct_p2p_opt_in: false,
            created_at_unix: 1,
            identity_fingerprint: Some("a".repeat(64)),
            network_active: false,
            database_encrypted_at_rest: false,
        }
    }

    fn state() -> TuiState {
        TuiState::new(Some(status()), None)
    }

    fn render(state: &TuiState) -> String {
        let mut t = Terminal::new(TestBackend::new(100, 24)).unwrap();
        t.draw(|f| draw(f, state)).unwrap();
        t.backend().to_string()
    }

    #[test]
    fn main_layout_shows_required_regions() {
        let out = render(&state());
        for needle in [
            "PINGME",
            "NETWORK: tor-only",
            "CONTACTS / CONVERSATIONS",
            "CURRENT CONVERSATION",
            "MESSAGE INPUT",
        ] {
            assert!(out.contains(needle), "missing {needle}");
        }
    }

    #[test]
    fn uninitialized_starts_on_welcome() {
        let s = TuiState::new(None, None);
        assert_eq!(s.screen, Screen::Welcome);
        assert!(render(&s).contains("pingme init"));
    }

    #[test]
    fn keyboard_navigation_and_quit() {
        let mut s = state();
        s.handle_key(key(KeyCode::Char('n')));
        assert_eq!(s.screen, Screen::Network);
        s.handle_key(key(KeyCode::Tab));
        assert_eq!(s.screen, Screen::Privacy);
        s.handle_key(key(KeyCode::BackTab));
        s.handle_key(key(KeyCode::BackTab));
        assert_eq!(s.screen, Screen::Conversations);
        assert!(!s.should_quit);
        s.handle_key(key(KeyCode::Char('q')));
        assert!(s.should_quit);
    }

    #[test]
    fn editing_keeps_hotkeys_out_and_composes_a_message() {
        let mut s = state();
        s.contacts = vec![ContactView {
            fingerprint: "b".repeat(64),
            display_name: "Bob".into(),
            status: ContactStatus::Accepted,
            peer_id: None,
            peer_addr: None,
            verified: false,
        }];
        s.handle_key(key(KeyCode::Char('i')));
        assert!(s.editing);
        for ch in "hello".chars() {
            s.handle_key(key(KeyCode::Char(ch)));
        }
        assert_eq!(s.input, "hello");
        assert!(!s.should_quit);
        assert!(s.handle_key(key(KeyCode::Enter)));
        let pending = s.take_pending_send().unwrap();
        assert_eq!(pending.body, "hello");
        assert_eq!(pending.fingerprint, "b".repeat(64));
        assert!(!s.editing);
    }

    #[test]
    fn pending_contact_cannot_be_sent_to() {
        let mut s = state();
        s.contacts = vec![ContactView {
            fingerprint: "c".repeat(64),
            display_name: "Alice".into(),
            status: ContactStatus::Pending,
            peer_id: None,
            peer_addr: None,
            verified: false,
        }];
        s.handle_key(key(KeyCode::Char('i')));
        s.handle_key(key(KeyCode::Char('x')));
        s.handle_key(key(KeyCode::Enter));
        assert!(s.take_pending_send().is_none());
        assert!(s.notice.unwrap().contains("accept"));
    }

    #[test]
    fn every_screen_renders() {
        let mut s = state();
        for screen in Screen::ALL {
            s.screen = screen;
            assert!(render(&s).contains(if screen == Screen::Conversations {
                "CONTACTS / CONVERSATIONS"
            } else {
                screen.title()
            }));
        }
    }

    #[test]
    fn app_backed_state_loads_real_identity() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::init(Config::new(dir.path().join("data"))).unwrap();
        let state = TuiState::from_app(&app).unwrap();
        assert_eq!(
            state.identity_fingerprint.as_deref(),
            Some(app.fingerprint_hex().unwrap().as_str())
        );
        assert_eq!(state.status.unwrap().schema_version, 4);
        assert!(state.contacts.is_empty());
    }
}
