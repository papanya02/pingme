//! TUI state and rendering. No networking, crypto or storage code lives here:
//! it only displays snapshots produced by `pingme-core`.

use pingme_core::{Diagnostics, Status};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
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
            Screen::About => 'a',
        }
    }

    fn index(self) -> usize {
        Screen::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }
}

pub struct TuiState {
    pub screen: Screen,
    /// `None` when PINGME has not been initialized in the data directory.
    pub status: Option<Status>,
    pub diagnostics: Option<Diagnostics>,
    pub should_quit: bool,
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
            status,
            diagnostics,
            should_quit: false,
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        let n = Screen::ALL.len();
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.should_quit = true
            }
            KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
            KeyCode::Tab => self.screen = Screen::ALL[(self.screen.index() + 1) % n],
            KeyCode::BackTab => self.screen = Screen::ALL[(self.screen.index() + n - 1) % n],
            KeyCode::Char(ch) => {
                if let Some(s) = Screen::ALL.iter().find(|s| s.hotkey() == ch) {
                    self.screen = *s;
                }
            }
            _ => {}
        }
    }
}

fn network_label(state: &TuiState) -> String {
    match &state.status {
        Some(s) => format!(
            "NETWORK: {} | OFFLINE (no transport active)",
            s.network_mode
        ),
        None => "NETWORK: not initialized".to_owned(),
    }
}

pub fn draw(frame: &mut Frame, state: &TuiState) {
    let show_input = state.screen == Screen::Conversations;
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(if show_input { 3 } else { 0 }),
            Constraint::Length(1),
        ])
        .split(frame.area());

    let header = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(12), Constraint::Min(10)])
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
        frame.render_widget(
            Paragraph::new("(disabled: messaging is not implemented in this build)")
                .block(Block::bordered().title("MESSAGE INPUT")),
            rows[2],
        );
    }
    frame.render_widget(
        Paragraph::new("Tab/Shift-Tab: next/prev | w c n p t i d a: jump | q: quit"),
        rows[3],
    );
}

fn draw_body(frame: &mut Frame, state: &TuiState, area: Rect) {
    if state.screen == Screen::Conversations {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(30), Constraint::Percentage(70)])
            .split(area);
        frame.render_widget(
            Paragraph::new("No conversations yet.").block(Block::bordered().title("CONVERSATIONS")),
            cols[0],
        );
        frame.render_widget(
            Paragraph::new(
                "Contacts and messaging are not implemented yet (Phase 2/3).\n\
                 Nothing shown here is simulated.",
            )
            .wrap(Wrap { trim: true })
            .block(Block::bordered().title("CURRENT CONVERSATION")),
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
                "Account creation arrives in Phase 2.".into(),
            ],
            Some(_) => vec![
                "Welcome to PINGME.".into(),
                String::new(),
                "Data directory is initialized. Identity, contacts and messaging".into(),
                "are not implemented yet.".into(),
            ],
        },
        Screen::Network => match &state.status {
            Some(s) => vec![
                format!("Mode: {}", s.network_mode),
                format!("Policy: {}", s.network_mode.description()),
                String::new(),
                "Change it with `pingme network set <mode>`.".into(),
                "The policy is recorded only; no transport exists to enforce it yet.".into(),
            ],
            None => vec!["Not initialized.".into()],
        },
        Screen::Privacy => vec![
            "This build makes no network connections and has no background services.".into(),
            "No telemetry or analytics.".into(),
            "No keys, contacts or messages are stored yet.".into(),
            "The local database is NOT encrypted at rest.".into(),
            "No anonymity claims are made: Tor and I2P are not implemented.".into(),
        ],
        Screen::Tor => {
            vec!["Tor: not implemented (planned Phase 6, via Arti's public API).".into()]
        }
        Screen::I2p => {
            vec!["I2P: not implemented (planned Phase 6, adapter or separate process).".into()]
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
                format!("network components active: {}", d.network_components_active),
            ],
            None => vec!["Not initialized.".into()],
        },
        Screen::About => vec![
            format!("PINGME {}", pingme_core::VERSION),
            "Privacy-first peer-to-peer terminal messenger (MIT).".into(),
            "Early development: Phase 1 foundation only.".into(),
        ],
        Screen::Conversations => Vec::new(),
    };
    Text::from(lines.into_iter().map(Line::from).collect::<Vec<_>>())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pingme_core::NetworkMode;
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

    fn state() -> TuiState {
        let status = Status {
            version: "0.0.0",
            schema_version: 1,
            network_mode: NetworkMode::TorOnly,
            direct_p2p_opt_in: false,
            created_at_unix: 1,
            network_active: false,
        };
        TuiState::new(Some(status), None)
    }

    fn render(state: &TuiState) -> String {
        let mut t = Terminal::new(TestBackend::new(90, 20)).unwrap();
        t.draw(|f| draw(f, state)).unwrap();
        t.backend().to_string()
    }

    #[test]
    fn main_layout_shows_required_regions() {
        let out = render(&state());
        for needle in [
            "PINGME",
            "NETWORK: tor-only",
            "CONVERSATIONS",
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
    fn every_screen_renders() {
        let mut s = state();
        for screen in Screen::ALL {
            s.screen = screen;
            assert!(render(&s).contains(if screen == Screen::Conversations {
                "CONVERSATIONS"
            } else {
                screen.title()
            }));
        }
    }
}
