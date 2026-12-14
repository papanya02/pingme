use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::Parser;
use pingme_core::{App, Config, NetworkMode};
use pingme_tui::{draw, PendingAction, TuiState};
use ratatui::crossterm::event::{self, Event};
use tokio::runtime::Runtime;

#[derive(Parser)]
#[command(name = "pingme-tui", version, about = "PINGME terminal UI")]
struct Args {
    /// Data directory (default: $PINGME_DATA_DIR or the platform data dir)
    #[arg(long)]
    data_dir: Option<PathBuf>,
}

fn open_app(args: Args) -> Result<Option<App>, Box<dyn std::error::Error>> {
    let config = Config::load(Config::resolve_data_dir(args.data_dir)?)?;
    if !App::is_initialized(&config) {
        return Ok(None);
    }
    if let Some(passphrase) = std::env::var_os("PINGME_PASSPHRASE") {
        let passphrase = passphrase.to_string_lossy();
        if !passphrase.is_empty() {
            return Ok(Some(App::open_with_passphrase(
                config,
                Some(passphrase.as_ref()),
            )?));
        }
    }
    match App::open(config.clone()) {
        Ok(app) => Ok(Some(app)),
        Err(pingme_core::Error::Storage(pingme_core::StorageError::Locked)) => {
            let passphrase = rpassword::prompt_password("Passphrase: ")?;
            Ok(Some(App::open_with_passphrase(config, Some(&passphrase))?))
        }
        Err(e) => Err(e.into()),
    }
}

fn main() -> std::process::ExitCode {
    // Load before touching the terminal so errors print normally.
    let mut app = match open_app(Args::parse()) {
        Ok(app) => app,
        Err(e) => {
            eprintln!("error: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let mut state = match app.as_ref() {
        Some(app) => match TuiState::from_app(app) {
            Ok(state) => state,
            Err(e) => {
                eprintln!("error: {e}");
                return std::process::ExitCode::FAILURE;
            }
        },
        None => TuiState::new(None, None),
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("error: could not start the async runtime: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };

    // In direct mode with explicit opt-in, start listening so messages can arrive while
    // the TUI is open. No other mode has an implemented transport; the failure is shown.
    if let Some(app) = app.as_mut() {
        if app.config().network_mode == NetworkMode::DirectP2p && app.config().direct_p2p_opt_in {
            match runtime.block_on(app.start_network(None)) {
                Ok(info) => state.set_notice(format!(
                    "listening on {} (peer {})",
                    info.listen_addr, info.peer_id
                )),
                Err(e) => state.set_notice(format!("network not started: {e}")),
            }
            let _ = state.reload(app);
        }
    }

    let mut terminal = ratatui::init();
    let mut last_refresh = Instant::now();
    let result = (|| -> std::io::Result<()> {
        while !state.should_quit {
            terminal.draw(|f| draw(f, &state))?;
            let mut reload = false;
            if event::poll(Duration::from_millis(250))? {
                if let Event::Key(k) = event::read()? {
                    reload = state.handle_key(k);
                }
            }
            if let Some(app) = app.as_mut() {
                reload |= run_pending(app, &runtime, &mut state);
                if last_refresh.elapsed() >= Duration::from_secs(2) {
                    last_refresh = Instant::now();
                    reload = true;
                }
                if reload {
                    if let Err(e) = state.reload(app) {
                        state.set_notice(format!("reload failed: {e}"));
                    }
                }
            }
        }
        Ok(())
    })();
    if let Some(app) = app.as_mut() {
        app.stop_network();
    }
    ratatui::restore();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run_pending(app: &mut App, runtime: &Runtime, state: &mut TuiState) -> bool {
    let mut changed = false;
    if let Some(action) = state.take_pending_action() {
        let outcome = match &action {
            PendingAction::Accept(fingerprint) => app.accept_contact(fingerprint),
            PendingAction::Reject(fingerprint) => app.reject_contact(fingerprint),
        };
        match outcome {
            Ok(()) => state.set_notice(match action {
                PendingAction::Accept(_) => "contact accepted".to_owned(),
                PendingAction::Reject(_) => "contact rejected".to_owned(),
            }),
            Err(e) => state.set_notice(format!("contact update failed: {e}")),
        }
        changed = true;
    }
    if let Some(pending) = state.take_pending_send() {
        if app.network_info().is_none() {
            match runtime.block_on(app.start_network(Some("/ip4/127.0.0.1/tcp/0"))) {
                Ok(info) => state.set_notice(format!(
                    "listening on {} (peer {})",
                    info.listen_addr, info.peer_id
                )),
                Err(e) => {
                    state.set_notice(format!("network not started: {e}"));
                    return true;
                }
            }
        }
        match runtime.block_on(app.send_message(&pending.fingerprint, None, None, &pending.body)) {
            Ok(outcome) if outcome.delivered => {
                state.set_notice(format!("delivered ({} attempt(s))", outcome.attempts));
            }
            Ok(outcome) => state.set_notice(format!(
                "NOT delivered: state {}, attempts {}: {}",
                outcome.message.state.as_str(),
                outcome.attempts,
                outcome.error.as_deref().unwrap_or("unknown error")
            )),
            Err(e) => state.set_notice(format!("send failed: {e}")),
        }
        changed = true;
    }
    changed
}
