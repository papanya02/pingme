use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use pingme_core::{App, Config};
use pingme_tui::{draw, TuiState};
use ratatui::crossterm::event::{self, Event};

#[derive(Parser)]
#[command(name = "pingme-tui", version, about = "PINGME terminal UI")]
struct Args {
    /// Data directory (default: $PINGME_DATA_DIR or the platform data dir)
    #[arg(long)]
    data_dir: Option<PathBuf>,
}

fn load_state(args: Args) -> Result<TuiState, Box<dyn std::error::Error>> {
    let config = Config::load(Config::resolve_data_dir(args.data_dir)?)?;
    if !App::is_initialized(&config) {
        return Ok(TuiState::new(None, None));
    }
    let app = App::open(config)?;
    Ok(TuiState::new(Some(app.status()?), Some(app.diagnostics()?)))
}

fn main() -> std::process::ExitCode {
    // Load before touching the terminal so errors print normally.
    let mut state = match load_state(Args::parse()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    // `ratatui::init` installs a panic hook that restores the terminal.
    let mut terminal = ratatui::init();
    let result = (|| -> std::io::Result<()> {
        while !state.should_quit {
            terminal.draw(|f| draw(f, &state))?;
            if event::poll(Duration::from_millis(250))? {
                if let Event::Key(k) = event::read()? {
                    state.handle_key(k);
                }
            }
        }
        Ok(())
    })();
    ratatui::restore();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
