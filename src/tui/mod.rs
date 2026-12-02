//! Full-screen terminal UI for secscan (offline, read-only).

mod app;
mod clipboard;
mod config;
mod export;
mod input;
mod scan_job;
mod theme;
mod ui;
mod widgets;

#[cfg(test)]
mod snapshots;

pub use app::{App, AppAction, GroupBy, Pane, ScanKind, Screen, SortBy};
pub use config::{run_wizard, UserConfig};

/// Render the TUI into a string (for mask-safety / snapshot tests).
pub fn render_test_frame(app: &App, width: u16, height: u16) -> String {
    let backend = ratatui::backend::TestBackend::new(width, height);
    let mut terminal = ratatui::Terminal::new(backend).expect("test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw");
    let buffer = terminal.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buffer.cell((x, y)).unwrap().symbol());
        }
        out.push('\n');
    }
    out
}

use crossterm::event::{self, Event, KeyEventKind};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io::{self, IsTerminal, Stdout};
use std::panic;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Whether the TUI should open for this invocation.
pub fn should_open_tui(no_tui: bool, json: bool, sarif: bool) -> bool {
    if no_tui || json || sarif {
        return false;
    }
    io::stdout().is_terminal()
}

/// Run the full-screen TUI for `root`.
pub fn run(root: &Path) -> anyhow::Result<i32> {
    let mut user_cfg = UserConfig::load_or_default();
    if !user_cfg.initialized {
        user_cfg = run_wizard(Some(root))?;
    }

    let root = user_cfg
        .default_folder
        .as_ref()
        .filter(|p| p.is_dir() && (root == Path::new(".") || root.as_os_str().is_empty()))
        .cloned()
        .unwrap_or_else(|| root.to_path_buf());

    let mut app = App::new(root, &user_cfg);
    run_with_app(&mut app)
}

fn run_with_app(app: &mut App) -> anyhow::Result<i32> {
    install_panic_hook();

    let mut stdout = io::stdout();
    enable_raw_mode()?;
    stdout.execute(EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = event_loop(app, &mut terminal);

    // Always restore the terminal.
    let _ = disable_raw_mode();
    let _ = terminal.backend_mut().execute(LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    result
}

fn install_panic_hook() {
    let original = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = out.execute(LeaveAlternateScreen);
        original(info);
    }));
}

fn event_loop(
    app: &mut App,
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
) -> anyhow::Result<i32> {
    let (scan_tx, scan_rx) = mpsc::channel();
    let tick = Duration::from_millis(80);
    let mut last_tick = Instant::now();

    loop {
        terminal.draw(|frame| ui::draw(frame, app))?;

        while let Ok(msg) = scan_rx.try_recv() {
            app.on_scan_message(msg);
        }

        let timeout = tick
            .checked_sub(last_tick.elapsed())
            .unwrap_or(Duration::ZERO);

        if event::poll(timeout)? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    let mapped = input::map_key(key, app);
                    if dispatch(app, mapped, &scan_tx)? {
                        return Ok(app.exit_code);
                    }
                }
                Event::Resize(w, h) => {
                    app.on_resize(w, h);
                }
                _ => {}
            }
        }

        if last_tick.elapsed() >= tick {
            app.on_tick();
            last_tick = Instant::now();
        }
    }
}

fn dispatch(
    app: &mut App,
    action: AppAction,
    scan_tx: &mpsc::Sender<scan_job::ScanMessage>,
) -> anyhow::Result<bool> {
    // Side-effect actions that bypass pure handle, or come from handle follow-ups.
    let action = match action {
        AppAction::Quit => {
            app.exit_code = 0;
            return Ok(true);
        }
        AppAction::CopySelected
        | AppAction::CopyFiltered
        | AppAction::Export
        | AppAction::ConfirmExport
        | AppAction::ConfirmIgnore
        | AppAction::Rescan
        | AppAction::StartScan(_)
        | AppAction::OpenSettings => action,
        other => app.handle(other),
    };

    match action {
        AppAction::Quit => {
            app.exit_code = 0;
            Ok(true)
        }
        AppAction::StartScan(kind) => {
            app.begin_scan(kind);
            let root = app.root.clone();
            let tx = scan_tx.clone();
            std::thread::spawn(move || {
                scan_job::run_scan(root, kind, tx);
            });
            Ok(false)
        }
        AppAction::OpenSettings => {
            let _ = disable_raw_mode();
            let mut out = io::stdout();
            let _ = out.execute(LeaveAlternateScreen);
            match run_wizard(Some(&app.root)) {
                Ok(cfg) => app.apply_user_config(&cfg),
                Err(err) => app.show_toast(format!("config: {err}")),
            }
            let _ = enable_raw_mode();
            let _ = out.execute(EnterAlternateScreen);
            Ok(false)
        }
        AppAction::CopySelected => {
            if let Some(text) = app.selected_fix_prompt() {
                app.note_clipboard(text.clone());
                match clipboard::copy_fix_prompt(&text) {
                    Ok(()) => app.show_toast("Copied ✓".into()),
                    Err(err) => app.show_toast(format!("clipboard: {err}")),
                }
            }
            Ok(false)
        }
        AppAction::CopyFiltered => {
            let text = app.filtered_fix_prompts_grouped();
            if text.is_empty() {
                app.show_toast("Nothing to copy".into());
            } else {
                app.note_clipboard(text.clone());
                match clipboard::copy_fix_prompt(&text) {
                    Ok(()) => app.show_toast("Copied ✓".into()),
                    Err(err) => app.show_toast(format!("clipboard: {err}")),
                }
            }
            Ok(false)
        }
        AppAction::Export | AppAction::ConfirmExport => {
            if app.export_dir.is_empty() {
                app.export_dir = app.root.to_string_lossy().into_owned();
            }
            // Ask for destination folder outside raw mode (also serves as confirmation).
            let _ = disable_raw_mode();
            let mut out = io::stdout();
            let _ = out.execute(LeaveAlternateScreen);
            let chosen = prompt_export_dir(&app.export_dir);
            let _ = enable_raw_mode();
            let _ = out.execute(EnterAlternateScreen);
            match chosen {
                Ok(Some(dir)) => {
                    app.export_dir = dir;
                    match export::export_reports(app) {
                        Ok(dir) => {
                            app.clear_confirm();
                            app.show_toast(format!("Exported to {}", dir.display()));
                        }
                        Err(err) => {
                            app.clear_confirm();
                            app.show_toast(format!("export: {err}"));
                        }
                    }
                }
                Ok(None) => {
                    app.clear_confirm();
                    app.show_toast("Export cancelled".into());
                }
                Err(err) => {
                    app.clear_confirm();
                    app.show_toast(format!("export: {err}"));
                }
            }
            Ok(false)
        }
        AppAction::ConfirmIgnore => {
            match export::add_selected_to_baseline(app) {
                Ok(()) => {
                    app.clear_confirm();
                    app.show_toast("Added to baseline".into());
                }
                Err(err) => app.show_toast(format!("baseline: {err}")),
            }
            Ok(false)
        }
        AppAction::Rescan => {
            if matches!(app.screen, Screen::Results | Screen::Detail) {
                let kind = app.scan_kind;
                app.begin_scan(kind);
                let root = app.root.clone();
                let tx = scan_tx.clone();
                std::thread::spawn(move || {
                    scan_job::run_scan(root, kind, tx);
                });
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn prompt_export_dir(default: &str) -> anyhow::Result<Option<String>> {
    use inquire::{Confirm, Text};
    let path = Text::new("Export folder:")
        .with_default(default)
        .prompt()?;
    if Confirm::new("Write fix-prompts.md, JSON, and SARIF there?")
        .with_default(true)
        .prompt()?
    {
        Ok(Some(path))
    } else {
        Ok(None)
    }
}

/// Resolve the path used when launching the UI.
pub fn resolve_ui_path(path: &str) -> anyhow::Result<PathBuf> {
    crate::validate_scan_path(path).map_err(Into::into)
}
