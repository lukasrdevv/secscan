//! Map crossterm key events to [`AppAction`].

use crate::tui::app::{App, AppAction, Screen};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

pub fn map_key(key: KeyEvent, app: &App) -> AppAction {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return AppAction::Quit;
    }

    if app.filter_editing {
        return match key.code {
            KeyCode::Esc => AppAction::FilterCancel,
            KeyCode::Enter => AppAction::FilterConfirm,
            KeyCode::Backspace => AppAction::FilterBackspace,
            KeyCode::Char(c) => AppAction::FilterChar(c),
            _ => AppAction::None,
        };
    }

    if matches!(
        app.screen,
        Screen::ConfirmExport | Screen::ConfirmIgnore
    ) {
        return match key.code {
            KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                if app.screen == Screen::ConfirmExport {
                    AppAction::ConfirmExport
                } else {
                    AppAction::ConfirmIgnore
                }
            }
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => AppAction::CancelConfirm,
            _ => AppAction::None,
        };
    }

    match key.code {
        KeyCode::Char('q') => AppAction::Quit,
        KeyCode::Esc => AppAction::Esc,
        KeyCode::Up | KeyCode::Char('k') => AppAction::Up,
        KeyCode::Down | KeyCode::Char('j') => AppAction::Down,
        KeyCode::Tab => AppAction::Tab,
        KeyCode::Enter => AppAction::Enter,
        KeyCode::Char('?') => AppAction::Help,
        KeyCode::Char('/') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::FilterStart
        }
        KeyCode::Char('1') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::SeverityFilter(1)
        }
        KeyCode::Char('2') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::SeverityFilter(2)
        }
        KeyCode::Char('3') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::SeverityFilter(3)
        }
        KeyCode::Char('4') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::SeverityFilter(4)
        }
        KeyCode::Char('0') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::SeverityFilter(0)
        }
        KeyCode::Char('g') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::CycleGroup
        }
        KeyCode::Char('s') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::CycleSort
        }
        KeyCode::Char('t') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::CycleTool
        }
        KeyCode::Char('c') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::CopySelected
        }
        KeyCode::Char('a') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::CopyFiltered
        }
        KeyCode::Char('e') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::Export
        }
        KeyCode::Char('i') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::Ignore
        }
        KeyCode::Char('r') if matches!(app.screen, Screen::Results | Screen::Detail) => {
            AppAction::Rescan
        }
        _ => AppAction::None,
    }
}
