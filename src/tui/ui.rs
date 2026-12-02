//! Top-level draw for the TUI.

use crate::tui::app::{App, Screen};
use crate::tui::theme::Theme;
use crate::tui::widgets::{
    detail, findings, footer, header, help, start, summary,
};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use ratatui::Frame;

pub fn draw(frame: &mut Frame, app: &App) {
    let theme = Theme::resolve(app.theme, false);
    let area = frame.area();

    match app.screen {
        Screen::Start | Screen::Scanning => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(5),
                    Constraint::Length(2),
                ])
                .split(area);
            header::render(frame, chunks[0], app, &theme);
            start::render(frame, chunks[1], app, &theme);
            footer::render(frame, chunks[2], app, &theme);
        }
        Screen::Results | Screen::ConfirmExport | Screen::ConfirmIgnore => {
            draw_results(frame, area, app, &theme);
            if app.screen == Screen::ConfirmExport {
                draw_confirm(
                    frame,
                    area,
                    &theme,
                    "Export fix-prompts.md, JSON, and SARIF?",
                    &format!("to {}", app.export_dir),
                );
            } else if app.screen == Screen::ConfirmIgnore {
                draw_confirm(
                    frame,
                    area,
                    &theme,
                    "Add selected secret to baseline?",
                    "writes .secscan-baseline.json",
                );
            }
        }
        Screen::Detail => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(5),
                    Constraint::Length(2),
                ])
                .split(area);
            header::render(frame, chunks[0], app, &theme);
            detail::render(frame, chunks[1], app, &theme);
            footer::render(frame, chunks[2], app, &theme);
        }
        Screen::Help => {
            draw_results(frame, area, app, &theme);
            help::render(frame, area, &theme);
        }
    }
}

fn draw_results(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(2),
        ])
        .split(area);

    header::render(frame, chunks[0], app, theme);
    summary::render(frame, chunks[1], app, theme);

    if app.narrow {
        findings::render(frame, chunks[2], app, theme);
    } else {
        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
            .split(chunks[2]);
        findings::render(frame, panes[0], app, theme);
        detail::render(frame, panes[1], app, theme);
    }

    footer::render(frame, chunks[3], app, theme);
}

fn draw_confirm(frame: &mut Frame, area: Rect, theme: &Theme, title: &str, detail: &str) {
    let width = area.width.clamp(30, 60);
    let height = 7u16;
    let x = area.x + (area.width.saturating_sub(width)) / 2;
    let y = area.y + (area.height.saturating_sub(height)) / 2;
    let rect = Rect::new(x, y, width, height);
    frame.render_widget(Clear, rect);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_set(theme.border_set())
        .border_style(ratatui::style::Style::default().fg(theme.accent))
        .title(" confirm ");
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    let text = format!("{title}\n{detail}\n\nEnter/y confirm · Esc/n cancel");
    frame.render_widget(
        Paragraph::new(text).style(ratatui::style::Style::default().fg(theme.fg)),
        inner,
    );
}
