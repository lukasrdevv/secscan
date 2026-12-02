use crate::tui::app::{App, Screen, START_ITEMS};
use crate::tui::theme::Theme;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, Paragraph};
use ratatui::Frame;

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const SPINNER_ASCII: &[&str] = &["|", "/", "-", "\\"];

pub fn render(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_set(theme.border_set())
        .border_style(Style::default().fg(theme.border))
        .title(" start ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if app.screen == Screen::Scanning {
        render_scanning(frame, inner, app, theme);
        return;
    }

    let mut lines = vec![
        Line::from(Span::styled(
            "Choose a scan, then press Enter",
            Style::default().fg(theme.muted),
        )),
        Line::from(""),
    ];
    for (i, item) in START_ITEMS.iter().enumerate() {
        let selected = i == app.start_selected;
        let prefix = if selected { "▸ " } else { "  " };
        let style = if selected {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
                .bg(theme.select_bg)
        } else {
            Style::default().fg(theme.fg)
        };
        lines.push(Line::from(Span::styled(format!("{prefix}{item}"), style)));
    }
    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_scanning(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(3),
            Constraint::Length(2),
            Constraint::Min(1),
        ])
        .split(area);

    let frames = if theme.use_unicode {
        SPINNER
    } else {
        SPINNER_ASCII
    };
    let spin = frames[app.spinner_frame % frames.len()];
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(format!("{spin} "), Style::default().fg(theme.accent)),
            Span::styled("Scanning…", Style::default().fg(theme.fg)),
        ])),
        chunks[0],
    );

    let ratio = app.scan_progress.clamp(0.0, 1.0);
    let gauge = Gauge::default()
        .block(Block::default().borders(Borders::NONE))
        .gauge_style(Style::default().fg(theme.accent).bg(theme.border))
        .ratio(ratio)
        .label(format!("{:.0}%", ratio * 100.0));
    frame.render_widget(gauge, chunks[1]);

    frame.render_widget(
        Paragraph::new(app.scan_message.as_str())
            .style(Style::default().fg(theme.muted))
            .alignment(Alignment::Left),
        chunks[2],
    );
}
