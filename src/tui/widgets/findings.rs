use crate::tui::app::{App, GroupBy, Pane};
use crate::tui::theme::Theme;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState};
use ratatui::Frame;

pub fn render(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let title = match app.group_by {
        GroupBy::Flat => " findings ",
        GroupBy::File => " findings · by file ",
        GroupBy::Rule => " findings · by rule ",
    };
    let focused = app.pane == Pane::List || app.narrow;
    let border = if focused { theme.accent } else { theme.border };

    let items: Vec<ListItem> = app
        .visible
        .iter()
        .enumerate()
        .map(|(vis_i, &fi)| {
            let f = &app.findings[fi];
            let sev = format!("{:<4}", sev_short(f.severity));
            let selected = vis_i == app.selected;
            let marker = if selected { "▸ " } else { "  " };
            let file = truncate(&format!("{}:{}", f.file, f.line), 28);
            let line = Line::from(vec![
                Span::styled(marker, Style::default().fg(theme.accent)),
                Span::styled(sev, theme.severity_style(f.severity)),
                Span::raw(" "),
                Span::styled(&f.rule_id, Style::default().fg(theme.fg)),
                Span::raw("  "),
                Span::styled(file, Style::default().fg(theme.muted)),
            ]);
            let style = if selected {
                Style::default().bg(theme.select_bg)
            } else {
                Style::default()
            };
            ListItem::new(line).style(style)
        })
        .collect();

    let mut state = ListState::default();
    if !app.visible.is_empty() {
        state.select(Some(app.selected));
    }

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_set(theme.border_set())
            .border_style(Style::default().fg(border).add_modifier(if focused {
                Modifier::BOLD
            } else {
                Modifier::empty()
            }))
            .title(title),
    );
    frame.render_stateful_widget(list, area, &mut state);
}

fn sev_short(s: crate::severity::Severity) -> &'static str {
    match s {
        crate::severity::Severity::Critical => "CRIT",
        crate::severity::Severity::High => "HIGH",
        crate::severity::Severity::Medium => "MED",
        crate::severity::Severity::Low => "LOW",
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
    }
}
