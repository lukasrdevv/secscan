use crate::tui::app::App;
use crate::tui::theme::Theme;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

pub fn render(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let counts = app.severity_counts();
    let secrets = app.secret_leak_count();
    let mut spans = Vec::new();

    if let Some(g) = app.grade {
        spans.push(Span::styled(
            format!(" {g} "),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(" grade  ", Style::default().fg(theme.muted)));
    }

    spans.push(badge("crit", counts[0], theme.critical, theme));
    spans.push(Span::raw(" "));
    spans.push(badge("high", counts[1], theme.high, theme));
    spans.push(Span::raw(" "));
    spans.push(badge("med", counts[2], theme.medium, theme));
    spans.push(Span::raw(" "));
    spans.push(badge("low", counts[3], theme.low, theme));

    if secrets > 0 {
        spans.push(Span::raw("  "));
        spans.push(Span::styled(
            format!(
                "{secrets} leaked secret{}",
                if secrets == 1 { "" } else { "s" }
            ),
            Style::default()
                .fg(theme.secret)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let block = Block::default()
        .borders(Borders::ALL)
        .border_set(theme.border_set())
        .border_style(Style::default().fg(theme.border))
        .title(" summary ");
    frame.render_widget(Paragraph::new(Line::from(spans)).block(block), area);
}

fn badge<'a>(label: &'a str, n: usize, color: ratatui::style::Color, theme: &Theme) -> Span<'a> {
    Span::styled(
        format!("[{label} {n}]"),
        Style::default().fg(if n > 0 { color } else { theme.muted }),
    )
}
