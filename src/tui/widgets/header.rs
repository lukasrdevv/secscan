use crate::tui::app::App;
use crate::tui::theme::Theme;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

pub fn render(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let path = shorten_path(&app.root, area.width.saturating_sub(40) as usize);
    let secs = app.scan_duration.as_secs_f64();
    let meta = if app.files_scanned > 0 || secs > 0.0 {
        format!(" · {} files · {secs:.1}s", app.files_scanned)
    } else {
        String::new()
    };
    let line = Line::from(vec![
        Span::styled(
            " secscan ",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(path, Style::default().fg(theme.fg)),
        Span::styled(meta, Style::default().fg(theme.muted)),
    ]);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_set(theme.border_set())
        .border_style(Style::default().fg(theme.border));
    frame.render_widget(Paragraph::new(line).block(block), area);
}

fn shorten_path(path: &std::path::Path, max: usize) -> String {
    let s = path.display().to_string();
    if max < 8 || s.len() <= max {
        return s;
    }
    let keep = max.saturating_sub(1);
    format!("…{}", &s[s.len().saturating_sub(keep)..])
}
