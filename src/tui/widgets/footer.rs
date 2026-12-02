use crate::tui::app::{App, Screen};
use crate::tui::theme::Theme;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

pub fn render(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let hints = if app.filter_editing {
        format!(" filter: {}  · Enter done · Esc clear ", app.filter_query)
    } else {
        match app.screen {
            Screen::Start => " ↑↓ move · Enter start · q quit ".into(),
            Screen::Scanning => " Esc cancel · q quit ".into(),
            Screen::Results | Screen::Detail => {
                " ↑↓ move · Enter open · Tab pane · / filter · 1-4 sev · g group · s sort · c copy · a all · e export · t tool · i ignore · r rescan · ? help · q quit "
                    .into()
            }
            Screen::Help => " Esc close ".into(),
            Screen::ConfirmExport | Screen::ConfirmIgnore => {
                " Enter/y confirm · Esc/n cancel ".into()
            }
        }
    };

    let mut spans = vec![Span::styled(hints, Style::default().fg(theme.muted))];
    if let Some((msg, _)) = &app.toast {
        spans.push(Span::raw("  "));
        spans.push(Span::styled(
            msg.clone(),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ));
    }

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}
