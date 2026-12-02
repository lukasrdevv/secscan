use crate::tui::theme::Theme;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use ratatui::Frame;

const HELP: &str = "\
secscan keys

  ↑/↓ or j/k   move selection
  Tab          switch list / detail
  Enter        open detail (narrow) / focus
  Esc          back
  /            filter findings
  1-4          severity filter (crit/high/med/low)
  0            clear severity filter
  g            group by file → rule → flat
  s            sort severity → file → rule
  t            cycle fix-prompt tool
  c            copy selected fix prompt
  a            copy all (grouped) for filter
  e            export reports (confirm)
  i            ignore secret → baseline
  r            rescan
  ?            this help
  q / Ctrl+C   quit

Secrets are always masked. Clipboard only gets fix prompts.
";

pub fn render(frame: &mut Frame, area: Rect, theme: &Theme) {
    let width = area.width.clamp(40, 64);
    let height = area.height.clamp(12, 24);
    let x = area.x + (area.width.saturating_sub(width)) / 2;
    let y = area.y + (area.height.saturating_sub(height)) / 2;
    let rect = Rect::new(x, y, width, height);
    frame.render_widget(Clear, rect);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_set(theme.border_set())
        .border_style(Style::default().fg(theme.accent))
        .title(ratatui::text::Span::styled(
            " help ",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    frame.render_widget(
        Paragraph::new(HELP).style(Style::default().fg(theme.fg)),
        inner,
    );
}
