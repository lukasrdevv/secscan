//! Detail pane: what/why, masked snippet (+ context), fix prompt.

use crate::fixprompt::render_fix_prompt;
use crate::secrets::{mask_secret, RuleSet};
use crate::tui::app::{App, Pane};
use crate::tui::theme::Theme;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;
use std::path::Path;
use std::sync::OnceLock;
use syntect::easy::HighlightLines;
use syntect::highlighting::{Theme as SynTheme, ThemeSet};
use syntect::parsing::SyntaxSet;
use syntect::util::LinesWithEndings;

pub fn render(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let focused = app.pane == Pane::Detail && !app.narrow;
    let border = if focused { theme.accent } else { theme.border };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_set(theme.border_set())
        .border_style(Style::default().fg(border))
        .title(" detail ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(f) = app.selected_finding() else {
        frame.render_widget(
            Paragraph::new("No finding selected").style(Style::default().fg(theme.muted)),
            inner,
        );
        return;
    };

    let mut constraints = vec![
        Constraint::Length(4),
        Constraint::Min(4),
        Constraint::Length(8),
    ];
    if f.is_secret {
        constraints.insert(0, Constraint::Length(3));
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);

    let mut idx = 0;
    if f.is_secret {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                " Rotate this key now. Removing it from the code doesn't make it safe. ",
                Style::default()
                    .fg(theme.secret)
                    .add_modifier(Modifier::BOLD),
            )))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_set(theme.border_set())
                    .border_style(Style::default().fg(theme.secret)),
            ),
            chunks[idx],
        );
        idx += 1;
    }

    let what_why = Paragraph::new(vec![
        Line::from(vec![
            Span::styled("what: ", Style::default().fg(theme.muted)),
            Span::styled(f.what_is_wrong.as_str(), Style::default().fg(theme.fg)),
        ]),
        Line::from(vec![
            Span::styled("why:  ", Style::default().fg(theme.muted)),
            Span::styled(f.why_it_matters.as_str(), Style::default().fg(theme.fg)),
        ]),
        Line::from(Span::styled(
            format!("{}:{}", f.file, f.line),
            Style::default().fg(theme.muted),
        )),
    ])
    .wrap(Wrap { trim: true });
    frame.render_widget(what_why, chunks[idx]);
    idx += 1;

    let snippet_lines = build_snippet_lines(app, f, theme);
    frame.render_widget(
        Paragraph::new(snippet_lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_set(theme.border_set())
                    .border_style(Style::default().fg(theme.border))
                    .title(" snippet "),
            )
            .wrap(Wrap { trim: false }),
        chunks[idx],
    );
    idx += 1;

    let prompt = render_fix_prompt(f, app.tool);
    frame.render_widget(
        Paragraph::new(prompt)
            .style(Style::default().fg(theme.fg))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_set(theme.border_set())
                    .border_style(Style::default().fg(theme.accent))
                    .title(" fix prompt "),
            )
            .wrap(Wrap { trim: false }),
        chunks[idx],
    );
}

fn build_snippet_lines(
    app: &App,
    f: &crate::fixprompt::FixPromptFinding,
    theme: &Theme,
) -> Vec<Line<'static>> {
    let context = load_masked_context(&app.root, f);
    if context.is_empty() {
        let masked = f
            .masked_snippet
            .clone()
            .unwrap_or_else(|| "(no snippet)".into());
        return vec![Line::from(Span::styled(
            masked,
            Style::default().fg(theme.fg),
        ))];
    }

    highlight_or_plain(&context, &f.file, theme)
}

fn load_masked_context(root: &Path, f: &crate::fixprompt::FixPromptFinding) -> String {
    let path = root.join(&f.file);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return f.masked_snippet.clone().unwrap_or_default();
    };
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return f.masked_snippet.clone().unwrap_or_default();
    }
    let line_idx = f.line.saturating_sub(1);
    let start = line_idx.saturating_sub(2);
    let end = (line_idx + 3).min(lines.len());
    let slice = lines[start..end].join("\n");

    // Re-mask any secrets in the context so raw values never appear.
    mask_secrets_in_text(&slice)
}

fn mask_secrets_in_text(text: &str) -> String {
    static RULES: OnceLock<Option<RuleSet>> = OnceLock::new();
    let rules = RULES.get_or_init(|| RuleSet::builtin(&[]).ok());
    let Some(rules) = rules.as_ref() else {
        return text.to_string();
    };

    let mut out = text.to_string();
    // Collect replacements from longest match first to avoid partial rewrites.
    let mut replacements: Vec<(String, String)> = Vec::new();
    for rule in &rules.rules {
        for caps in rule.regex.captures_iter(text) {
            let secret = caps
                .get(1)
                .or_else(|| caps.get(0))
                .map(|m| m.as_str())
                .unwrap_or("");
            if secret.len() < 8 {
                continue;
            }
            let masked = mask_secret(secret);
            if masked != secret {
                replacements.push((secret.to_string(), masked));
            }
        }
    }
    replacements.sort_by_key(|b| std::cmp::Reverse(b.0.len()));
    for (raw, masked) in replacements {
        out = out.replace(&raw, &masked);
    }
    out
}

fn highlight_or_plain(text: &str, file: &str, theme: &Theme) -> Vec<Line<'static>> {
    static SYNTAXES: OnceLock<SyntaxSet> = OnceLock::new();
    static THEMES: OnceLock<ThemeSet> = OnceLock::new();

    let syntaxes = SYNTAXES.get_or_init(SyntaxSet::load_defaults_newlines);
    let themes = THEMES.get_or_init(ThemeSet::load_defaults);
    let syn_theme: &SynTheme = themes
        .themes
        .get("base16-ocean.dark")
        .or_else(|| themes.themes.values().next())
        .expect("syntect themes");

    let ext = Path::new(file)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("txt");
    let syntax = syntaxes
        .find_syntax_by_extension(ext)
        .or_else(|| syntaxes.find_syntax_by_extension("txt"))
        .unwrap_or_else(|| syntaxes.find_syntax_plain_text());

    let mut highlighter = HighlightLines::new(syntax, syn_theme);
    let mut lines = Vec::new();
    for line in LinesWithEndings::from(text) {
        let ranges = highlighter
            .highlight_line(line, syntaxes)
            .unwrap_or_default();
        let mut spans = Vec::new();
        for (style, piece) in ranges {
            let fg = syntect_color(style.foreground, theme);
            spans.push(Span::styled(
                piece.trim_end_matches(['\r', '\n']).to_string(),
                Style::default().fg(fg),
            ));
        }
        if spans.is_empty() {
            spans.push(Span::raw(line.trim_end_matches(['\r', '\n']).to_string()));
        }
        lines.push(Line::from(spans));
    }
    if lines.is_empty() {
        lines.push(Line::from(text.to_string()));
    }
    lines
}

fn syntect_color(c: syntect::highlighting::Color, theme: &Theme) -> ratatui::style::Color {
    if !theme.color_enabled || c.a == 0 {
        return theme.fg;
    }
    ratatui::style::Color::Rgb(c.r, c.g, c.b)
}
