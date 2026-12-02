//! Muted palette, severity colours, NO_COLOR, and border glyphs.

use crate::severity::Severity;
use crate::tui::config::ThemeMode;
use ratatui::style::{Color, Modifier, Style};

#[derive(Debug, Clone)]
pub struct Theme {
    pub fg: Color,
    pub muted: Color,
    pub accent: Color,
    pub border: Color,
    pub select_bg: Color,
    pub critical: Color,
    pub high: Color,
    pub medium: Color,
    pub low: Color,
    pub secret: Color,
    pub use_unicode: bool,
    pub color_enabled: bool,
}

impl Theme {
    pub fn resolve(mode: ThemeMode, force_ascii: bool) -> Self {
        let color_enabled = std::env::var_os("NO_COLOR").is_none();
        let dark = match mode {
            ThemeMode::Dark => true,
            ThemeMode::Light => false,
            ThemeMode::Auto => {
                // Prefer dark; light only when explicitly requested via COLORFGBG-ish heuristics.
                match std::env::var("COLORFGBG") {
                    Ok(v) => {
                        // COLORFGBG is fg;bg — light bg usually high numbers.
                        v.split(';')
                            .nth(1)
                            .and_then(|b| b.parse::<u8>().ok())
                            .map(|b| b < 8)
                            .unwrap_or(true)
                    }
                    Err(_) => true,
                }
            }
        };

        let mut t = if dark {
            Self {
                fg: Color::Rgb(220, 220, 215),
                muted: Color::Rgb(120, 120, 115),
                accent: Color::Rgb(120, 170, 160),
                border: Color::Rgb(70, 75, 80),
                select_bg: Color::Rgb(40, 48, 52),
                critical: Color::Rgb(220, 90, 90),
                high: Color::Rgb(220, 150, 70),
                medium: Color::Rgb(210, 190, 80),
                low: Color::Rgb(100, 150, 210),
                secret: Color::Rgb(220, 80, 80),
                use_unicode: !force_ascii,
                color_enabled,
            }
        } else {
            Self {
                fg: Color::Rgb(30, 30, 28),
                muted: Color::Rgb(110, 110, 105),
                accent: Color::Rgb(40, 120, 110),
                border: Color::Rgb(180, 180, 175),
                select_bg: Color::Rgb(230, 235, 235),
                critical: Color::Rgb(180, 40, 40),
                high: Color::Rgb(180, 100, 20),
                medium: Color::Rgb(160, 140, 20),
                low: Color::Rgb(40, 90, 160),
                secret: Color::Rgb(180, 40, 40),
                use_unicode: !force_ascii,
                color_enabled,
            }
        };

        if !color_enabled {
            t.critical = Color::Reset;
            t.high = Color::Reset;
            t.medium = Color::Reset;
            t.low = Color::Reset;
            t.secret = Color::Reset;
            t.accent = Color::Reset;
            t.muted = Color::Reset;
            t.border = Color::Reset;
            t.select_bg = Color::Reset;
            t.fg = Color::Reset;
        }

        // Windows legacy consoles: prefer ASCII when TERM is dumb or unset on old hosts.
        if std::env::var("SECSCAN_ASCII").is_ok() {
            t.use_unicode = false;
        }

        t
    }

    pub fn severity_style(&self, sev: Severity) -> Style {
        let color = match sev {
            Severity::Critical => self.critical,
            Severity::High => self.high,
            Severity::Medium => self.medium,
            Severity::Low => self.low,
        };
        Style::default().fg(color).add_modifier(Modifier::BOLD)
    }

    pub fn border_set(&self) -> ratatui::symbols::border::Set {
        if self.use_unicode {
            ratatui::symbols::border::ROUNDED
        } else {
            ratatui::symbols::border::PLAIN
        }
    }
}
