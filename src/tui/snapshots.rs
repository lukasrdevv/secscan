//! Render snapshot + mask-safety tests (TestBackend).

#[cfg(test)]
mod tests {
    use crate::fixprompt::FixPromptFinding;
    use crate::severity::Severity;
    use crate::tui::app::{App, Screen};
    use crate::tui::config::UserConfig;
    use crate::tui::ui;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use std::path::PathBuf;

    /// Well-known fake AWS key used only in fixtures — must never appear in UI/clipboard text.
    const RAW_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
    const MASKED: &str = "AKIA**************LE";

    fn fixture_app() -> App {
        let cfg = UserConfig::default();
        let mut app = App::new(PathBuf::from("."), &cfg);
        app.findings = vec![FixPromptFinding::new(
            "aws-access-key",
            Severity::Critical,
            "leak.env",
            1,
            Some(MASKED.into()),
            "There is a hardcoded AWS access key.",
            "Leaked cloud keys can be abused.",
            "In `{file}` line {line} there is a hardcoded AWS access key (`{masked_snippet}`). Move it to an environment variable. Change nothing else.",
            "dotenv",
            "unknown",
            true,
            None,
        )];
        app.rebuild_visible();
        app.screen = Screen::Results;
        app.grade = Some('F');
        app.files_scanned = 3;
        app.term_width = 100;
        app.term_height = 30;
        app.narrow = false;
        app
    }

    fn render_buffer(app: &App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| ui::draw(f, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..height {
            for x in 0..width {
                let cell = buffer.cell((x, y)).unwrap();
                out.push_str(cell.symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn results_screen_snapshot() {
        let app = fixture_app();
        let frame = render_buffer(&app, 100, 24);
        insta::assert_snapshot!(frame);
    }

    #[test]
    fn start_screen_snapshot() {
        let cfg = UserConfig::default();
        let mut app = App::new(PathBuf::from("/proj"), &cfg);
        app.screen = Screen::Start;
        let frame = render_buffer(&app, 80, 16);
        insta::assert_snapshot!(frame);
    }

    #[test]
    fn rendered_frame_never_shows_raw_secret() {
        let app = fixture_app();
        let frame = render_buffer(&app, 120, 30);
        assert!(
            !frame.contains(RAW_KEY),
            "raw key leaked into frame:\n{frame}"
        );
        assert!(
            frame.contains(MASKED) || frame.contains("aws-access-key"),
            "expected masked secret or rule id in frame"
        );
    }

    #[test]
    fn clipboard_text_never_contains_raw_secret() {
        let app = fixture_app();
        let prompt = app.selected_fix_prompt().unwrap();
        assert!(!prompt.contains(RAW_KEY));
        assert!(prompt.contains(MASKED));

        let grouped = app.filtered_fix_prompts_grouped();
        assert!(!grouped.contains(RAW_KEY));
    }

    #[test]
    fn detail_with_on_disk_secret_masks_context() {
        let dir = tempfile::tempdir().unwrap();
        let leak = dir.path().join("leak.env");
        std::fs::write(&leak, format!("AWS_ACCESS_KEY_ID={RAW_KEY}\n")).unwrap();

        let cfg = UserConfig::default();
        let mut app = App::new(dir.path().to_path_buf(), &cfg);
        app.findings = vec![FixPromptFinding::new(
            "aws-access-key",
            Severity::Critical,
            "leak.env",
            1,
            Some(MASKED.into()),
            "hardcoded AWS key",
            "theft",
            "Fix `{masked_snippet}` in `{file}`. Change nothing else.",
            "dotenv",
            "unknown",
            true,
            None,
        )];
        app.rebuild_visible();
        app.screen = Screen::Results;
        app.pane = crate::tui::app::Pane::Detail;

        let frame = render_buffer(&app, 120, 36);
        assert!(
            !frame.contains(RAW_KEY),
            "raw key visible in detail context:\n{frame}"
        );
        // Masked form (or asterisks) should appear.
        assert!(
            frame.contains('*') || frame.contains(MASKED),
            "expected masking markers in frame"
        );
    }
}
