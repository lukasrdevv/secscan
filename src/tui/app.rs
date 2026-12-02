//! Pure application state for the TUI (no terminal I/O).

use crate::fixprompt::{
    group_findings, render_fix_prompt, render_grouped_prompt, AiTool, FixPromptFinding,
};
use crate::severity::Severity;
use crate::tui::config::{ThemeMode, UserConfig};
use crate::tui::scan_job::{ScanMessage, ScanResult};
pub use crate::tui::scan_job::ScanKind;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Start,
    Scanning,
    Results,
    Detail,
    Help,
    ConfirmExport,
    ConfirmIgnore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    List,
    Detail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    Flat,
    File,
    Rule,
}

impl GroupBy {
    pub fn cycle(self) -> Self {
        match self {
            Self::Flat => Self::File,
            Self::File => Self::Rule,
            Self::Rule => Self::Flat,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortBy {
    Severity,
    File,
    Rule,
}

impl SortBy {
    pub fn cycle(self) -> Self {
        match self {
            Self::Severity => Self::File,
            Self::File => Self::Rule,
            Self::Rule => Self::Severity,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppAction {
    Quit,
    None,
    Up,
    Down,
    Tab,
    Enter,
    Esc,
    Help,
    StartScan(ScanKind),
    OpenSettings,
    FilterStart,
    FilterChar(char),
    FilterBackspace,
    FilterConfirm,
    FilterCancel,
    SeverityFilter(u8),
    CycleGroup,
    CycleSort,
    CycleTool,
    CopySelected,
    CopyFiltered,
    Export,
    Ignore,
    ConfirmExport,
    ConfirmIgnore,
    CancelConfirm,
    Rescan,
    Resize { width: u16, height: u16 },
}

/// Start-menu entries.
pub const START_ITEMS: &[&str] = &["Secrets", "Web security", "Full scan", "Settings"];

#[derive(Debug)]
pub struct App {
    pub root: PathBuf,
    pub screen: Screen,
    pub start_selected: usize,
    pub findings: Vec<FixPromptFinding>,
    /// Indices into `findings` after filter/sort/group flatten.
    pub visible: Vec<usize>,
    pub selected: usize,
    pub pane: Pane,
    pub filter_query: String,
    pub filter_editing: bool,
    /// `None` = all; otherwise only that severity. Keys 1–4 map Critical→Low.
    pub severity_filter: Option<Severity>,
    pub group_by: GroupBy,
    pub sort_by: SortBy,
    pub tool: AiTool,
    pub theme: ThemeMode,
    pub grade: Option<char>,
    pub files_scanned: usize,
    pub scan_duration: Duration,
    pub scan_progress: f64,
    pub scan_message: String,
    pub scan_kind: ScanKind,
    pub toast: Option<(String, Instant)>,
    pub narrow: bool,
    pub term_width: u16,
    pub term_height: u16,
    pub export_dir: String,
    pub confirm_pending: bool,
    pub exit_code: i32,
    pub spinner_frame: usize,
    /// Last text prepared for clipboard (tests / safety checks).
    pub last_clipboard: Option<String>,
}

impl App {
    pub fn new(root: PathBuf, cfg: &UserConfig) -> Self {
        Self {
            root,
            screen: Screen::Start,
            start_selected: 0,
            findings: Vec::new(),
            visible: Vec::new(),
            selected: 0,
            pane: Pane::List,
            filter_query: String::new(),
            filter_editing: false,
            severity_filter: None,
            group_by: GroupBy::Flat,
            sort_by: SortBy::Severity,
            tool: cfg.default_tool,
            theme: cfg.theme,
            grade: None,
            files_scanned: 0,
            scan_duration: Duration::ZERO,
            scan_progress: 0.0,
            scan_message: String::new(),
            scan_kind: ScanKind::Full,
            toast: None,
            narrow: false,
            term_width: 120,
            term_height: 40,
            export_dir: String::new(),
            confirm_pending: false,
            exit_code: 0,
            spinner_frame: 0,
            last_clipboard: None,
        }
    }

    pub fn apply_user_config(&mut self, cfg: &UserConfig) {
        self.tool = cfg.default_tool;
        self.theme = cfg.theme;
        if let Some(folder) = &cfg.default_folder {
            if folder.is_dir() {
                self.root = folder.clone();
            }
        }
    }

    pub fn on_resize(&mut self, width: u16, height: u16) {
        self.term_width = width;
        self.term_height = height;
        self.narrow = width < 80;
        if self.narrow && self.screen == Screen::Results {
            self.pane = Pane::List;
        }
    }

    pub fn on_tick(&mut self) {
        if self.screen == Screen::Scanning {
            self.spinner_frame = self.spinner_frame.wrapping_add(1);
        }
        if let Some((_, at)) = &self.toast {
            if at.elapsed() > Duration::from_secs(2) {
                self.toast = None;
            }
        }
    }

    pub fn show_toast(&mut self, msg: String) {
        self.toast = Some((msg, Instant::now()));
    }

    pub fn begin_scan(&mut self, kind: ScanKind) {
        self.scan_kind = kind;
        self.screen = Screen::Scanning;
        self.scan_progress = 0.0;
        self.scan_message = "starting…".into();
        self.findings.clear();
        self.visible.clear();
        self.selected = 0;
        self.grade = None;
        self.files_scanned = 0;
        self.scan_duration = Duration::ZERO;
    }

    pub fn on_scan_message(&mut self, msg: ScanMessage) {
        match msg {
            ScanMessage::Progress {
                done,
                total,
                message,
            } => {
                self.scan_progress = if total == 0 {
                    0.0
                } else {
                    done as f64 / total as f64
                };
                self.scan_message = message;
                self.files_scanned = done;
            }
            ScanMessage::Finished(result) => self.apply_scan_result(result),
            ScanMessage::Failed(err) => {
                self.screen = Screen::Start;
                self.show_toast(format!("scan failed: {err}"));
            }
        }
    }

    pub fn apply_scan_result(&mut self, result: ScanResult) {
        self.findings = result.findings;
        self.grade = result.grade;
        self.files_scanned = result.files_scanned;
        self.scan_duration = result.duration;
        self.scan_progress = 1.0;
        self.rebuild_visible();
        self.selected = 0;
        self.pane = Pane::List;
        self.screen = Screen::Results;
    }

    pub fn clear_confirm(&mut self) {
        self.confirm_pending = false;
        if self.screen == Screen::ConfirmExport || self.screen == Screen::ConfirmIgnore {
            self.screen = if self.narrow && self.pane == Pane::Detail {
                Screen::Detail
            } else {
                Screen::Results
            };
        }
    }

    /// Apply a pure UI action. Returns a follow-up action that needs I/O
    /// (scan, clipboard, export, settings) for the event loop to run.
    pub fn handle(&mut self, action: AppAction) -> AppAction {
        if self.filter_editing {
            match action {
                AppAction::FilterChar(c) => {
                    self.filter_query.push(c);
                    self.rebuild_visible();
                }
                AppAction::FilterBackspace => {
                    self.filter_query.pop();
                    self.rebuild_visible();
                }
                AppAction::FilterConfirm | AppAction::Enter | AppAction::Esc => {
                    self.filter_editing = false;
                    self.rebuild_visible();
                }
                AppAction::FilterCancel => {
                    self.filter_query.clear();
                    self.filter_editing = false;
                    self.rebuild_visible();
                }
                _ => {}
            }
            return AppAction::None;
        }

        if self.screen == Screen::Help {
            if matches!(
                action,
                AppAction::Esc | AppAction::Help | AppAction::Enter
            ) {
                self.screen = if self.narrow {
                    Screen::Detail
                } else {
                    Screen::Results
                };
            }
            return AppAction::None;
        }

        if self.screen == Screen::ConfirmExport {
            return match action {
                AppAction::Enter | AppAction::ConfirmExport => AppAction::ConfirmExport,
                AppAction::CancelConfirm | AppAction::Esc => {
                    self.clear_confirm();
                    AppAction::None
                }
                _ => AppAction::None,
            };
        }
        if self.screen == Screen::ConfirmIgnore {
            return match action {
                AppAction::Enter | AppAction::ConfirmIgnore => AppAction::ConfirmIgnore,
                AppAction::CancelConfirm | AppAction::Esc => {
                    self.clear_confirm();
                    AppAction::None
                }
                _ => AppAction::None,
            };
        }

        match self.screen {
            Screen::Start => self.handle_start(action),
            Screen::Scanning => {
                if matches!(action, AppAction::Esc) {
                    self.screen = Screen::Start;
                }
                AppAction::None
            }
            Screen::Results => self.handle_results(action),
            Screen::Detail => self.handle_detail(action),
            _ => AppAction::None,
        }
    }

    fn handle_start(&mut self, action: AppAction) -> AppAction {
        match action {
            AppAction::Up => {
                if self.start_selected > 0 {
                    self.start_selected -= 1;
                } else {
                    self.start_selected = START_ITEMS.len() - 1;
                }
                AppAction::None
            }
            AppAction::Down => {
                self.start_selected = (self.start_selected + 1) % START_ITEMS.len();
                AppAction::None
            }
            AppAction::Enter => match self.start_selected {
                0 => AppAction::StartScan(ScanKind::Secrets),
                1 => AppAction::StartScan(ScanKind::Web),
                2 => AppAction::StartScan(ScanKind::Full),
                3 => AppAction::OpenSettings,
                _ => AppAction::None,
            },
            AppAction::StartScan(k) => AppAction::StartScan(k),
            AppAction::OpenSettings => AppAction::OpenSettings,
            _ => AppAction::None,
        }
    }

    fn handle_results(&mut self, action: AppAction) -> AppAction {
        match action {
            AppAction::Up => {
                self.move_sel(-1);
                AppAction::None
            }
            AppAction::Down => {
                self.move_sel(1);
                AppAction::None
            }
            AppAction::Tab => {
                if !self.narrow {
                    self.pane = match self.pane {
                        Pane::List => Pane::Detail,
                        Pane::Detail => Pane::List,
                    };
                }
                AppAction::None
            }
            AppAction::Enter => {
                if self.narrow {
                    self.screen = Screen::Detail;
                    self.pane = Pane::Detail;
                } else {
                    self.pane = Pane::Detail;
                }
                AppAction::None
            }
            AppAction::Esc => {
                self.screen = Screen::Start;
                AppAction::None
            }
            AppAction::Help => {
                self.screen = Screen::Help;
                AppAction::None
            }
            AppAction::FilterStart => {
                self.filter_editing = true;
                AppAction::None
            }
            AppAction::SeverityFilter(n) => {
                self.severity_filter = match n {
                    1 => Some(Severity::Critical),
                    2 => Some(Severity::High),
                    3 => Some(Severity::Medium),
                    4 => Some(Severity::Low),
                    0 => None,
                    _ => self.severity_filter,
                };
                self.rebuild_visible();
                AppAction::None
            }
            AppAction::CycleGroup => {
                self.group_by = self.group_by.cycle();
                self.rebuild_visible();
                AppAction::None
            }
            AppAction::CycleSort => {
                self.sort_by = self.sort_by.cycle();
                self.rebuild_visible();
                AppAction::None
            }
            AppAction::CycleTool => {
                self.tool = match self.tool {
                    AiTool::Cursor => AiTool::Claude,
                    AiTool::Claude => AiTool::Generic,
                    AiTool::Generic => AiTool::Cursor,
                };
                let label = match self.tool {
                    AiTool::Cursor => "cursor",
                    AiTool::Claude => "claude",
                    AiTool::Generic => "generic",
                };
                self.show_toast(format!("tool: {label}"));
                AppAction::None
            }
            AppAction::Export => {
                if self.export_dir.is_empty() {
                    self.export_dir = self.root.to_string_lossy().into_owned();
                }
                AppAction::Export
            }
            AppAction::Ignore => {
                if self.selected_finding().is_some() {
                    self.confirm_pending = true;
                    self.screen = Screen::ConfirmIgnore;
                }
                AppAction::None
            }
            AppAction::CopySelected => AppAction::CopySelected,
            AppAction::CopyFiltered => AppAction::CopyFiltered,
            AppAction::Rescan => AppAction::Rescan,
            AppAction::OpenSettings => AppAction::OpenSettings,
            other => other,
        }
    }

    fn handle_detail(&mut self, action: AppAction) -> AppAction {
        match action {
            AppAction::Esc => {
                self.screen = Screen::Results;
                self.pane = Pane::List;
                AppAction::None
            }
            AppAction::Up => {
                self.move_sel(-1);
                AppAction::None
            }
            AppAction::Down => {
                self.move_sel(1);
                AppAction::None
            }
            AppAction::Help => {
                self.screen = Screen::Help;
                AppAction::None
            }
            other => self.handle_results(other),
        }
    }

    fn move_sel(&mut self, delta: i32) {
        if self.visible.is_empty() {
            self.selected = 0;
            return;
        }
        let len = self.visible.len() as i32;
        let next = (self.selected as i32 + delta).rem_euclid(len) as usize;
        self.selected = next;
    }

    pub fn selected_finding(&self) -> Option<&FixPromptFinding> {
        self.visible
            .get(self.selected)
            .and_then(|&i| self.findings.get(i))
    }

    pub fn selected_fix_prompt(&self) -> Option<String> {
        self.selected_finding()
            .map(|f| render_fix_prompt(f, self.tool))
    }

    /// Combined grouped prompts for the current visible filter (`--group` behaviour).
    pub fn filtered_fix_prompts_grouped(&self) -> String {
        let items: Vec<&FixPromptFinding> = self
            .visible
            .iter()
            .filter_map(|&i| self.findings.get(i))
            .collect();
        if items.is_empty() {
            return String::new();
        }
        // Own copies for group_findings API which takes slices of owned findings.
        let owned: Vec<FixPromptFinding> = items.into_iter().cloned().collect();
        let groups = group_findings(&owned);
        let mut out = String::new();
        for (rule, fs) in groups {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(&render_grouped_prompt(&rule, &fs, self.tool));
        }
        out
    }

    pub fn severity_counts(&self) -> [usize; 4] {
        let mut c = [0usize; 4];
        for f in &self.findings {
            match f.severity {
                Severity::Critical => c[0] += 1,
                Severity::High => c[1] += 1,
                Severity::Medium => c[2] += 1,
                Severity::Low => c[3] += 1,
            }
        }
        c
    }

    pub fn secret_leak_count(&self) -> usize {
        self.findings.iter().filter(|f| f.is_secret).count()
    }

    pub fn rebuild_visible(&mut self) {
        let query = self.filter_query.to_ascii_lowercase();
        let mut idxs: Vec<usize> = self
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                if let Some(sev) = self.severity_filter {
                    if f.severity != sev {
                        return false;
                    }
                }
                if query.is_empty() {
                    return true;
                }
                f.rule_id.to_ascii_lowercase().contains(&query)
                    || f.file.to_ascii_lowercase().contains(&query)
                    || f.what_is_wrong.to_ascii_lowercase().contains(&query)
                    || f.id.to_ascii_lowercase().contains(&query)
            })
            .map(|(i, _)| i)
            .collect();

        idxs.sort_by(|&a, &b| {
            let fa = &self.findings[a];
            let fb = &self.findings[b];
            match self.sort_by {
                SortBy::Severity => fb
                    .severity
                    .cmp(&fa.severity)
                    .then(fa.file.cmp(&fb.file))
                    .then(fa.line.cmp(&fb.line)),
                SortBy::File => fa
                    .file
                    .cmp(&fb.file)
                    .then(fa.line.cmp(&fb.line))
                    .then(fb.severity.cmp(&fa.severity)),
                SortBy::Rule => fa
                    .rule_id
                    .cmp(&fb.rule_id)
                    .then(fb.severity.cmp(&fa.severity))
                    .then(fa.file.cmp(&fb.file)),
            }
        });

        // Grouping only affects display order: stable secondary key already applied.
        if self.group_by != GroupBy::Flat {
            idxs.sort_by(|&a, &b| {
                let fa = &self.findings[a];
                let fb = &self.findings[b];
                let primary = match self.group_by {
                    GroupBy::File => fa.file.cmp(&fb.file),
                    GroupBy::Rule => fa.rule_id.cmp(&fb.rule_id),
                    GroupBy::Flat => std::cmp::Ordering::Equal,
                };
                primary
                    .then(fb.severity.cmp(&fa.severity))
                    .then(fa.line.cmp(&fb.line))
            });
        }

        let prev_id = self
            .visible
            .get(self.selected)
            .and_then(|&i| self.findings.get(i).map(|f| f.id.clone()));

        self.visible = idxs;

        if let Some(id) = prev_id {
            if let Some(pos) = self
                .visible
                .iter()
                .position(|&i| self.findings.get(i).map(|f| f.id.as_str()) == Some(id.as_str()))
            {
                self.selected = pos;
            } else {
                self.selected = 0;
            }
        } else {
            self.selected = 0;
        }
        if self.selected >= self.visible.len() && !self.visible.is_empty() {
            self.selected = self.visible.len() - 1;
        }
    }

    /// Record clipboard text for tests (does not touch the system clipboard).
    pub fn note_clipboard(&mut self, text: String) {
        self.last_clipboard = Some(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::severity::Severity;

    fn finding(
        rule: &str,
        sev: Severity,
        file: &str,
        line: usize,
        is_secret: bool,
        masked: Option<&str>,
    ) -> FixPromptFinding {
        FixPromptFinding::new(
            rule,
            sev,
            file,
            line,
            masked.map(str::to_string),
            format!("wrong {rule}"),
            "matters",
            "Fix `{rule_id}` in `{file}` line {line}. masked={masked_snippet}. Change nothing else.",
            "Rust",
            "unknown",
            is_secret,
            None,
        )
    }

    fn sample_app() -> App {
        let cfg = UserConfig::default();
        let mut app = App::new(PathBuf::from("."), &cfg);
        app.findings = vec![
            finding(
                "aws-access-key",
                Severity::Critical,
                ".env",
                2,
                true,
                Some("AKIA**************LE"),
            ),
            finding(
                "web-cors-wildcard",
                Severity::High,
                "api.ts",
                10,
                false,
                None,
            ),
            finding(
                "web-missing-hsts",
                Severity::Medium,
                "next.config.js",
                4,
                false,
                None,
            ),
            finding(
                "web-source-maps",
                Severity::Low,
                "next.config.js",
                20,
                false,
                None,
            ),
        ];
        app.rebuild_visible();
        app.screen = Screen::Results;
        app
    }

    #[test]
    fn severity_filter_keys() {
        let mut app = sample_app();
        assert_eq!(app.visible.len(), 4);
        app.handle(AppAction::SeverityFilter(1));
        assert_eq!(app.visible.len(), 1);
        assert_eq!(app.selected_finding().unwrap().severity, Severity::Critical);
        app.handle(AppAction::SeverityFilter(0));
        assert_eq!(app.visible.len(), 4);
    }

    #[test]
    fn text_filter() {
        let mut app = sample_app();
        app.handle(AppAction::FilterStart);
        for c in "cors".chars() {
            app.handle(AppAction::FilterChar(c));
        }
        app.handle(AppAction::FilterConfirm);
        assert_eq!(app.visible.len(), 1);
        assert_eq!(app.selected_finding().unwrap().rule_id, "web-cors-wildcard");
    }

    #[test]
    fn selection_moves() {
        let mut app = sample_app();
        app.handle(AppAction::Down);
        assert_eq!(app.selected, 1);
        app.handle(AppAction::Up);
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn group_and_sort_cycle() {
        let mut app = sample_app();
        app.handle(AppAction::CycleGroup);
        assert_eq!(app.group_by, GroupBy::File);
        // next.config.js findings should be adjacent
        let files: Vec<_> = app
            .visible
            .iter()
            .map(|&i| app.findings[i].file.as_str())
            .collect();
        let first_next = files.iter().position(|f| *f == "next.config.js").unwrap();
        assert_eq!(files[first_next], "next.config.js");
        assert_eq!(files[first_next + 1], "next.config.js");

        app.handle(AppAction::CycleSort);
        assert_eq!(app.sort_by, SortBy::File);
    }

    #[test]
    fn copy_prompt_is_masked() {
        let app = sample_app();
        let prompt = app.selected_fix_prompt().unwrap();
        assert!(prompt.contains("AKIA**************LE"));
        assert!(!prompt.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn copy_all_grouped_masked() {
        let app = sample_app();
        let text = app.filtered_fix_prompts_grouped();
        assert!(text.contains("AKIA**************LE") || text.contains("aws-access-key"));
        assert!(!text.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn start_menu_enter_requests_scan() {
        let cfg = UserConfig::default();
        let mut app = App::new(PathBuf::from("."), &cfg);
        app.start_selected = 0;
        let follow = app.handle(AppAction::Enter);
        assert_eq!(follow, AppAction::StartScan(ScanKind::Secrets));
    }

    #[test]
    fn narrow_enter_opens_detail() {
        let mut app = sample_app();
        app.narrow = true;
        let _ = app.handle(AppAction::Enter);
        assert_eq!(app.screen, Screen::Detail);
    }

    #[test]
    fn tool_cycles() {
        let mut app = sample_app();
        assert_eq!(app.tool, AiTool::Generic);
        let _ = app.handle(AppAction::CycleTool);
        assert_eq!(app.tool, AiTool::Cursor);
        let _ = app.handle(AppAction::CycleTool);
        assert_eq!(app.tool, AiTool::Claude);
        let _ = app.handle(AppAction::CycleTool);
        assert_eq!(app.tool, AiTool::Generic);
    }
}
