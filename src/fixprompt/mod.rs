//! Offline AI fix-prompt generation for findings.
//!
//! Generates ready-to-paste prompts for a coding AI. Never includes full secrets
//! or file contents beyond a masked one-line snippet. Makes no network calls.

mod catalog;
mod id;
mod render;

pub use catalog::{secret_rule_meta, validate_placeholders, web_rule_meta, RuleFixMeta};
pub use id::finding_id;
pub use render::{
    copy_to_clipboard, detect_language, format_fix_prompt_block, group_findings, render_fix_prompt,
    render_grouped_prompt, write_fix_prompts_markdown, AiTool, FixPromptFinding,
};
