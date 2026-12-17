//! `ness hook --harness <slug> [--tool <write|bash>]`: reads a harness's
//! native `PreToolUse` payload on stdin and writes its native response on
//! stdout, replacing the bash + python3 + jq shim chain with one process.
//!
//! `--tool` mirrors the fact that today's Claude/Codex shims hardcode which
//! guard mode they run: `write-guard.sh` always calls the guard with
//! `--tool write`, `bash-guard.sh` always calls it with `--tool bash`,
//! regardless of the payload's own `tool_name` field
//! (`.claude/hooks/scripts/write-guard.sh:20`, `bash-guard.sh:42`). This
//! subcommand keeps that same split explicit rather than re-deriving it by
//! sniffing `tool_name`, which differs across harnesses (Claude's Bash tool
//! is not necessarily named the same as Codex's).
//!
//! `antigravity` takes no `--tool`: it sends one tool call in its own native
//! shape (`toolCall.args` with `CommandLine`/`TargetFile`/`Path`/`SearchPath`/
//! `SearchDirectory`/`DirectoryPath`/`Paths`/`Script`/`ScriptPath`/
//! `CodeContent`/`Content`/`ReplacementContent`/`Replacement`/
//! `ReplacementChunks`/`Edits`) and gets its native reply
//! (`{"decision":"deny"|"ask",...}`).

use crate::guard_eval::evaluate_with_manifest;
use crate::policy::GuardDecision;
use crate::policy_file::Compiled;
use serde_json::Value;
use std::io::Read;
use std::path::Path;

fn get_str<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(|v| v.as_str())
}

/// jq `.a // .b // empty`: only `null` and `false` are falsy in jq, so an
/// empty string from the first field is still used as-is.
fn jq_alt(value: &Value, pointers: &[&str]) -> String {
    for pointer in pointers {
        if let Some(v) = value.pointer(pointer) {
            if !v.is_null() && *v != Value::Bool(false) {
                if let Some(s) = v.as_str() {
                    return s.to_string();
                }
            }
        }
    }
    String::new()
}

fn str_or_empty(value: &Value, pointer: &str) -> String {
    value
        .pointer(pointer)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

const INTERACTIVE_LAUNCH_REASON: &str = "Interactive shell/REPL launch blocked: input sent with write_stdin never re-runs the guard. Run each command directly.";

fn print_deny(reason: &str) {
    let payload = serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    });
    println!("{payload}");
}

fn print_warn(reason: &str) {
    println!("{}", serde_json::json!({"systemMessage": reason}));
}

/// Port of `apply_patch_all_paths` (`.codex/hooks/scripts/apply-patch-input.sh:11-22`):
/// every `*** Add/Update/Delete File:` and `*** Move to:` target, first
/// occurrence only, in appearance order. The target is whatever follows the
/// colon, trimmed: opencode's patch parser accepts `*** Add File:.env` (no
/// space) and extra whitespace, so a fixed `": "` prefix would be bypassable.
fn apply_patch_all_paths(patch_text: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in patch_text.lines() {
        // The patch parser trims each marker line, so leading whitespace
        // (`  *** Add File: .env`) must not hide a header from the guard.
        let line = line.trim();
        let target = line
            .strip_prefix("*** Add File:")
            .or_else(|| line.strip_prefix("*** Update File:"))
            .or_else(|| line.strip_prefix("*** Delete File:"))
            .or_else(|| line.strip_prefix("*** Move to:"))
            .map(str::trim);
        if let Some(target) = target {
            if seen.insert(target.to_string()) {
                out.push(target.to_string());
            }
        }
    }
    out
}

/// Port of `apply_patch_added_content` (`apply-patch-input.sh:37-43`): every
/// added line (anything starting with `+`, including `+++`: the apply_patch
/// format has no `+++` header), with one leading `+` stripped, newline-joined.
fn apply_patch_added_content(patch_text: &str) -> String {
    patch_text
        .lines()
        .filter_map(|line| line.strip_prefix('+'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Write-checks every apply_patch target, then the added content. Shared by
/// Codex's write hook. Returns the first deny.
fn evaluate_apply_patch(
    p: Result<&Compiled, &str>,
    patch_text: &str,
    cwd: &str,
    manifest: &Path,
) -> GuardDecision {
    for path in apply_patch_all_paths(patch_text) {
        if path.is_empty() {
            continue;
        }
        let decision = evaluate_with_manifest(p, "write", "", &path, "", cwd, manifest);
        if decision.decision == "deny" {
            return decision;
        }
    }
    evaluate_with_manifest(
        p,
        "write",
        "",
        "",
        &apply_patch_added_content(patch_text),
        cwd,
        manifest,
    )
}

/// Port of `.claude/hooks/scripts/bash-guard.sh` / `.codex/hooks/scripts/bash-guard.sh`
/// (the two are structurally identical: same extraction, same response shape).
pub fn run_bash(p: Result<&Compiled, &str>, harness: &str, cwd: &str, manifest_path: &Path) {
    let payload = match read_stdin_object() {
        Ok(v) => v,
        Err(e) => {
            print_deny(&format!("shared guard failed closed: {e}"));
            return;
        }
    };
    let command = str_or_empty(&payload, "/tool_input/command");
    if command.trim().is_empty() {
        return; // exit 0, no output — matches `[ -z "$command" ] && exit 0`.
    }

    let decision = evaluate_with_manifest(p, "bash", &command, "", "", cwd, manifest_path);
    // On `Err` the deny already came from `evaluate_with_manifest`.
    if let (Ok(p), "codex") = (p, harness) {
        match crate::policy::is_interactive_launch(p, &command) {
            Ok(true) => {
                print_deny(INTERACTIVE_LAUNCH_REASON);
                return;
            }
            Ok(false) => {}
            Err(reason) => {
                print_deny(&format!("interactive_launch: {reason}"));
                return;
            }
        }
    }
    match decision.decision.as_str() {
        "deny" => print_deny(&decision.reason),
        "warn" => print_warn(&decision.reason),
        _ => {}
    }
}

/// Port of `.claude/hooks/scripts/write-guard.sh` / `.codex/hooks/scripts/write-guard.sh`.
/// Codex's apply_patch branch is gated on `harness == "codex"`, matching the
/// plan's explicit callout that only Codex sends apply_patch payloads;
/// Claude never emits `tool_name == "apply_patch"` or a `*** Begin Patch`
/// command, so gating is a safety margin rather than a behavior difference.
pub fn run_write(p: Result<&Compiled, &str>, harness: &str, cwd: &str, manifest_path: &Path) {
    let payload = match read_stdin_object() {
        Ok(v) => v,
        Err(e) => {
            print_deny(&format!("shared guard failed closed: {e}"));
            return;
        }
    };
    let tool_name = get_str(&payload, "/tool_name").unwrap_or("");
    let command = str_or_empty(&payload, "/tool_input/command");

    let is_apply_patch = harness == "codex"
        && (tool_name == "apply_patch" || command.starts_with("*** Begin Patch"));

    if is_apply_patch {
        let decision = evaluate_apply_patch(p, &command, cwd, manifest_path);
        if decision.decision == "deny" {
            print_deny(&decision.reason);
        }
        return;
    }

    let file_path = jq_alt(
        &payload,
        &[
            "/tool_input/file_path",
            "/tool_input/path",
            "/tool_input/notebook_path",
        ],
    );
    let content = format!(
        "{}{}{}",
        str_or_empty(&payload, "/tool_input/content"),
        str_or_empty(&payload, "/tool_input/new_string"),
        str_or_empty(&payload, "/tool_input/new_source")
    );
    let decision = evaluate_with_manifest(p, "write", "", &file_path, &content, cwd, manifest_path);
    if decision.decision == "deny" {
        print_deny(&decision.reason);
    }
}

/// Reads and parses stdin as a JSON object, failing closed (as `Err`) on
/// unreadable or non-object input. Used by `run_bash` and `run_write` to match
/// the antigravity wrapper's own fail-closed behavior on a bad payload.
fn read_stdin_object() -> Result<Value, &'static str> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|_| "unreadable hook payload")?;
    let value: Value = serde_json::from_str(&buf).map_err(|_| "unreadable hook payload")?;
    if value.is_object() {
        Ok(value)
    } else {
        Err("payload is not a dict")
    }
}

const WORKFLOW_ASK_REASON: &str =
    "run_workflow executes Python outside PreToolUse; confirm workflow script";

#[derive(Debug, Clone, PartialEq, Eq)]
struct AntigravityOutcome {
    stdout: Option<Value>,
    stderr: Option<String>,
}

impl AntigravityOutcome {
    fn allow() -> Self {
        Self {
            stdout: None,
            stderr: None,
        }
    }

    fn warn(reason: impl Into<String>) -> Self {
        Self {
            stdout: None,
            stderr: Some(reason.into()),
        }
    }

    fn deny(reason: &str) -> Self {
        Self {
            stdout: Some(serde_json::json!({"decision": "deny", "reason": reason})),
            stderr: None,
        }
    }

    fn ask(reason: &str) -> Self {
        Self {
            stdout: Some(serde_json::json!({"decision": "ask", "reason": reason})),
            stderr: None,
        }
    }
}

fn decode_hex_pair(hi: u8, lo: u8) -> Option<char> {
    let hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    Some(((hex(hi)? << 4) | hex(lo)?) as char)
}

/// Extracts Python string literals and space-joined `[...]`/`(...)` string
/// sequences from a `run_workflow` `Script` so `subprocess.run(['rm','-rf','/'])`,
/// `os.system('sudo ls')`, and `open('~/.ssh/id_ed25519')` reach `guard_eval`
/// in the command and path shapes `policy.toml` matches.
fn extract_python_strings_and_lists(script: &str) -> (Vec<String>, Vec<String>) {
    let mut literals = Vec::new();
    let mut argv_commands = Vec::new();
    let mut group_stack: Vec<Vec<String>> = Vec::new();
    let chars: Vec<char> = script.chars().collect();
    let n = chars.len();
    let mut i = 0;

    while i < n {
        let c = chars[i];
        if c == '#' {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '[' || c == '(' {
            group_stack.push(Vec::new());
            i += 1;
            continue;
        }
        if c == ']' || c == ')' {
            if let Some(group) = group_stack.pop() {
                if group.len() >= 2 {
                    argv_commands.push(group.join(" "));
                }
            }
            i += 1;
            continue;
        }
        if c == '\'' || c == '"' {
            let quote = c;
            let triple = i + 2 < n && chars[i + 1] == quote && chars[i + 2] == quote;
            i += if triple { 3 } else { 1 };
            let mut buf = String::new();
            while i < n {
                if triple {
                    if i + 2 < n
                        && chars[i] == quote
                        && chars[i + 1] == quote
                        && chars[i + 2] == quote
                    {
                        i += 3;
                        break;
                    }
                } else if chars[i] == quote || chars[i] == '\n' {
                    if chars[i] == quote {
                        i += 1;
                    }
                    break;
                }
                if chars[i] == '\\' && i + 1 < n {
                    let esc = chars[i + 1];
                    match esc {
                        'n' => {
                            buf.push('\n');
                            i += 2;
                        }
                        'r' => {
                            buf.push('\r');
                            i += 2;
                        }
                        't' => {
                            buf.push('\t');
                            i += 2;
                        }
                        '\\' | '\'' | '"' => {
                            buf.push(esc);
                            i += 2;
                        }
                        'x' if i + 3 < n
                            && chars[i + 2].is_ascii_hexdigit()
                            && chars[i + 3].is_ascii_hexdigit() =>
                        {
                            if let Some(ch) =
                                decode_hex_pair(chars[i + 2] as u8, chars[i + 3] as u8)
                            {
                                buf.push(ch);
                            }
                            i += 4;
                        }
                        _ => {
                            buf.push('\\');
                            buf.push(esc);
                            i += 2;
                        }
                    }
                } else {
                    buf.push(chars[i]);
                    i += 1;
                }
            }
            if let Some(top) = group_stack.last_mut() {
                top.push(buf.clone());
            }
            literals.push(buf);
            continue;
        }
        i += 1;
    }
    while let Some(group) = group_stack.pop() {
        if group.len() >= 2 {
            argv_commands.push(group.join(" "));
        }
    }
    (literals, argv_commands)
}

fn check_workflow_path_candidate(
    p: Result<&Compiled, &str>,
    candidate: &str,
    cwd: &str,
    manifest: &Path,
) -> Option<String> {
    if candidate.is_empty() {
        return None;
    }
    let read_decision = evaluate_with_manifest(p, "read", "", candidate, "", cwd, manifest);
    if read_decision.decision == "deny" {
        return Some(read_decision.reason);
    }
    // Check `[protected_paths]` and `[control_plane]` without flagging generated
    // docs named in read-only workflow prompts.
    let write_decision = evaluate_with_manifest(p, "write", "", candidate, "", cwd, Path::new(""));
    if write_decision.decision == "deny" {
        return Some(write_decision.reason);
    }
    None
}

fn check_workflow_script(
    p: Result<&Compiled, &str>,
    script: &str,
    cwd: &str,
    manifest: &Path,
) -> Option<String> {
    let raw_bash = evaluate_with_manifest(p, "bash", script, "", "", cwd, manifest);
    if raw_bash.decision == "deny" {
        return Some(raw_bash.reason);
    }
    let raw_write = evaluate_with_manifest(p, "write", "", "", script, cwd, Path::new(""));
    if raw_write.decision == "deny" {
        return Some(raw_write.reason);
    }

    let (literals, argv_commands) = extract_python_strings_and_lists(script);
    for cmd in &argv_commands {
        let d = evaluate_with_manifest(p, "bash", cmd, "", "", cwd, manifest);
        if d.decision == "deny" {
            return Some(d.reason);
        }
    }
    for lit in &literals {
        let d = evaluate_with_manifest(p, "bash", lit, "", "", cwd, manifest);
        if d.decision == "deny" {
            return Some(d.reason);
        }
        let trimmed = lit.trim();
        if !trimmed.is_empty() && !trimmed.chars().any(char::is_whitespace) {
            if let Some(reason) = check_workflow_path_candidate(p, trimmed, cwd, manifest) {
                return Some(reason);
            }
        } else {
            for word in trimmed.split_whitespace() {
                let cleaned = word.trim_matches(|c: char| {
                    matches!(
                        c,
                        '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | ':' | '\'' | '"'
                    )
                });
                if !cleaned.is_empty()
                    && (cleaned.contains('/')
                        || cleaned.starts_with('~')
                        || cleaned.starts_with('.'))
                {
                    if let Some(reason) = check_workflow_path_candidate(p, cleaned, cwd, manifest) {
                        return Some(reason);
                    }
                }
            }
        }
    }

    if let Ok(compiled) = p {
        for tok in compiled.path_token.find_iter(script) {
            match tok {
                Ok(m) => {
                    let cleaned = m
                        .as_str()
                        .trim_end_matches(|c: char| matches!(c, ')' | ']' | '}' | ',' | ';' | ':'));
                    if let Some(reason) = check_workflow_path_candidate(p, cleaned, cwd, manifest) {
                        return Some(reason);
                    }
                }
                Err(e) => return Some(format!("policy pattern error: {e}")),
            }
        }
    }
    None
}

fn evaluate_antigravity_workflow(
    p: Result<&Compiled, &str>,
    script: &str,
    script_path: &str,
    cwd: &str,
    manifest: &Path,
) -> AntigravityOutcome {
    if let Err(reason) = p {
        return AntigravityOutcome::deny(reason);
    }
    if !script_path.is_empty() {
        let read_decision = evaluate_with_manifest(p, "read", "", script_path, "", cwd, manifest);
        if read_decision.decision == "deny" {
            return AntigravityOutcome::deny(&read_decision.reason);
        }
        let normalized = crate::paths::normalize_str_in_cwd(script_path, cwd);
        if std::fs::metadata(&normalized).is_ok_and(|m| m.is_file() && m.len() <= 1_048_576) {
            if let Ok(disk_script) = std::fs::read_to_string(&normalized) {
                if let Some(reason) = check_workflow_script(p, &disk_script, cwd, manifest) {
                    return AntigravityOutcome::deny(&reason);
                }
            }
        }
    }
    if !script.is_empty() {
        if let Some(reason) = check_workflow_script(p, script, cwd, manifest) {
            return AntigravityOutcome::deny(&reason);
        }
    }
    AntigravityOutcome::ask(WORKFLOW_ASK_REASON)
}

fn evaluate_antigravity(
    p: Result<&Compiled, &str>,
    payload: Result<Value, &'static str>,
    default_cwd: &str,
    manifest: &Path,
) -> AntigravityOutcome {
    let payload = match payload {
        Ok(v) => v,
        Err(e) => return AntigravityOutcome::deny(&format!("shared guard failed closed: {e}")),
    };
    let Some(tool_call) = payload.get("toolCall").filter(|v| v.is_object()) else {
        return AntigravityOutcome::deny("shared guard failed closed: payload has no toolCall");
    };
    let empty = Value::Object(serde_json::Map::new());
    let args = tool_call
        .get("args")
        .filter(|v| v.is_object())
        .unwrap_or(&empty);
    let str_arg = |key: &str| -> String {
        args.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let cwd = [
        str_arg("Cwd"),
        str_or_empty(&payload, "/cwd"),
        str_or_empty(&payload, "/workspacePaths/0"),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or_else(|| default_cwd.to_string());
    let tool_name = tool_call.get("name").and_then(|v| v.as_str()).unwrap_or("");

    let script = str_arg("Script");
    let script_path = str_arg("ScriptPath");
    if tool_name == "run_workflow" || !script.is_empty() || !script_path.is_empty() {
        return evaluate_antigravity_workflow(p, &script, &script_path, &cwd, manifest);
    }

    // `manage_task` with `Action: "send_input"` types `Input` into a running
    // shell, so that text is the command the guard has to see.
    let command = if str_arg("Action") == "send_input" {
        str_arg("Input")
    } else {
        str_arg("CommandLine")
    };
    let path = [str_arg("TargetFile"), str_arg("Path")]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_default();
    let mut read_paths: Vec<String> = [
        str_arg("SearchPath"),
        str_arg("SearchDirectory"),
        str_arg("DirectoryPath"),
    ]
    .into_iter()
    .filter(|s| !s.is_empty())
    .collect();
    if let Some(arr) = args.get("Paths").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str().filter(|s| !s.is_empty()) {
                read_paths.push(s.to_string());
            }
        }
    }

    let mut parts = vec![
        str_arg("CodeContent"),
        str_arg("Content"),
        str_arg("ReplacementContent"),
        str_arg("Replacement"),
    ];
    if let Some(chunks) = args.get("ReplacementChunks").and_then(|v| v.as_array()) {
        for chunk in chunks {
            if let Some(s) = chunk.get("ReplacementContent").and_then(|v| v.as_str()) {
                parts.push(s.to_string());
            }
        }
    }
    if let Some(edits) = args.get("Edits").and_then(|v| v.as_array()) {
        for edit in edits {
            if let Some(s) = edit.get("Replacement").and_then(|v| v.as_str()) {
                parts.push(s.to_string());
            }
        }
    }
    let content = parts
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n");

    let is_search_or_dir_read = matches!(tool_name, "grep_search" | "find_by_name" | "list_dir");
    let is_read = is_search_or_dir_read
        || matches!(
            tool_name,
            "read_file" | "view_file" | "view_file_outline" | "view_code_item"
        );

    if !command.is_empty() {
        let decision = evaluate_with_manifest(p, "bash", &command, "", "", &cwd, manifest);
        return match decision.decision.as_str() {
            "deny" => AntigravityOutcome::deny(&decision.reason),
            "warn" => AntigravityOutcome::warn(decision.reason),
            _ => AntigravityOutcome::allow(),
        };
    }

    if !path.is_empty() {
        let tool = if is_read { "read" } else { "write" };
        let decision = evaluate_with_manifest(p, tool, "", &path, &content, &cwd, manifest);
        if decision.decision == "deny" {
            return AntigravityOutcome::deny(&decision.reason);
        }
        let mut warn_msg = if decision.decision == "warn" {
            Some(decision.reason)
        } else {
            None
        };
        for rp in &read_paths {
            let rd = evaluate_with_manifest(p, "read", "", rp, "", &cwd, manifest);
            if rd.decision == "deny" {
                return AntigravityOutcome::deny(&rd.reason);
            }
            if rd.decision == "warn" && warn_msg.is_none() {
                warn_msg = Some(rd.reason);
            }
        }
        return match warn_msg {
            Some(reason) => AntigravityOutcome::warn(reason),
            None => AntigravityOutcome::allow(),
        };
    }

    if !read_paths.is_empty() {
        let mut warn_msg = None;
        for rp in &read_paths {
            let decision = evaluate_with_manifest(p, "read", "", rp, "", &cwd, manifest);
            if decision.decision == "deny" {
                return AntigravityOutcome::deny(&decision.reason);
            }
            if decision.decision == "warn" && warn_msg.is_none() {
                warn_msg = Some(decision.reason);
            }
        }
        return match warn_msg {
            Some(reason) => AntigravityOutcome::warn(reason),
            None => AntigravityOutcome::allow(),
        };
    }

    if is_search_or_dir_read && !cwd.is_empty() {
        let decision = evaluate_with_manifest(p, "read", "", &cwd, "", &cwd, manifest);
        if decision.decision == "deny" {
            return AntigravityOutcome::deny(&decision.reason);
        }
    }

    AntigravityOutcome::allow()
}

/// `antigravity` (agy). The payload is `{toolCall: {name, args}, workspacePaths}`
/// with PascalCase args: `CommandLine`/`Cwd` for shell calls, `TargetFile` or
/// `Path` plus `CodeContent`/`Content` (`write_to_file`/`write_file`), top-level
/// `ReplacementContent`/`Replacement` (`replace_file_content`/`edit_file`), or
/// `ReplacementChunks[].ReplacementContent` / `Edits[].Replacement`
/// (`multi_replace_file_content`/`edit_file`) for file calls, `SearchPath` /
/// `SearchDirectory` / `DirectoryPath` / `Paths` for `grep_search` /
/// `find_by_name` / `list_dir` read checks, and `Script` / `ScriptPath` on
/// `run_workflow` (denying unsafe/protected inputs and otherwise returning
/// `{"decision":"ask",...}`). agy reads only the stdout decision, so every
/// outcome exits 0: deny prints `{"decision":"deny","reason":R}`, ask prints
/// `{"decision":"ask","reason":R}`, and allow and warn print nothing.
/// Empty stdout means "use the normal permission flow"; an explicit `allow`
/// would bypass agy's own prompts and sandbox, and agy 1.5.19 treats `{}` (an
/// empty decision) as a deny with an empty reason.
pub fn run_antigravity(p: Result<&Compiled, &str>, default_cwd: &str, manifest: &Path) -> i32 {
    let outcome = evaluate_antigravity(p, read_stdin_object(), default_cwd, manifest);
    if let Some(stderr) = outcome.stderr {
        eprintln!("{stderr}");
    }
    if let Some(stdout) = outcome.stdout {
        println!("{stdout}");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compiled() -> Compiled {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/policy.toml"
        ))
        .expect("read fixture policy.toml");
        crate::policy_file::parse(&text)
            .expect("parse fixture policy")
            .compile()
            .expect("compile fixture policy")
    }

    fn eval_agy(p: &Compiled, payload: Value) -> AntigravityOutcome {
        evaluate_antigravity(Ok(p), Ok(payload), "/tmp", Path::new("/nonexistent"))
    }

    #[test]
    fn antigravity_read_file_guards_protected_paths_and_allows_normal_reads() {
        let p = compiled();

        let denied = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "read_file",
                    "args": {"Path": "/Users/tester/.ssh/id_ed25519"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied.stdout,
            Some(serde_json::json!({
                "decision": "deny",
                "reason": "protected file blocked: /Users/tester/.ssh/id_ed25519"
            }))
        );

        let allowed_cp = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "read_file",
                    "args": {"Path": "/Users/tester/.config/ness/policy.toml"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(allowed_cp.stdout, None);

        let allowed_normal = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "read_file",
                    "args": {"Path": "/tmp/notes.txt"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(allowed_normal.stdout, None);
    }

    #[test]
    fn antigravity_grep_search_guards_search_path_and_paths_array() {
        let p = compiled();

        let denied_dir = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "grep_search",
                    "args": {"Query": "PRIVATE", "SearchPath": "/Users/tester/.ssh"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied_dir.stdout,
            Some(serde_json::json!({
                "decision": "deny",
                "reason": "protected file blocked: /Users/tester/.ssh"
            }))
        );

        let denied_env = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "grep_search",
                    "args": {"Query": "TOKEN", "SearchPath": "/Users/tester/.env"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied_env.stdout,
            Some(serde_json::json!({
                "decision": "deny",
                "reason": "protected file blocked: /Users/tester/.env"
            }))
        );

        let denied_paths_arr = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "grep_search",
                    "args": {
                        "Query": "KEY",
                        "Paths": ["/tmp/readme.md", "/Users/tester/.ssh"]
                    }
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied_paths_arr.stdout,
            Some(serde_json::json!({
                "decision": "deny",
                "reason": "protected file blocked: /Users/tester/.ssh"
            }))
        );

        let allowed = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "grep_search",
                    "args": {"Query": "todo", "SearchPath": "/tmp"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(allowed.stdout, None);
    }

    #[test]
    fn antigravity_find_by_name_and_list_dir_guard_directory_args() {
        let p = compiled();

        let denied_find = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "find_by_name",
                    "args": {"Pattern": "*", "SearchDirectory": "/Users/tester/.ssh"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied_find.stdout,
            Some(serde_json::json!({
                "decision": "deny",
                "reason": "protected file blocked: /Users/tester/.ssh"
            }))
        );

        let denied_list = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "list_dir",
                    "args": {"DirectoryPath": "/Users/tester/.ssh"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied_list.stdout,
            Some(serde_json::json!({
                "decision": "deny",
                "reason": "protected file blocked: /Users/tester/.ssh"
            }))
        );

        let allowed_find = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "find_by_name",
                    "args": {"Pattern": "*.rs", "SearchDirectory": "/tmp"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(allowed_find.stdout, None);

        let allowed_list = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "list_dir",
                    "args": {"DirectoryPath": "/tmp"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(allowed_list.stdout, None);
    }

    #[test]
    fn antigravity_run_workflow_denies_unsafe_inputs_and_asks_on_benign() {
        let p = compiled();
        let fake_secret = format!("{}IA{}", "AK", "A".repeat(16));

        // Dangerous argv list in Python Script
        let denied_rm = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "run_workflow",
                    "args": {"Script": "import subprocess; subprocess.run(['rm','-rf','/'])"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied_rm.stdout,
            Some(serde_json::json!({
                "decision": "deny",
                "reason": "Dangerous command pattern detected"
            }))
        );

        // Privilege escalation in Python Script
        let denied_sudo = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "run_workflow",
                    "args": {"Script": "import os; os.system('sudo ls')"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied_sudo.stdout,
            Some(serde_json::json!({
                "decision": "deny",
                "reason": "Privilege escalation blocked"
            }))
        );

        // Secret content in Python Script
        let denied_secret = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "run_workflow",
                    "args": {"Script": format!("token = '{fake_secret}'")}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied_secret.stdout,
            Some(serde_json::json!({
                "decision": "deny",
                "reason": "secret-like content detected"
            }))
        );

        // Protected path read inside Python Script
        let denied_protected_script = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "run_workflow",
                    "args": {"Script": "print(open('/Users/tester/.ssh/id_ed25519').read())"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied_protected_script
                .stdout
                .as_ref()
                .and_then(|v| v.get("decision"))
                .and_then(Value::as_str),
            Some("deny")
        );

        // Control-plane path inside Python Script
        let denied_cp_script = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "run_workflow",
                    "args": {"Script": "open('/Users/tester/.config/ness/policy.toml', 'w').write('x')"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied_cp_script
                .stdout
                .as_ref()
                .and_then(|v| v.get("decision"))
                .and_then(Value::as_str),
            Some("deny")
        );

        // Protected ScriptPath
        let denied_script_path = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "run_workflow",
                    "args": {"ScriptPath": "/Users/tester/.ssh/workflow.py"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            denied_script_path.stdout,
            Some(serde_json::json!({
                "decision": "deny",
                "reason": "protected file blocked: /Users/tester/.ssh/workflow.py"
            }))
        );

        // Benign workflow Script prompts (`decision: "ask"`) instead of silent allow
        let benign = eval_agy(
            &p,
            serde_json::json!({
                "toolCall": {
                    "name": "run_workflow",
                    "args": {"Script": "phase('Review')\nlog('ok')"}
                },
                "workspacePaths": ["/tmp"]
            }),
        );
        assert_eq!(
            benign.stdout,
            Some(serde_json::json!({
                "decision": "ask",
                "reason": WORKFLOW_ASK_REASON
            }))
        );
    }
}
