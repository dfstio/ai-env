//! Clone of the Claude extension's transcript-mirror key (2.1.278): given the
//! projects root and the `filePath` of a `transcript_mirror` frame, decide
//! where the entries belong — or reject the path.
//!
//! Rules: `rel = path.relative(root, file)`; `..` first or absolute → none;
//! fewer than 2 segments → none; exactly 2 with a `.jsonl` second segment →
//! `{project_key, session_id}`; 3 segments → none; 4 or more →
//! `{project_key, session_id, subpath}` with `.jsonl` stripped from the last
//! segment only.
//!
//! S9: [`is_unmirrored`] tells the lines a transcript holds that its mirror
//! frames never carry (2.1.302's `api-request*` records).
use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorKey {
    pub project_key: String,
    pub session_id: String,
    pub subpath: Option<String>,
}

/// Lexical clone of POSIX `path.resolve` for an absolute input: collapses
/// `//`, `.` and `..` without touching the filesystem.
fn node_resolve(p: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s.to_string()),
        }
    }
    out
}

/// Lexical clone of POSIX `path.relative(from, to)`.
pub fn node_relative(from: &str, to: &str) -> String {
    let f = node_resolve(from);
    let t = node_resolve(to);
    let common = f.iter().zip(t.iter()).take_while(|(a, b)| a == b).count();
    let mut parts: Vec<&str> = vec![".."; f.len() - common];
    parts.extend(t[common..].iter().map(String::as_str));
    parts.join("/")
}

fn strip_jsonl(s: &str) -> String {
    s.strip_suffix(".jsonl").unwrap_or(s).to_string()
}

#[must_use]
pub fn mirror_key(projects_root: &str, file_path: &str) -> Option<MirrorKey> {
    let rel = node_relative(projects_root, file_path);
    let segs: Vec<&str> = rel.split('/').collect();
    if segs[0] == ".." || rel.starts_with('/') {
        return None;
    }
    if segs.len() < 2 {
        return None;
    }
    let project_key = segs[0].to_string();
    let second = segs[1];
    if segs.len() == 2 {
        if second.ends_with(".jsonl") {
            return Some(MirrorKey { project_key, session_id: strip_jsonl(second), subpath: None });
        }
        return None;
    }
    if segs.len() >= 4 {
        let mut rest: Vec<String> = segs[2..].iter().map(|s| (*s).to_string()).collect();
        if let Some(last) = rest.last_mut() {
            *last = strip_jsonl(last);
        }
        return Some(MirrorKey { project_key, session_id: second.to_string(), subpath: Some(rest.join("/")) });
    }
    None
}

/// Is `line` (one transcript line, its newline or not) a record the CLI
/// writes to its transcript but never to a mirror frame: a top-level `type`
/// that starts with `api-request` (2.1.302's `api-request` and
/// `api-request-blob`)? A substring pre-check for `"api-request` first, then
/// the top-level `type` alone is parsed; a line that does not parse (a torn
/// last line) is kept: false.
#[must_use]
pub fn is_unmirrored(line: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"\"api-request";
    #[derive(Deserialize)]
    struct Kind {
        #[serde(rename = "type")]
        kind: Option<String>,
    }
    if !line.windows(NEEDLE.len()).any(|w| w == NEEDLE) {
        return false;
    }
    serde_json::from_slice::<Kind>(line).ok().and_then(|k| k.kind).is_some_and(|t| t.starts_with("api-request"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_relative_kats() {
        assert_eq!(node_relative("/a/b", "/a/b/c"), "c");
        assert_eq!(node_relative("/a/b", "/a/c"), "../c");
        assert_eq!(node_relative("/a", "/a"), "");
        assert_eq!(node_relative("/a/b/", "/a//b/./c"), "c");
    }

    /// Under a home of the test's own; the project is named as the extension
    /// names one: its path, every character but a letter or a digit a dash.
    #[test]
    fn mirror_key_kats() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_str().unwrap();
        let root = format!("{home}/.claude/projects");
        let project: String = format!("{home}/work").chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        let session = uuid::Uuid::now_v7().to_string();
        let agent = format!("agent-a{}", crate::temp_values::random_hex(16));
        let key = |sub: Option<&str>| Some(MirrorKey { project_key: project.clone(), session_id: session.clone(), subpath: sub.map(str::to_string) });
        assert_eq!(mirror_key(&root, &format!("{root}/{project}/{session}.jsonl")), key(None));
        assert_eq!(
            mirror_key(&root, &format!("{root}/{project}/{session}/subagents/{agent}.jsonl")),
            key(Some(&format!("subagents/{agent}")))
        );
        assert_eq!(
            mirror_key(&root, &format!("{root}/{project}/{session}/subagents/workflows/x.jsonl")),
            key(Some("subagents/workflows/x"))
        );
        assert_eq!(
            mirror_key(&root, &format!("{root}/{project}/{session}/subagents/agent-a1.meta.json")),
            key(Some("subagents/agent-a1.meta.json"))
        );
        assert_eq!(mirror_key(&root, &format!("{root}/{project}/{session}/subagents")), None);
        assert_eq!(mirror_key(&root, &format!("{root}/{project}/{session}.meta.json")), None);
        assert_eq!(mirror_key(&root, &format!("{root}/{project}")), None);
        assert_eq!(mirror_key(&root, &format!("{home}/other/{project}/{session}.jsonl")), None);
        assert_eq!(mirror_key(&root, &format!("{root}/../projects/{project}/{session}.jsonl")), key(None));
        assert_eq!(mirror_key(&root, &format!("{root}/{project}/{session}/x.jsonl")), None);
        assert_eq!(mirror_key(&root, &root), None);
    }

    /// 2.1.302's `api-request` records are the transcript's own; every other
    /// line (an entry quoting the words, a nested `type`, a torn line) is mirrored.
    #[test]
    fn api_request_lines_are_unmirrored_and_a_torn_line_is_kept() {
        for unmirrored in [
            &br#"{"type":"api-request","requestId":"req_fake_1_1","sessionId":"s","timestamp":"2026-10-17T00:00:00.000Z"}"#[..],
            br#"{"type":"api-request-blob","requestId":"req_fake_1_1","blob":"ZmFrZQ=="}"#,
            b"{\"requestId\":\"r\",\"type\":\"api-request\"}\n",
        ] {
            assert!(is_unmirrored(unmirrored), "{}", String::from_utf8_lossy(unmirrored));
        }
        for kept in [
            &br#"{"type":"user","message":{"role":"user","content":"what is an \"api-request\"?"}}"#[..],
            br#"{"type":"assistant","message":{"content":[{"type":"api-request"}]}}"#,
            br#"{"type":"api-request","requestId":"torn"#,
            br#"{"type":"summary","summary":"x"}"#,
            br#"{"kind":"api-request"}"#,
            b"",
            b"not json",
        ] {
            assert!(!is_unmirrored(kept), "{}", String::from_utf8_lossy(kept));
        }
    }
}
