//! The filter for secrets over the tree's own text files: code, documents and lock files, with the names and the forms of
//! every secret that ai-env knows, and no secret. A false alarm would stop an agent that sends one of them.

use ai_env_messenger::secrets::{find, Rule};
use std::path::{Path, PathBuf};

/// The files in which the filter may find something, each with the reason. There is none: a hit is a secret, which must leave
/// the file, or a form that the filter's rules and their list of harmless texts do not know yet.
const ACCEPTED: [(&str, Rule); 0] = [];

/// The folders that are left out, by their paths' ends: what git leaves out, for it can be large or hold real secrets, and this
/// test must not open that.
const NOT_OURS: [&str; 8] = [".git", "target", "node_modules", "data", "plans", "logs", "infra/bin", "infra/config"];

/// Whether a file is one of the kinds that are committed. A stack's or a worker's own settings are not.
fn is_ours(name: &str) -> bool {
    let kinds = ["rs", "md", "toml", "lock", "ts", "json", "sh", "py", "yml", "swift", "mk"];
    let kind = name.rsplit_once('.').map_or("", |(_, kind)| kind);
    let named = ["Makefile", "Dockerfile", "Pulumi.yaml"].contains(&name);
    let settings = ["worker.toml", "credentials.json"].contains(&name) || name.ends_with("-service.json");
    (kinds.contains(&kind) || named) && !settings
}

fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a directory").map(|entry| entry.expect("an entry")) {
        let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
        let kind = entry.file_type().expect("a kind");
        if kind.is_dir() && !NOT_OURS.iter().any(|end| path.ends_with(end)) {
            collect(&path, files);
        } else if kind.is_file() && is_ours(&name) {
            files.push(path);
        }
    }
}

/// The line that the first hit ends in.
fn line_of(text: &str) -> usize {
    let ends: Vec<usize> = text.match_indices('\n').map(|(i, _)| i).collect();
    ends.partition_point(|end| find(&text[..*end]).is_none()) + 1
}

/// Each hit by its place and its kind, never by its text: it can be a real secret.
#[test]
fn the_trees_own_files_pass() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).expect("the workspace");
    let mut files = Vec::new();
    collect(root, &mut files);
    let mut hits = Vec::new();
    for file in &files {
        let name = file.strip_prefix(root).expect("a file of the tree").display().to_string();
        let Ok(text) = std::fs::read_to_string(file) else { continue };
        if let Some(rule) = find(&text).filter(|rule| !ACCEPTED.contains(&(name.as_str(), *rule))) {
            hits.push(format!("{name}:{}: {}", line_of(&text), rule.word()));
        }
    }
    assert!(hits.is_empty(), "{} hits:\n{}", hits.len(), hits.join("\n"));
    // The walk went where the files are.
    assert!(files.len() > 400, "{} files", files.len());
    for one in ["README.md", "Cargo.lock", "Makefile", "infra/package-lock.json", ".github/workflows/ci.yml", "crates/ai-env-messenger/src/secrets.rs", "crates/ai-env-cli/src/bin/ai-env.rs"] {
        assert!(files.contains(&root.join(one)), "{one}");
    }
}
