use ruck_sources::collect_staged_hunks;
use std::fs;
use std::process::Command;

fn git(dir: &std::path::Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(dir)
        .status()
        .expect("git command should run");
    assert!(status.success(), "git {:?} failed", args);
}

#[test]
fn only_scans_staged_diff_not_committed_or_unstaged() {
    let tmp = std::env::temp_dir().join(format!("ruck-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    git(&tmp, &["init"]);
    git(&tmp, &["config", "user.email", "test@example.com"]);
    git(&tmp, &["config", "user.name", "Test"]);

    // Commit a clean file (and even a historical line that shouldn't be re-scanned on later diffs).
    fs::write(tmp.join("app.rs"), "fn main() {\n    let ok = 1;\n}\n").unwrap();
    git(&tmp, &["add", "app.rs"]);
    git(&tmp, &["commit", "-m", "init"]);

    // Modify app.rs and stage ONLY the staged change.
    fs::write(
        tmp.join("app.rs"),
        "fn main() {\n    let ok = 1;\n    let staged_key = \"AKIAIOSFODNN7EXAMPLE\";\n}\n",
    )
    .unwrap();
    git(&tmp, &["add", "app.rs"]);

    // Create an unstaged file with a secret that MUST NOT appear in staged hunks.
    fs::write(
        tmp.join("unstaged.rs"),
        "let unstaged = \"ghp_123456789012345678901234567890123456\";\n",
    )
    .unwrap();

    let diffs = collect_staged_hunks(&tmp).expect("collect_staged_hunks should succeed");
    assert_eq!(diffs.len(), 1);
    assert_eq!(diffs[0].path, "app.rs");
    assert_eq!(diffs[0].added_lines.len(), 1);
    assert_eq!(diffs[0].added_lines[0].line_num, 3);
    assert!(
        String::from_utf8_lossy(&diffs[0].added_lines[0].content)
            .contains("AKIAIOSFODNN7EXAMPLE")
    );

    let _ = fs::remove_dir_all(&tmp);
}
