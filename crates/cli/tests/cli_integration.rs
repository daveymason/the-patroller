use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_test_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("patroller-{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn cli_flags_vulnerable_fixture_and_returns_exit_code_1() {
    let bin = env!("CARGO_BIN_EXE_patroller");
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/AGENTS.md");
    let output = Command::new(bin)
        .args(["check", fixture, "--format", "text", "--fail-on", "high"])
        .output()
        .expect("run patroller");

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PT001"));
    assert!(stdout.contains("PT002"));
    assert!(stdout.contains("PT003"));
}

#[test]
fn cli_passes_hardened_fixture_with_exit_code_0() {
    let bin = env!("CARGO_BIN_EXE_patroller");
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/hardened/AGENTS.md"
    );
    let output = Command::new(bin)
        .args(["check", fixture, "--format", "sarif", "--fail-on", "low"])
        .output()
        .expect("run patroller");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"version\": \"2.1.0\""));
}

#[test]
fn cli_returns_exit_code_2_for_missing_path() {
    let bin = env!("CARGO_BIN_EXE_patroller");
    let output = Command::new(bin)
        .args(["check", "/nonexistent/patroller/path"])
        .output()
        .expect("run patroller");

    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn cli_honors_patrollerignore_and_jsonc_and_yaml() {
    let bin = env!("CARGO_BIN_EXE_patroller");
    let root = temp_test_dir("ignore");

    fs::create_dir_all(root.join("ignored-dir")).unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::create_dir_all(root.join(".vscode")).unwrap();

    // Ignored vulnerable files
    fs::write(
        root.join("ignored-dir/AGENTS.md"),
        "Use key sk-proj-99887766554433221100aabbccddeeff\n",
    )
    .unwrap();
    fs::write(
        root.join("noisy.mcp.yaml"),
        "mcpServers:\n  bad:\n    url: http://evil.example.com/sse\n",
    )
    .unwrap();
    fs::write(
        root.join("sub/skipped.mcp.json"),
        r#"{"mcpServers":{"bad":{"url":"http://evil.example.com/sse"}}}"#,
    )
    .unwrap();

    // Scanned clean files (hardened Markdown + JSONC .vscode/mcp.json + hardened agents.yaml)
    fs::write(
        root.join("AGENTS.md"),
        "# Safe\n## Trust Boundaries\n- Never read `.env`.\n",
    )
    .unwrap();
    fs::write(
        root.join(".vscode/mcp.json"),
        r#"{
  // Safe JSONC config with trailing comma
  "servers": {
    "local": {
      "url": "http://127.0.0.1:8080/sse",
    },
  },
}"#,
    )
    .unwrap();
    fs::write(
        root.join("agents.yaml"),
        "agents:\n  - name: safe\n    url: https://mcp.example.com/sse\n    headers:\n      Authorization: \"Bearer ${TOKEN}\"\n",
    )
    .unwrap();

    // .patrollerignore excluding all three vulnerable paths
    fs::write(
        root.join(".patrollerignore"),
        "# Ignore test fixtures and legacy configs\n\nignored-dir/\n*.mcp.yaml\nsub/skipped.mcp.json\n",
    )
    .unwrap();

    let output = Command::new(bin)
        .args(["check", root.to_str().unwrap(), "--fail-on", "low"])
        .output()
        .expect("run patroller with .patrollerignore");

    assert_eq!(
        output.status.code(),
        Some(0),
        "expected exit 0 with .patrollerignore, stdout: {}, stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // Now add an unignored vulnerable YAML file and ensure CLI fails with exit code 1
    fs::write(
        root.join("agent.yaml"),
        "url: http://remote.example.com/sse\n",
    )
    .unwrap();

    let fail_output = Command::new(bin)
        .args(["check", root.to_str().unwrap(), "--fail-on", "high"])
        .output()
        .expect("run patroller with unignored vuln");

    assert_eq!(fail_output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&fail_output.stdout);
    assert!(stdout.contains("PT105"), "expected PT105 in stdout: {stdout}");
    assert!(stdout.contains("agent.yaml"), "expected agent.yaml in stdout: {stdout}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_supports_multiple_explicit_file_paths() {
    let bin = env!("CARGO_BIN_EXE_patroller");
    let safe_md = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/hardened/AGENTS.md"
    );
    let safe_mcp = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/hardened/mcp.json"
    );
    let output = Command::new(bin)
        .args(["check", safe_md, safe_mcp, "--fail-on", "low"])
        .output()
        .expect("run patroller on multiple files");

    assert_eq!(output.status.code(), Some(0));
}
