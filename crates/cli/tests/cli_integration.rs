use std::process::Command;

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
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/hardened/AGENTS.md");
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
