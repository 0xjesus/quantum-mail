use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_quantum-mail"))
}

#[test]
fn version_flag_prints_name_and_version() {
    let out = bin().arg("--version").output().expect("run binary");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        stdout.trim(),
        format!("quantum-mail {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn no_arguments_shows_usage_and_fails() {
    let out = bin().output().expect("run binary");
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("Usage"), "stderr: {stderr}");
}
