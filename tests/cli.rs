//! End-to-end checks against the real binary and a real file on disk.

use std::path::PathBuf;
use std::process::Command;

fn binpeek() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_binpeek"))
}

fn run(args: &[&str]) -> (String, String, i32) {
    let output = Command::new(binpeek())
        .args(args)
        .output()
        .expect("binpeek runs");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code().unwrap_or(-1),
    )
}

#[test]
fn describes_itself() {
    let me = binpeek();
    let (stdout, _, code) = run(&["info", me.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("format"), "unexpected output: {stdout}");
    assert!(
        stdout.contains("ELF") || stdout.contains("Mach-O") || stdout.contains("PE"),
        "no recognised format in: {stdout}"
    );
}

#[test]
fn prints_a_section_table() {
    let me = binpeek();
    let (stdout, _, code) = run(&["sections", me.to_str().unwrap()]);
    assert_eq!(code, 0);
    if stdout.contains("NAME") {
        assert!(stdout.contains(".text") || stdout.contains(".rodata") || stdout.contains("text"));
    }
}

#[test]
fn finds_strings_in_own_binary() {
    let me = binpeek();
    let (stdout, _, code) = run(&[
        "strings",
        me.to_str().unwrap(),
        "--min",
        "6",
        "--limit",
        "400",
    ]);
    assert_eq!(code, 0);
    assert!(stdout.lines().count() > 10, "too few strings found");
    assert!(stdout.lines().all(|line| line.starts_with("0x")));
}

#[test]
fn entropy_is_reported_for_the_whole_file() {
    let me = binpeek();
    let (stdout, _, code) = run(&["entropy", me.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("bits/byte"));
    let value: f64 = stdout
        .split_whitespace()
        .nth(2)
        .expect("entropy value")
        .parse()
        .expect("entropy is a number");
    assert!(
        (0.0..=8.0).contains(&value),
        "entropy out of range: {value}"
    );
}

#[test]
fn missing_file_fails_with_a_message() {
    let (_, stderr, code) = run(&["info", "/nonexistent/binpeek-test"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("cannot read"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn unknown_command_fails() {
    let me = binpeek();
    let (_, stderr, code) = run(&["disassemble", me.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("unknown command"));
}

#[test]
fn help_explains_the_commands() {
    let (stdout, _, code) = run(&["--help"]);
    assert_eq!(code, 0);
    for command in ["info", "sections", "strings", "entropy"] {
        assert!(stdout.contains(command), "help misses {command}");
    }
}
