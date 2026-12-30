//! The program itself, on pipes of its own as the worker gives it.

use std::io::Read as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A gateway that sends nothing is given up on after ten seconds, and the
/// program leaves then, though a read of its input still waits and the gateway
/// holds the other end.
#[test]
fn it_exits_while_the_gateway_holds_the_input() {
    let mut program = Command::new(env!("CARGO_BIN_EXE_keybash-rdp-proxy"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the program");
    let input = program.stdin.take().expect("its input");
    let began = Instant::now();
    let mut ended = false;
    while !ended && began.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(50));
        ended = program.try_wait().expect("its state").is_some();
    }
    drop(input);
    let _ = program.kill();
    let _ = program.wait();
    assert!(ended, "it stays while the gateway holds its input");
    let mut said = Vec::new();
    let mut output = program.stdout.take().expect("its output");
    output.read_to_end(&mut said).expect("what it said");
    assert!(said.is_empty(), "it said {said:?}");
}
