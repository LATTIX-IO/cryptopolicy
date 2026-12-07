//! Binary entry point for the standalone policy authoring CLI.

use std::io::{self, IsTerminal};

fn main() {
    let stdin = io::stdin();
    let input_is_terminal = stdin.is_terminal();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut output = stdout.lock();
    let mut error_output = stderr.lock();
    let code = cryptopolicy_cli::run(
        std::env::args_os(),
        &mut input,
        &mut output,
        &mut error_output,
        input_is_terminal,
    );
    std::process::exit(code);
}
