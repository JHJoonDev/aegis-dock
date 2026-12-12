use std::io::{self, Read};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let needs_stdin = args.first().map(String::as_str) == Some("git-guard")
        && args.iter().any(|a| a == "--hook");

    let stdin_buf = if needs_stdin {
        let mut buf = String::new();
        if let Err(e) = io::stdin().read_to_string(&mut buf) {
            eprintln!("aegis-guard: failed to read stdin: {e}");
            std::process::exit(2);
        }
        Some(buf)
    } else {
        None
    };

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let code = aegis_guard::run_with_io(&args, stdin_buf.as_deref(), &mut stdout, &mut stderr);
    std::process::exit(code);
}
