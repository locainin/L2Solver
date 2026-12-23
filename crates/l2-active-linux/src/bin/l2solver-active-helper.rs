fn main() {
    if std::env::args_os().nth(1).is_some() {
        eprintln!("invalid helper arguments");
        std::process::exit(1);
    }
    if let Err(error) = l2_active_linux::run_helper() {
        eprintln!("helper failed: {}", error.to_string().escape_debug());
        std::process::exit(1);
    }
}
