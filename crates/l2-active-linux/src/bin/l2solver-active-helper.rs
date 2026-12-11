fn main() {
    let mut args = std::env::args_os().skip(1);
    let result = match (args.next(), args.next(), args.next()) {
        (None, None, None) => l2_active_linux::run_helper(),
        (Some(mode), Some(timeout), None) if mode == "--arp-lab-supervisor" => timeout
            .to_str()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| std::io::Error::other("invalid ARP lab timeout"))
            .and_then(l2_active_linux::run_arp_lab_supervisor),
        (Some(mode), None, None) if mode == "--arp-lab-role" => l2_active_linux::run_arp_lab_role(),
        _ => {
            eprintln!("invalid helper arguments");
            std::process::exit(1);
        }
    };
    if let Err(error) = result {
        eprintln!("helper failed: {}", error.to_string().escape_debug());
        std::process::exit(1);
    }
}
