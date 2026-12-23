fn main() {
    // Exit codes: 0 ok/cancelled, 1 runtime failure, 2 usage error
    // (nyams_cli::exit; dispatch lives in nyams::app).
    std::process::exit(nyams::run())
}
