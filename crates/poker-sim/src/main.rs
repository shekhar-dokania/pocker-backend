//! Headless CLI entrypoint for `poker-sim` (`play`, `bench`, `chaos`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() {
    if let Err(err) = poker_sim::run_from_env() {
        eprintln!("poker-sim error: {err}");
        std::process::exit(1);
    }
}
