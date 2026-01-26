use indicatif::{ProgressBar, ProgressStyle};
use std::io::IsTerminal;

/// Create a spinner for indeterminate progress (Phase 1: baselines).
/// Returns None if disabled or stderr is not a TTY.
pub fn create_spinner(message: &str, disable: bool) -> Option<ProgressBar> {
    if disable || !std::io::stderr().is_terminal() {
        return None;
    }

    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::default_spinner()
            .template("{spinner:.cyan} {msg} ({pos} commits)")
            .expect("valid template"),
    );
    pb.set_message(message.to_string());
    Some(pb)
}

/// Create a progress bar for determinate progress (Phase 2: scoring).
/// Returns None if disabled or stderr is not a TTY.
pub fn create_progress_bar(total: u64, message: &str, disable: bool) -> Option<ProgressBar> {
    if disable || !std::io::stderr().is_terminal() {
        return None;
    }

    let pb = ProgressBar::new(total);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.cyan} {msg} [{bar:40.cyan/blue}] {pos}/{len} ({percent}%)")
            .expect("valid template")
            .progress_chars("=>-"),
    );
    pb.set_message(message.to_string());
    Some(pb)
}
