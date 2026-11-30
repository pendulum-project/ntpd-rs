//! Logic for steering OS clocks, aimed at NTP and PTP.

#[cfg(target_os = "linux")]
mod linux_ioctls;

/// Low-level access to unix clocks.
#[cfg(unix)]
pub mod unix;
