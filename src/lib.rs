//! rust-uptime: checks URLs and reports status, response time, and certificate expiry.

pub mod cert;
pub mod check;
pub mod options;
pub mod report;

pub use options::VERSION;
