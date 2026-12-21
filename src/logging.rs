//! Log lines on standard error, as text or JSON. All of the `[log]` section
//! but the format can change while running (a Reload).
//!
//! - zinkhole's own events go out from the configured level up; the libraries
//!   it uses only from warnings up, unless the level is `debug`.
//! - What was asked for by itself goes out whatever the level: the query log
//!   ([`QUERIES`], with `log.queries`) and the summary ([`SUMMARY`], on
//!   SIGUSR1).

use std::io::{self, IsTerminal as _};

use tracing::level_filters::LevelFilter;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{Registry, fmt, reload};

use crate::config::{self, LogFormat, LogLevel};

/// The target of the query log: one line per query.
pub(crate) const QUERIES: &str = "zinkhole::query";
/// The target of the summary logged on SIGUSR1.
pub(crate) const SUMMARY: &str = "zinkhole::summary";

/// Changes the logging set up by [`init`].
#[derive(Debug, Clone)]
pub struct Logging {
    filter: reload::Handle<Targets, Registry>,
}

impl Logging {
    /// Logs as `settings` say from now on, except for the format.
    pub fn apply(&self, settings: &config::Log) {
        if let Err(error) = self.filter.reload(targets(settings)) {
            tracing::warn!(%error, "cannot change the logging");
        }
    }
}

/// Sets up logging as `settings` say; None if logging was already set up
/// (as in tests), which then stays as it was.
#[must_use]
pub fn init(settings: &config::Log) -> Option<Logging> {
    let (filter, handle) = reload::Layer::new(targets(settings));
    let ansi = io::stderr().is_terminal();
    let (text, json) = match settings.format {
        LogFormat::Text => (
            Some(fmt::layer().with_writer(io::stderr).with_ansi(ansi)),
            None,
        ),
        LogFormat::Json => (None, Some(fmt::layer().json().with_writer(io::stderr))),
    };
    tracing_subscriber::registry()
        .with(filter)
        .with(text)
        .with(json)
        .try_init()
        .ok()
        .map(|()| Logging { filter: handle })
}

fn targets(settings: &config::Log) -> Targets {
    let level = match settings.level {
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
    };
    // Libraries: warnings and errors (fewer if the level says so), and
    // everything at debug.
    let libraries = if level == LevelFilter::DEBUG {
        LevelFilter::DEBUG
    } else {
        level.min(LevelFilter::WARN)
    };
    Targets::new()
        .with_target("zinkhole", level)
        .with_target(
            QUERIES,
            if settings.queries {
                LevelFilter::INFO
            } else {
                LevelFilter::OFF
            },
        )
        .with_target(SUMMARY, LevelFilter::INFO)
        .with_default(libraries)
}

#[cfg(test)]
mod tests {
    use tracing::Level;

    use super::*;

    #[test]
    fn the_query_log_and_the_summary_do_not_depend_on_the_level() {
        for level in [
            LogLevel::Error,
            LogLevel::Warn,
            LogLevel::Info,
            LogLevel::Debug,
        ] {
            for queries in [false, true] {
                let targets = targets(&config::Log {
                    level,
                    queries,
                    ..config::Log::default()
                });
                assert_eq!(targets.would_enable(QUERIES, &Level::INFO), queries);
                assert!(targets.would_enable(SUMMARY, &Level::INFO));
                assert_eq!(
                    targets.would_enable("zinkhole::serve", &Level::INFO),
                    matches!(level, LogLevel::Info | LogLevel::Debug)
                );
                assert_eq!(
                    targets.would_enable("hickory_net", &Level::INFO),
                    level == LogLevel::Debug
                );
            }
        }
    }
}
