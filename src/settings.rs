//! The Policy settings in force, and where they come from: that is what the
//! sync role decides, and all that is said about a role is said here.
//!
//! - **Alone**: from the config file, at start and on a Reload.
//! - **Origin**: the same, and they are served to the replicas.
//! - **Replica**: from its origin. It starts from the settings it saved, if
//!   they are still valid here, else with none; then it syncs every interval,
//!   and at once on a Reload. What the origin serves is checked as the
//!   replica's own file would be, put in force, and saved.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

use crate::client::ClientError;
use crate::config::{self, Config, PolicySettings, Role};
use crate::metrics;
use crate::policy::Policy;
use crate::refresh::RefreshSettings;
use crate::sync::{Fetched, Origin, PublishError, Replica, Synced};

/// Failed syncs in a row before a warning.
const WARN_AFTER: u64 = 3;

/// Why there is nothing to put in force.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("cannot serve the Policy settings: {0}")]
    Publish(#[from] PublishError),
    #[error(transparent)]
    Client(#[from] ClientError),
}

/// A Reload that changes the sync role, which needs a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("changing the sync role (from {from} to {to}) needs a restart")]
pub struct RoleChanged {
    pub from: Role,
    pub to: Role,
}

/// The Policy settings in force: in the Policy, and their list sources and
/// Refresh interval for the Refresh.
#[derive(Debug)]
pub struct InForce {
    policy: Arc<Policy>,
    refresh: watch::Sender<RefreshSettings>,
    by: By,
}

/// What an instance is to sync, with what that takes.
#[derive(Debug)]
enum By {
    Alone,
    Origin(Arc<Origin>),
    Replica(Arc<Follower>),
}

impl InForce {
    /// Puts the settings in force that an instance with `config` starts with.
    ///
    /// # Errors
    ///
    /// An origin cannot serve its settings, or a replica's HTTP client cannot
    /// be set up.
    pub fn start(config: &Config, metrics: &Arc<metrics::State>) -> Result<InForce, StartError> {
        let (settings, by) = match &config.sync {
            None => (config.policy_settings(), By::Alone),
            Some(config::Sync::Origin { secret }) => {
                let settings = config.policy_settings();
                let origin = Origin::new(secret, &settings, Arc::clone(metrics))?;
                (settings, By::Origin(Arc::new(origin)))
            }
            Some(config::Sync::Replica {
                secret,
                origin,
                interval_secs,
                state_dir,
            }) => {
                let (settings, follower) = Follower::start(
                    Replica::new(&origin.0, secret, state_dir)?,
                    config.server.clone(),
                    Duration::from_secs(u64::from(*interval_secs)),
                    Arc::clone(metrics),
                );
                (settings, By::Replica(Arc::new(follower)))
            }
        };
        let (refresh, _) = watch::channel(RefreshSettings::of(&settings));
        Ok(InForce {
            policy: Arc::new(Policy::new(&settings)),
            refresh,
            by,
        })
    }

    #[must_use]
    pub fn policy(&self) -> &Arc<Policy> {
        &self.policy
    }

    /// What the Refresh needs of the settings in force, now and after every
    /// change.
    #[must_use]
    pub fn refresh_settings(&self) -> watch::Receiver<RefreshSettings> {
        self.refresh.subscribe()
    }

    /// `GET /sync`, on an origin.
    #[must_use]
    pub fn router(&self) -> Option<axum::Router> {
        match &self.by {
            By::Origin(origin) => Some(Arc::clone(origin).router()),
            By::Alone | By::Replica(_) => None,
        }
    }

    /// On a replica: syncs with its origin until `shutdown`.
    #[must_use]
    pub fn syncing(
        self: &Arc<Self>,
        shutdown: CancellationToken,
    ) -> Option<impl Future<Output = ()> + Send + use<>> {
        let By::Replica(follower) = &self.by else {
            return None;
        };
        let (follower, in_force) = (Arc::clone(follower), Arc::clone(self));
        Some(async move { follower.follow(&in_force, shutdown).await })
    }

    /// Applies `new`, the config file read again: its Policy settings are put
    /// in force (and served, on an origin), or on a replica a sync is done at
    /// once.
    ///
    /// # Errors
    ///
    /// The sync role changed; nothing is applied then.
    pub fn reload(&self, new: &Config) -> Result<(), RoleChanged> {
        let (from, to) = (self.role(), new.role());
        if from != to {
            return Err(RoleChanged { from, to });
        }
        match &self.by {
            By::Alone => self.apply(&new.policy_settings()),
            By::Origin(origin) => {
                let settings = new.policy_settings();
                self.apply(&settings);
                if let Err(error) = origin.publish(&settings) {
                    tracing::error!(%error, "cannot serve the new settings to the replicas");
                }
            }
            By::Replica(follower) => follower.now.notify_one(),
        }
        Ok(())
    }

    fn role(&self) -> Role {
        match self.by {
            By::Alone => Role::Alone,
            By::Origin(_) => Role::Origin,
            By::Replica(_) => Role::Replica,
        }
    }

    fn apply(&self, settings: &PolicySettings) {
        self.policy.apply(settings);
        self.refresh.send_replace(RefreshSettings::of(settings));
    }
}

/// A replica following its origin.
#[derive(Debug)]
struct Follower {
    replica: Replica,
    /// This instance's `[server]` section, which synced settings must fit.
    server: config::Server,
    /// The `ETag` of the saved settings it started with, if it had any.
    started_with: Option<String>,
    interval: Duration,
    /// Notified to sync at once.
    now: Notify,
    metrics: Arc<metrics::State>,
}

impl Follower {
    /// A follower, and the settings to start with: the saved ones if they are
    /// valid here, else none until the first sync.
    fn start(
        replica: Replica,
        server: config::Server,
        interval: Duration,
        metrics: Arc<metrics::State>,
    ) -> (PolicySettings, Follower) {
        let mut follower = Follower {
            replica,
            server,
            started_with: None,
            interval,
            now: Notify::new(),
            metrics,
        };
        follower.can_save(&follower.replica.check_state_dir());
        let settings = follower.saved().map(|(settings, etag)| {
            follower.started_with = Some(etag);
            settings
        });
        (settings.unwrap_or_default(), follower)
    }

    /// The settings saved earlier and their `ETag`, if they are valid here.
    fn saved(&self) -> Option<(PolicySettings, String)> {
        let file = self.replica.state_file().display();
        match self.replica.load_state() {
            Ok(Some(saved)) => match self.server.synced_settings(&saved.text) {
                Ok(settings) => {
                    tracing::info!(%file, "starting from the settings synced earlier");
                    return Some((settings, saved.etag));
                }
                Err(error) => {
                    tracing::warn!(%file, "the settings synced earlier are invalid here: {error}");
                }
            },
            Ok(None) => {
                tracing::info!("no settings synced yet; blocking starts with the first sync");
            }
            Err(error) => {
                tracing::warn!(%file, %error, "cannot use the settings synced earlier");
            }
        }
        None
    }

    /// Reports whether the synced settings can be saved.
    fn can_save(&self, saved: &std::io::Result<()>) {
        self.metrics.state_file(saved.is_ok());
        if let Err(error) = saved {
            tracing::error!(
                file = %self.replica.state_file().display(),
                %error,
                "cannot save the synced settings: a restart while the origin is down would start without them"
            );
        }
    }

    /// Syncs every `interval`, and at once when `now` is notified, until
    /// `shutdown`.
    async fn follow(&self, in_force: &InForce, shutdown: CancellationToken) {
        let origin = self.replica.origin();
        tracing::info!(
            %origin,
            "syncing the Policy settings every {} s",
            self.interval.as_secs()
        );
        // The `ETag` of the origin's settings this replica knows.
        let mut have = self.started_with.clone();
        let mut failures: u64 = 0;
        // The origin's current settings are refused here.
        let mut rejected = false;
        loop {
            // A fetch can take as long as its timeout: a shutdown does not
            // wait for it, and nothing fetched after it is put in force.
            let fetched = tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                fetched = self.replica.fetch(have.as_deref()) => fetched,
            };
            match fetched {
                Ok(fetched) => {
                    if failures >= WARN_AFTER {
                        tracing::info!(%origin, "syncing again");
                    }
                    failures = 0;
                    if let Fetched::Changed(synced) = fetched {
                        rejected = !self.accept(&synced, in_force);
                        // Also after invalid settings: they are not fetched
                        // and logged again until the origin's settings
                        // change (the Metrics show them refused meanwhile).
                        have = Some(synced.etag);
                    }
                    if rejected {
                        self.metrics.sync_rejected();
                    } else {
                        self.metrics.synced(SystemTime::now());
                    }
                }
                Err(error) => {
                    failures += 1;
                    self.metrics.sync_failed();
                    if failures == WARN_AFTER {
                        tracing::warn!(%origin, %error, "syncing failed {WARN_AFTER} times in a row; keeping the last settings");
                    } else {
                        tracing::debug!(%origin, %error, "sync failed");
                    }
                }
            }
            tokio::select! {
                () = tokio::time::sleep(self.interval) => {}
                () = self.now.notified() => {}
                () = shutdown.cancelled() => return,
            }
        }
    }

    /// Puts `synced` in force and saves it, if it is valid here; false if
    /// not.
    fn accept(&self, synced: &Synced, in_force: &InForce) -> bool {
        let origin = self.replica.origin();
        match self.server.synced_settings(&synced.text) {
            Ok(settings) => {
                in_force.apply(&settings);
                tracing::info!(%origin, "applied the settings synced from the origin");
                self.can_save(&self.replica.save_state(synced));
                true
            }
            Err(error) => {
                tracing::error!(
                    %origin,
                    "the settings from the origin are invalid here, keeping the current ones: {error}"
                );
                false
            }
        }
    }
}

#[cfg(test)]
mod tests;
