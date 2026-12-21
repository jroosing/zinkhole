//! The Policy settings in force, and where they come from: that is what the
//! sync role decides, and all that is said about a role is said here.
//!
//! - **Alone**: from the config file, at start and on a Reload.
//! - **Origin**: the same, and they are served to the replicas.
//! - **Replica**: from its origin. It starts from the settings it saved, if
//!   they are still valid here, else with none; then it syncs every interval,
//!   and at once on a Reload. What the origin serves is checked as the
//!   replica's own file would be, put in force, and saved.
//!
//! Settings are only put in force if they fit the server that is running,
//! wherever they come from: a Reload does not move the listeners, so a file
//! that moves them and is only right after a restart is refused until then.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

use crate::client::ClientError;
use crate::config::{self, Config, PolicySettings, Role};
use crate::metrics::{ReplicaStatus, SyncStatus};
use crate::policy::Policy;
use crate::refresh::RefreshSettings;
use crate::sync::{Origin, PublishError, Replica, SyncError, Synced};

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

/// A Reload that cannot be done while running.
#[derive(Debug, thiserror::Error)]
pub enum NeedsRestart {
    #[error("changing the sync role (from {from} to {to}) needs a restart")]
    Role { from: Role, to: Role },
    /// The Policy settings fit the `[server]` section beside them, but not
    /// the one that is running.
    #[error(
        "the new settings do not fit the addresses this server still listens on; restart it to apply them ({0})"
    )]
    Server(config::Error),
}

/// The Policy settings in force: in the Policy, and their list sources and
/// Refresh interval for the Refresh.
#[derive(Debug)]
pub struct InForce {
    policy: Arc<Policy>,
    refresh: watch::Sender<RefreshSettings>,
    /// The `[server]` section that is running, which settings must fit.
    server: config::Server,
    by: By,
}

/// What an instance is to sync, with what that takes.
#[derive(Debug)]
enum By {
    Alone,
    Origin(Arc<Origin>),
    Replica(Box<Following>),
}

impl InForce {
    /// Puts the settings in force that an instance with `config` starts with.
    ///
    /// # Errors
    ///
    /// An origin cannot serve its settings, or a replica's HTTP client cannot
    /// be set up.
    pub fn start(config: &Config) -> Result<InForce, StartError> {
        let (settings, by) = match &config.sync {
            None => (config.policy_settings(), By::Alone),
            Some(config::Sync::Origin { secret }) => {
                let settings = config.policy_settings();
                let origin = Origin::new(secret, &settings)?;
                (settings, By::Origin(Arc::new(origin)))
            }
            Some(config::Sync::Replica {
                secret,
                origin,
                interval_secs,
                state_dir,
            }) => {
                let (settings, following) = Follower::start(
                    Replica::new(&origin.0, secret, state_dir)?,
                    config.server.clone(),
                    Duration::from_secs(u64::from(*interval_secs)),
                );
                (settings, By::Replica(Box::new(following)))
            }
        };
        let (refresh, _) = watch::channel(RefreshSettings::of(&settings));
        Ok(InForce {
            policy: Arc::new(Policy::new(&settings)),
            refresh,
            server: config.server.clone(),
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

    /// How syncing goes, for the Metrics.
    #[must_use]
    pub fn sync_status(&self) -> SyncStatus {
        match &self.by {
            By::Alone => SyncStatus::Alone,
            By::Origin(origin) => SyncStatus::Origin(origin.replicas()),
            By::Replica(following) => SyncStatus::Replica(*following.status.borrow()),
        }
    }

    /// On a replica: syncs with its origin until `shutdown`. None on any
    /// other instance, and once it is syncing.
    #[must_use]
    pub fn syncing(
        self: &Arc<Self>,
        shutdown: CancellationToken,
    ) -> Option<impl Future<Output = ()> + Send + use<>> {
        let By::Replica(following) = &self.by else {
            return None;
        };
        let follower = following
            .follower
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        let in_force = Arc::clone(self);
        Some(async move { follower.follow(&in_force, shutdown).await })
    }

    /// Applies `new`, the config file read again: its Policy settings are put
    /// in force (and served, on an origin), or on a replica a sync is done at
    /// once.
    ///
    /// # Errors
    ///
    /// The sync role changed, or the settings do not fit the server that is
    /// running; nothing is applied then.
    pub fn reload(&self, new: &Config) -> Result<(), NeedsRestart> {
        let (from, to) = (self.role(), new.role());
        if from != to {
            return Err(NeedsRestart::Role { from, to });
        }
        let settings = new.policy_settings();
        self.server
            .check_settings(&settings)
            .map_err(NeedsRestart::Server)?;
        match &self.by {
            By::Alone => self.apply(&settings),
            By::Origin(origin) => {
                self.apply(&settings);
                if let Err(error) = origin.publish(&settings) {
                    tracing::error!(%error, "cannot serve the new settings to the replicas");
                }
            }
            By::Replica(following) => following.now.notify_one(),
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

/// What the rest of a replica needs of its [`Follower`].
#[derive(Debug)]
struct Following {
    /// Notified to sync at once.
    now: Arc<Notify>,
    status: watch::Receiver<ReplicaStatus>,
    /// Until it starts syncing.
    follower: Mutex<Option<Follower>>,
}

/// A replica following its origin.
#[derive(Debug)]
struct Follower {
    replica: Replica,
    /// This instance's `[server]` section, which synced settings must fit.
    server: config::Server,
    interval: Duration,
    now: Arc<Notify>,
    status: watch::Sender<ReplicaStatus>,
}

impl Follower {
    /// A follower, and the settings to start with: the saved ones if they are
    /// valid here, else none until the first sync.
    fn start(
        replica: Replica,
        server: config::Server,
        interval: Duration,
    ) -> (PolicySettings, Following) {
        let now = Arc::new(Notify::new());
        let (status, shown) = watch::channel(ReplicaStatus {
            last_sync: None,
            failures_in_a_row: 0,
            rejected: false,
            saved: true,
        });
        let mut follower = Follower {
            replica,
            server,
            interval,
            now: Arc::clone(&now),
            status,
        };
        follower.save();
        let settings = follower.saved().unwrap_or_default();
        let following = Following {
            now,
            status: shown,
            follower: Mutex::new(Some(follower)),
        };
        (settings, following)
    }

    /// The settings saved earlier, if they are valid here. If not, the
    /// origin is asked for its settings as if there were none.
    fn saved(&mut self) -> Option<PolicySettings> {
        let file = self.replica.state_file().display();
        match self.replica.load_state() {
            Ok(Some(saved)) => match self.server.synced_settings(&saved.text) {
                Ok(settings) => {
                    tracing::info!(%file, "starting from the settings synced earlier");
                    self.replica.start_from(&saved);
                    return Some(settings);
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

    /// Saves what is in force, if that is still to be done. Says so when it
    /// stops working, and when it works again.
    fn save(&mut self) {
        let result = self.replica.save();
        let worked = self.status.borrow().saved;
        let file = self.replica.state_file().display();
        match &result {
            Ok(()) if !worked => tracing::info!(%file, "the synced settings can be saved again"),
            Err(error) if worked => tracing::error!(
                %file,
                %error,
                "cannot save the synced settings, trying again at every sync: a restart while the origin is down would start without them"
            ),
            _ => {}
        }
        self.status
            .send_modify(|status| status.saved = result.is_ok());
    }

    /// Syncs every `interval`, and at once when `now` is notified, until
    /// `shutdown`.
    async fn follow(mut self, in_force: &InForce, shutdown: CancellationToken) {
        tracing::info!(
            origin = %self.replica.origin(),
            "syncing the Policy settings every {} s",
            self.interval.as_secs()
        );
        loop {
            // A fetch can take as long as its timeout: a shutdown does not
            // wait for it, and nothing fetched after it is put in force.
            let fetched = tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                fetched = self.replica.fetch() => fetched,
            };
            self.synced(fetched, in_force);
            self.save();
            tokio::select! {
                () = tokio::time::sleep(self.interval) => {}
                () = self.now.notified() => {}
                () = shutdown.cancelled() => return,
            }
        }
    }

    /// Acts on what a sync came to.
    fn synced(&mut self, fetched: Result<Option<Synced>, SyncError>, in_force: &InForce) {
        let failures = self.status.borrow().failures_in_a_row;
        let new = match fetched {
            Ok(new) => new,
            Err(error) => {
                let failures = failures.saturating_add(1);
                self.status
                    .send_modify(|status| status.failures_in_a_row = failures);
                let origin = self.replica.origin();
                if failures == WARN_AFTER {
                    tracing::warn!(%origin, %error, "syncing failed {WARN_AFTER} times in a row; keeping the last settings");
                } else {
                    tracing::debug!(%origin, %error, "sync failed");
                }
                return;
            }
        };
        if failures >= WARN_AFTER {
            tracing::info!(origin = %self.replica.origin(), "syncing again");
        }
        // Without new settings, the last ones are as good as they were.
        let accepted = new.map(|synced| self.accept(synced, in_force));
        self.status.send_modify(|status| {
            status.failures_in_a_row = 0;
            if let Some(accepted) = accepted {
                status.rejected = !accepted;
            }
            if !status.rejected {
                status.last_sync = Some(SystemTime::now());
            }
        });
    }

    /// Puts `synced` in force, to be saved, if it is valid here; false if
    /// not.
    fn accept(&mut self, synced: Synced, in_force: &InForce) -> bool {
        let origin = self.replica.origin();
        match self.server.synced_settings(&synced.text) {
            Ok(settings) => {
                in_force.apply(&settings);
                tracing::info!(%origin, "applied the settings synced from the origin");
                self.replica.accept(synced);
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
