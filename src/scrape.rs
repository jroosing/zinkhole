//! `GET /metrics`: what every part of the instance says about itself at that
//! moment, in the format of [`crate::metrics`]. The parts keep their own
//! counters and times; they are only read here.

use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use tokio::sync::watch;

use crate::metrics::{self, RefreshStatus, Snapshot};
use crate::resolver::Resolver;
use crate::settings::InForce;
use crate::upstream::Upstream;

/// What `GET /metrics` shows.
#[derive(Debug)]
pub struct MetricsSource {
    started: SystemTime,
    resolver: Arc<Resolver<Upstream>>,
    in_force: Arc<InForce>,
    refresh: watch::Receiver<RefreshStatus>,
}

impl MetricsSource {
    /// The Metrics of an instance that started just now.
    #[must_use]
    pub fn new(
        resolver: Arc<Resolver<Upstream>>,
        in_force: Arc<InForce>,
        refresh: watch::Receiver<RefreshStatus>,
    ) -> MetricsSource {
        MetricsSource {
            started: SystemTime::now(),
            resolver,
            in_force,
            refresh,
        }
    }

    /// `GET /metrics`.
    pub fn router(self) -> Router {
        Router::new()
            .route("/metrics", get(get_metrics))
            .with_state(Arc::new(self))
    }

    fn render(&self) -> String {
        let policy = self.in_force.policy();
        let lookups = self.resolver.lookups();
        metrics::render(&Snapshot {
            started: self.started,
            queries: self.resolver.queries(),
            upstream: lookups.forwarder().server_metrics(),
            counts: policy.counts(),
            cache_entries: lookups.cache_entries(),
            lists: policy.lists(),
            refresh: *self.refresh.borrow(),
            sync: self.in_force.sync_status(),
        })
    }
}

async fn get_metrics(State(source): State<Arc<MetricsSource>>) -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        source.render(),
    )
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RecordType};

    use super::*;
    use crate::config::Config;
    use crate::resolver::Transport;
    use crate::serve;

    #[tokio::test]
    async fn the_metrics_show_what_the_instance_did() {
        let config = Config::parse(
            "[upstream]\nservers = [\"127.0.0.1:9\"]\n[local.records]\n\"nas.lan\" = \"192.168.1.10\"\n",
        )
        .unwrap();
        let in_force = Arc::new(InForce::start(&config).unwrap());
        let resolver = Arc::new(serve::resolver(
            &config,
            Arc::clone(in_force.policy()),
            Upstream::new(&config.upstream).unwrap(),
        ));
        let (_refresh, refresh) = watch::channel(RefreshStatus::default());
        let source = MetricsSource::new(Arc::clone(&resolver), in_force, refresh);

        let mut query = hickory_proto::op::Message::query();
        query.add_query(Query::query(
            Name::from_ascii("nas.lan.").unwrap(),
            RecordType::A,
        ));
        let bytes = query.to_vec().unwrap();
        resolver
            .handle(&bytes, Ipv4Addr::LOCALHOST.into(), Transport::Udp)
            .await;

        let text = source.render();
        for line in [
            "zinkhole_queries_total{outcome=\"local\"} 1",
            "zinkhole_local_records 1",
            "zinkhole_upstream_failures_total{server=\"127.0.0.1:9\"} 0",
        ] {
            assert!(text.lines().any(|l| l == line), "{line} in\n{text}");
        }
    }
}
