use std::fmt::Display;
use std::sync::{Arc, Mutex};
use std::{net::SocketAddr, ops::Deref};

use rustls23::pki_types::ServerName::IpAddress;
use statime_algo::{LinkConfig, TrackedLinkConfig};
use statime_base::{Link, PollIntervalLimits, SourceType, StdController};
use statime_ntp::{ProtocolVersion, SourceConfig};
use tokio::sync::mpsc;

use crate::daemon::ntp_source::SourceTask;
use crate::daemon::spawn::{CreationParameters, NtpAddress};

#[derive(Debug, PartialEq, Clone)]

pub struct NtpSpawnerConfig {
    pub address: NtpAddress,
    pub ntp_version: ProtocolVersion,
    pub poll_interval_limits: PollIntervalLimits,
    pub desired_error_bound: statime_base::Duration,
    pub delay_decay_rate: f64,
}

use super::{
    ClockId, LinkTerminationReason, SpawnFailureReason, Spawner, SpawnerDescription, SpawnerId,
    resolve_single_ntp_server,
};

pub struct NtpSpawner {
    config: NtpSpawnerConfig,
    state: Arc<Mutex<StandardSpawnerState>>,
}

#[derive(Default)]
struct StandardSpawnerState {
    resolved: Option<SocketAddr>,
    has_spawned: bool,
}

impl NtpSpawner {
    pub fn new(config: NtpSpawnerConfig) -> NtpSpawner {
        NtpSpawner {
            config,
            state: Arc::default(),
        }
    }

    async fn do_resolve(
        state: &Mutex<StandardSpawnerState>,
        force_resolve: bool,
        config: &NtpSpawnerConfig,
    ) -> Option<SocketAddr> {
        // FIXME: Simplify once https://github.com/rust-lang/rust/issues/69663
        // finally gets fixed.
        let cached_result = {
            let locked_state = state.lock().unwrap();

            if let (false, Some(addr)) = (force_resolve, locked_state.resolved) {
                Some(addr)
            } else {
                None
            }
        };

        if let Some(addr) = cached_result {
            Some(addr)
        } else {
            let address = resolve_single_ntp_server(config.address.clone()).await?;
            let mut locked_state = state.lock().unwrap();
            locked_state.resolved = Some(address);
            locked_state.resolved
        }
    }
}

impl<TimeController: StdController> Spawner<TimeController> for NtpSpawner
where
    TimeController::LinkConfig: From<statime_algo::LinkConfig>,
    TimeController::TrackedLinkConfig: From<statime_algo::TrackedLinkConfig>,
    TimeController::Link<Arc<TimeController>>: Send + Sync + 'static,
{
    fn try_spawn(&mut self) -> super::TrySpawnFuture<TimeController> {
        let state = self.state.clone();
        let config = self.config.clone();
        Box::new(async move {
            let Some(addr) = Self::do_resolve(&state, false, &config).await else {
                return Err(SpawnFailureReason::RetryableFailure);
            };

            Ok(CreationParameters {
                stype: SourceType::Ntp,
                link_config: LinkConfig {
                    desired_error_bound: config.desired_error_bound,
                    period: None,
                }
                .into(),
                tracked_link_config: Some(
                    statime_algo::TrackedLinkConfig {
                        decay_rate: config.delay_decay_rate,
                        longest_interval_for_delay_estimation:
                            statime_base::Duration::from_seconds_nanos(1, 0),
                    }
                    .into(),
                ),
                creator: Box::new(
                    move |controller: Arc<TimeController::Link<Arc<TimeController>>>,
                          clock,
                          managers| {
                        let link_id = controller.id();
                        let (source, initial_actions) = managers.ntp_manager().new_source(
                            addr,
                            SourceConfig {
                                poll_interval_limits: config.poll_interval_limits,
                                initial_poll_interval: config.poll_interval_limits.min,
                            },
                            config.ntp_version,
                            controller,
                            None,
                        );

                        state.lock().unwrap().has_spawned = true;

                        SourceTask::spawn(
                            link_id,
                            config.address.to_string(),
                            addr,
                            clock,
                            source,
                            initial_actions,
                        )
                    },
                ),
            })
        })
    }

    fn needs_spawn(&self) -> bool {
        let state = self.state.lock().unwrap();
        !state.has_spawned
    }

    fn source_terminated(&mut self, id: statime_base::LinkId, reason: LinkTerminationReason) {
        let mut state = self.state.lock().unwrap();
        if reason == LinkTerminationReason::Unreachable {
            // force new resolution
            state.resolved = None;
        }
        if reason != LinkTerminationReason::MustDemobilize {
            state.has_spawned = false;
        }
    }

    fn description(&self) -> SpawnerDescription {
        SpawnerDescription {
            kind: "NTP".into(),
            name: self.config.address.to_string().into(),
            desired_links: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use clock_steering::unix::UnixClock;
    use statime_ntp::ProtocolVersion;

    use statime_base::ClockId;
    use statime_base::Controller;
    use statime_base::Link;
    use statime_ntp::SourceConfig;
    use tokio::sync::mpsc::{self, error::TryRecvError};

    use crate::daemon::clock::NtpClockWrapper;
    use crate::daemon::spawn::CreationParameters;
    use crate::daemon::spawn::LinkTerminationReason;
    use crate::daemon::spawn::NormalizedAddress;
    use crate::daemon::spawn::TestController;
    use crate::daemon::spawn::ntp::NtpSpawnerConfig;
    use crate::daemon::spawn::{Spawner, ntp::NtpSpawner};
    use crate::daemon::system::SystemManagers;

    const MESSAGE_BUFFER_SIZE: usize = 2;

    #[tokio::test]
    async fn creates_a_source() {
        let mut spawner = NtpSpawner::new(NtpSpawnerConfig {
            address: NormalizedAddress::with_hardcoded_dns(
                "example.com",
                123,
                vec!["127.0.0.1:123".parse().unwrap()],
            )
            .into(),
            ntp_version: ProtocolVersion::v4_upgrading_to_v5_with_default_tries(),
            poll_interval_limits: statime_base::PollIntervalLimits::default(),
            desired_error_bound: statime_base::Duration::from_seconds_nanos(0, 1_000_000),
            delay_decay_rate: 1.0 / 86400f64.sqrt(),
        });

        let managers = SystemManagers::test_managers();

        assert!(<NtpSpawner as Spawner<TestController>>::needs_spawn(
            &spawner
        ));
        let params: CreationParameters<TestController> =
            Box::into_pin(spawner.try_spawn()).await.unwrap();

        assert!(params.tracked_link_config.is_some());

        let link = TestController::create_tracked_link(
            TestController {},
            ClockId::new(),
            None,
            params.link_config,
            params.tracked_link_config.unwrap(),
        )
        .unwrap();

        let (_, handle) = (params.creator)(
            Arc::new(link),
            NtpClockWrapper::new_utc(UnixClock::CLOCK_REALTIME),
            &managers,
        );
        assert!(!<NtpSpawner as Spawner<TestController>>::needs_spawn(
            &spawner
        ));

        handle.abort();
    }

    #[tokio::test]
    async fn recreates_a_source() {
        let mut spawner = NtpSpawner::new(NtpSpawnerConfig {
            address: NormalizedAddress::with_hardcoded_dns(
                "example.com",
                123,
                vec!["127.0.0.1:123".parse().unwrap()],
            )
            .into(),
            ntp_version: ProtocolVersion::v4_upgrading_to_v5_with_default_tries(),
            poll_interval_limits: statime_base::PollIntervalLimits::default(),
            desired_error_bound: statime_base::Duration::from_seconds_nanos(0, 1_000_000),
            delay_decay_rate: 1.0 / 86400f64.sqrt(),
        });

        let managers = SystemManagers::test_managers();

        assert!(<NtpSpawner as Spawner<TestController>>::needs_spawn(
            &spawner
        ));
        let params: CreationParameters<TestController> =
            Box::into_pin(spawner.try_spawn()).await.unwrap();

        assert!(params.tracked_link_config.is_some());

        let link = TestController::create_tracked_link(
            TestController {},
            ClockId::new(),
            None,
            params.link_config,
            params.tracked_link_config.unwrap(),
        )
        .unwrap();
        let link_id = link.id();

        let (_, handle) = (params.creator)(
            Arc::new(link),
            NtpClockWrapper::new_utc(UnixClock::CLOCK_REALTIME),
            &managers,
        );
        assert!(!<NtpSpawner as Spawner<TestController>>::needs_spawn(
            &spawner
        ));

        handle.abort();

        <NtpSpawner as Spawner<TestController>>::source_terminated(
            &mut spawner,
            link_id,
            LinkTerminationReason::NetworkIssue,
        );

        assert!(<NtpSpawner as Spawner<TestController>>::needs_spawn(
            &spawner
        ));
        let params: CreationParameters<TestController> =
            Box::into_pin(spawner.try_spawn()).await.unwrap();

        assert!(params.tracked_link_config.is_some());

        let link = TestController::create_tracked_link(
            TestController {},
            ClockId::new(),
            None,
            params.link_config,
            params.tracked_link_config.unwrap(),
        )
        .unwrap();

        let (_, handle) = (params.creator)(
            Arc::new(link),
            NtpClockWrapper::new_utc(UnixClock::CLOCK_REALTIME),
            &managers,
        );
        assert!(!<NtpSpawner as Spawner<TestController>>::needs_spawn(
            &spawner
        ));

        handle.abort();
    }

    #[tokio::test]
    async fn reresolves_on_unreachable() {
        let address_strings = ["127.0.0.1:123", "127.0.0.2:123", "127.0.0.3:123"];
        let addresses = address_strings.map(|addr| addr.parse().unwrap());

        let mut spawner = NtpSpawner::new(NtpSpawnerConfig {
            address: NormalizedAddress::with_hardcoded_dns(
                "europe.pool.ntp.org",
                123,
                addresses.to_vec(),
            )
            .into(),
            ntp_version: ProtocolVersion::v4_upgrading_to_v5_with_default_tries(),
            poll_interval_limits: statime_base::PollIntervalLimits::default(),
            desired_error_bound: statime_base::Duration::from_seconds_nanos(0, 1_000_000),
            delay_decay_rate: 1.0 / 86400f64.sqrt(),
        });

        let managers = SystemManagers::test_managers();

        assert!(<NtpSpawner as Spawner<TestController>>::needs_spawn(
            &spawner
        ));
        let params: CreationParameters<TestController> =
            Box::into_pin(spawner.try_spawn()).await.unwrap();

        assert!(params.tracked_link_config.is_some());

        let link = TestController::create_tracked_link(
            TestController {},
            ClockId::new(),
            None,
            params.link_config,
            params.tracked_link_config.unwrap(),
        )
        .unwrap();
        let link_id = link.id();

        let (_, handle) = (params.creator)(
            Arc::new(link),
            NtpClockWrapper::new_utc(UnixClock::CLOCK_REALTIME),
            &managers,
        );
        assert!(!<NtpSpawner as Spawner<TestController>>::needs_spawn(
            &spawner
        ));

        handle.abort();

        <NtpSpawner as Spawner<TestController>>::source_terminated(
            &mut spawner,
            link_id,
            LinkTerminationReason::Unreachable,
        );

        assert!(spawner.state.lock().unwrap().resolved.is_none());
        assert!(<NtpSpawner as Spawner<TestController>>::needs_spawn(
            &spawner
        ));
    }

    #[tokio::test]
    async fn works_if_address_does_not_resolve() {
        let mut spawner = NtpSpawner::new(NtpSpawnerConfig {
            address: NormalizedAddress::with_hardcoded_dns("does.not.resolve", 123, vec![]).into(),
            ntp_version: ProtocolVersion::v4_upgrading_to_v5_with_default_tries(),
            poll_interval_limits: statime_base::PollIntervalLimits::default(),
            desired_error_bound: statime_base::Duration::from_seconds_nanos(0, 1_000_000),
            delay_decay_rate: 1.0 / 86400f64.sqrt(),
        });

        assert!(
            Box::into_pin(<NtpSpawner as Spawner<TestController>>::try_spawn(
                &mut spawner
            ))
            .await
            .is_err()
        );
    }
}
