use std::path::PathBuf;

use pps_time::PpsDevice;
use statime_base::{Direction, Duration, Link, Measurement, Timestamp};
use statime_ntp::{ClockId, ObservableSourceState};
use tokio::sync::mpsc;
use tracing::{Instrument, Span, debug, error, instrument, warn};

use crate::daemon::{clock::utc_to_tai, spawn::LinkTerminationReason, system::LinkDriverHandle};

use super::system::LinkDriverDescription;

#[derive(Debug, PartialEq, Clone)]
pub struct PpsSourceConfig {
    pub path: PathBuf,
    pub precision: Duration,
    pub accuracy: Duration,
}

struct PpsDeviceFetchTask {
    pps: PpsDevice,
    fetch_sender: mpsc::Sender<pps_time::pps::pps_fdata>,
}

impl PpsDeviceFetchTask {
    fn run(&self) {
        loop {
            match self.pps.fetch_blocking() {
                Err(e) => error!("PPS error: {}", e),
                Ok(data) => self.fetch_sender.blocking_send(data).unwrap(),
            }
        }
    }
}

pub(crate) struct PpsSourceTask<Controller: Link> {
    source: Controller,
    fetch_receiver: mpsc::Receiver<pps_time::pps::pps_fdata>,
    config: PpsSourceConfig,
}

impl<Controller: Link + Send + 'static> PpsSourceTask<Controller> {
    async fn run(&mut self) {
        loop {
            enum SelectResult {
                PpsRecv(Option<pps_time::pps::pps_fdata>),
            }

            let selected: SelectResult = tokio::select! {
                result = self.fetch_receiver.recv() => {
                    SelectResult::PpsRecv(result)
                },
            };

            match selected {
                SelectResult::PpsRecv(result) => match result {
                    Some(data) => {
                        debug!("received {:?}", data);

                        let recv_timestamp =
                            utc_to_tai(Timestamp::from_seconds_nanos_since_unix_epoch(
                                data.info.assert_tu.sec as _,
                                data.info.assert_tu.nsec as _,
                            ));

                        let measurement = Measurement {
                            send_timestamp: utc_to_tai(
                                Timestamp::from_seconds_nanos_since_unix_epoch(
                                    data.info.assert_tu.sec as _,
                                    0,
                                ),
                            ),
                            recv_timestamp,
                            uncertainty: self.config.accuracy,
                        };

                        if let Err(error) =
                            self.source
                                .external_data_update(self.config.precision, None, true)
                        {
                            error!(
                                "Internal error: Could not update external data on link: {error:?}"
                            );
                            return;
                        }

                        if let Err(error) = self.source.measurement(measurement, Direction::Reverse)
                        {
                            error!(
                                "Internal error: Could not handle measurement on link: {error:?}"
                            );
                            return;
                        }
                    }
                    None => {
                        warn!("Did not receive any new PPS data");
                    }
                },
            }
        }
    }

    #[instrument(level = tracing::Level::ERROR, name = "Pps Source", skip(source))]
    pub fn spawn(
        source: Controller,
        config: PpsSourceConfig,
    ) -> (
        Box<dyn LinkDriverHandle>,
        tokio::task::JoinHandle<LinkTerminationReason>,
    ) {
        let handle = Box::new(PpsDriverHandle {
            name: config.path.to_string_lossy().into_owned(),
        });
        let pps = match PpsDevice::new(config.path.clone()) {
            Ok(pps) => pps,
            Err(e) => {
                error!(
                    "Could not open pps device at {}, permanently disabling this source: {e}",
                    config.path.display()
                );
                return (
                    handle,
                    tokio::spawn(async { LinkTerminationReason::MustDemobilize }),
                );
            }
        };
        let cap = match pps.get_cap() {
            Ok(pps) => pps,
            Err(e) => {
                error!(
                    "Could not query pps device at {} for its capabilities, permanently disabling this source: {e}",
                    config.path.display()
                );
                return (
                    handle,
                    tokio::spawn(async { LinkTerminationReason::MustDemobilize }),
                );
            }
        };
        assert!(
            cap & pps_time::pps::PPS_CANWAIT != 0,
            "PPS device does not support blocking calls"
        );

        let (fetch_sender, fetch_receiver) = mpsc::channel(1);

        tokio::task::spawn_blocking(|| {
            let process = PpsDeviceFetchTask { pps, fetch_sender };

            process.run();
        });

        (
            handle,
            tokio::spawn(
                (async move {
                    let mut process = PpsSourceTask {
                        source,
                        fetch_receiver,
                        config,
                    };

                    process.run().await;

                    LinkTerminationReason::Failed
                })
                .instrument(Span::current()),
            ),
        )
    }
}

struct PpsDriverHandle {
    name: String,
}

impl LinkDriverHandle for PpsDriverHandle {
    fn description(&self) -> LinkDriverDescription {
        LinkDriverDescription {
            name: self.name.clone().into(),
            network_address: None,
            last_request: None,
            request_interval: None,
        }
    }
}
