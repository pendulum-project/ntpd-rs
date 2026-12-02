use std::path::PathBuf;
use std::{fmt::Display, path::Path};

use statime_base::{Clock, Direction, Duration, LeapStatus, Link, Measurement, TAI};
use statime_ntp::{ClockId, ObservableSourceState};
use tracing::debug;
use tracing::{Instrument, Span, error, instrument};

use tokio::net::UnixDatagram;

use crate::daemon::exitcode;
use crate::daemon::spawn::LinkTerminationReason;
use crate::daemon::system::LinkDriverHandle;

use super::system::LinkDriverDescription;

#[derive(Debug, PartialEq, Clone)]
pub struct SockSourceConfig {
    pub path: PathBuf,
    pub precision: Duration,
    pub accuracy: Duration,
}

// Based on https://gitlab.com/gpsd/gpsd/-/blob/master/gpsd/timehint.c#L268
#[derive(Debug)]
struct SockSample {
    // tv_sec: i64,
    // tv_usec: i64,
    offset: f64,
    pulse: i32,
    leap: i32,
    magic: i32,
}

const SOCK_MAGIC: i32 = 0x534f434b;
const SOCK_SAMPLE_SIZE: usize = 40;

#[derive(Debug)]
enum SampleError {
    IOError(std::io::Error),
    SliceError(std::array::TryFromSliceError),
    WrongSize(usize),
    WrongMagic(i32),
    WrongPulse(i32),
}

impl Display for SampleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SampleError::IOError(e) => f.write_str(&e.to_string()),
            SampleError::SliceError(e) => f.write_str(&e.to_string()),
            SampleError::WrongSize(s) => f.write_fmt(format_args!("Invalid size {s}")),
            SampleError::WrongMagic(m) => f.write_fmt(format_args!("Invalid magic {m}")),
            SampleError::WrongPulse(p) => f.write_fmt(format_args!("Invalid pulse {p}")),
        }
    }
}

fn deserialize_sample(
    result: Result<usize, std::io::Error>,
    buf: [u8; SOCK_SAMPLE_SIZE],
) -> Result<SockSample, SampleError> {
    let size = result.map_err(SampleError::IOError)?;
    if size != SOCK_SAMPLE_SIZE {
        return Err(SampleError::WrongSize(size));
    }

    let sample = SockSample {
        // tv_sec: i64::from_le_bytes(buf[0..8].try_into()?),
        // tv_usec: i64::from_le_bytes(buf[8..16].try_into()?),
        offset: f64::from_le_bytes(buf[16..24].try_into().map_err(SampleError::SliceError)?),
        pulse: i32::from_le_bytes(buf[24..28].try_into().map_err(SampleError::SliceError)?),
        leap: i32::from_le_bytes(buf[28..32].try_into().map_err(SampleError::SliceError)?),
        // skip padding (4 bytes)
        magic: i32::from_le_bytes(buf[36..40].try_into().map_err(SampleError::SliceError)?),
    };

    if sample.magic != SOCK_MAGIC {
        return Err(SampleError::WrongMagic(sample.magic));
    }

    if sample.pulse != 0 {
        return Err(SampleError::WrongPulse(sample.pulse));
    }

    Ok(sample)
}

pub(crate) struct SockSourceTask<C: 'static + Clock<TAI> + Send, Controller: Link> {
    socket: UnixDatagram,
    clock: C,
    source: Controller,
    config: SockSourceConfig,
}

fn create_socket<T: AsRef<Path>>(path: T) -> std::io::Result<UnixDatagram> {
    let path = path.as_ref();
    if path.exists() {
        debug!("Removing previous socket file");
        std::fs::remove_file(path)?;
    }
    debug!("Creating socket at {:?}", path);
    let socket = UnixDatagram::bind(path)?;
    Ok(socket)
}

impl<C, Controller: Link + Send + 'static> SockSourceTask<C, Controller>
where
    C: 'static + Clock<TAI> + Send + Sync,
{
    async fn run(&mut self) {
        loop {
            enum SelectResult {
                SockRecv(Result<usize, std::io::Error>),
            }

            let mut buf = [0; SOCK_SAMPLE_SIZE];

            let selected: SelectResult = tokio::select! {
                result = self.socket.recv(&mut buf) => {
                    SelectResult::SockRecv(result)
                },
            };

            match selected {
                SelectResult::SockRecv(result) => match deserialize_sample(result, buf) {
                    Ok(sample) => {
                        debug!("received {:?}", sample);
                        let leap = match sample.leap {
                            0 => Some(LeapStatus::None),
                            1 => Some(LeapStatus::Leap61),
                            2 => Some(LeapStatus::Leap59),
                            _ => None,
                        };

                        let time = match self.clock.now() {
                            Ok(time) => time,
                            Err(e) => {
                                error!(error = ?e, "There was an error retrieving the current time");
                                std::process::exit(exitcode::NOPERM);
                            }
                        };

                        let measurement = Measurement {
                            send_timestamp: time - Duration::from_f64_seconds(sample.offset),
                            recv_timestamp: time,
                            uncertainty: self.config.precision,
                        };

                        if let Err(error) =
                            self.source
                                .external_data_update(self.config.precision, leap, true)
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
                    Err(e) => {
                        error!("Error deserializing sample: {}", e);
                    }
                },
            }
        }
    }

    #[instrument(level = tracing::Level::ERROR, name = "Sock Source", skip(clock, source))]
    pub fn spawn(
        clock: C,
        source: Controller,
        config: SockSourceConfig,
    ) -> (
        Box<dyn LinkDriverHandle>,
        tokio::task::JoinHandle<LinkTerminationReason>,
    ) {
        let handle = Box::new(SockDriverHandle {
            name: config.path.to_string_lossy().into_owned(),
        });
        let socket = match create_socket(&config.path) {
            Ok(socket) => socket,
            Err(e) => {
                error!(
                    "Could not open socket source at {}, permanently disabling this source: {e}",
                    config.path.display()
                );
                return (
                    handle,
                    tokio::spawn(async { LinkTerminationReason::MustDemobilize }),
                );
            }
        };
        (
            handle,
            tokio::spawn(
                (async move {
                    let mut process = SockSourceTask {
                        socket,
                        clock,
                        source,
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

struct SockDriverHandle {
    name: String,
}

impl LinkDriverHandle for SockDriverHandle {
    fn description(&self) -> LinkDriverDescription {
        LinkDriverDescription {
            name: self.name.clone().into(),
            network_address: None,
            last_request: None,
            request_interval: None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::float_cmp, reason = "Test code")]
mod tests {
    use std::{
        collections::HashMap,
        os::unix::net::UnixDatagram,
        sync::{Arc, RwLock},
    };

    use statime_base::{Clock, Duration, Link, LinkId, TAI, Timestamp};
    use statime_ntp::ClockId;
    use tokio::sync::mpsc;

    use crate::{
        daemon::sock_source::{
            SOCK_MAGIC, SampleError, SockSourceConfig, SockSourceTask, create_socket,
        },
        test::alloc_port,
    };

    use super::deserialize_sample;

    #[derive(Debug, Clone, Default)]
    struct TestClock {}

    impl Clock<TAI> for TestClock {
        fn now(&self) -> Result<statime_base::Timestamp<TAI>, statime_base::ClockError> {
            let cur = std::time::SystemTime::now()
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .unwrap();

            Ok(Timestamp::UNIX_EPOCH + Duration::from_f64_seconds(cur.as_secs_f64()))
        }

        fn set_frequency(
            &self,
            _freq: f64,
        ) -> Result<statime_base::Timestamp<TAI>, statime_base::ClockError> {
            unimplemented!("should not be called")
        }

        fn get_frequency(&self) -> Result<f64, statime_base::ClockError> {
            unimplemented!("should not be called")
        }

        fn max_frequency(&self) -> Result<f64, statime_base::ClockError> {
            unimplemented!("should not be called")
        }

        fn step_clock(
            &self,
            _offset: Duration,
        ) -> Result<statime_base::Timestamp<TAI>, statime_base::ClockError> {
            unimplemented!("should not be called")
        }

        fn error_estimate_update(
            &self,
            _est_error: Duration,
            _max_error: Duration,
        ) -> Result<(), statime_base::ClockError> {
            unimplemented!("should not be called")
        }

        fn leap_update(
            &self,
            _leap_status: statime_base::LeapStatus,
        ) -> Result<(), statime_base::ClockError> {
            unimplemented!("should not be called")
        }

        fn synchronization_update(
            &self,
            _synchronized: bool,
        ) -> Result<(), statime_base::ClockError> {
            unimplemented!("should not be called")
        }
    }

    struct TestController(LinkId);

    impl Link for TestController {
        type Error = std::convert::Infallible;

        fn measurement(
            &self,
            _measurement: statime_base::Measurement,
            _direction: statime_base::Direction,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn external_data_update(
            &self,
            _root_delay: statime_base::Duration,
            _leap_status: Option<statime_base::LeapStatus>,
            _usable: bool,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn active(&self) -> Result<bool, Self::Error> {
            Ok(true)
        }

        fn importance(&self) -> Result<Option<f64>, Self::Error> {
            Ok(Some(0.5))
        }

        fn desired_poll_interval(&self) -> Result<statime_base::Duration, Self::Error> {
            Ok(Duration::ZERO)
        }

        fn estimated_delay(&self) -> Result<Option<Duration>, Self::Error> {
            Ok(None)
        }

        fn measured_offset(&self) -> Result<Duration, Self::Error> {
            Ok(Duration::ZERO)
        }

        fn time_of_last_measurement(&self) -> Result<Option<Timestamp<TAI>>, Self::Error> {
            unimplemented!()
        }

        fn id(&self) -> statime_base::LinkId {
            self.0
        }
    }

    #[tokio::test]
    async fn test_read_sock() {
        let clock = TestClock {};

        let socket_path = std::env::temp_dir().join(format!("ntp-test-stream-{}", alloc_port()));
        let _socket = create_socket(&socket_path).unwrap(); // should be overwritten by SockSource's own socket

        let (_, handle) = SockSourceTask::spawn(
            clock,
            TestController(
                LinkId::new(statime_base::ClockId::new(), statime_base::ClockId::new()).unwrap(),
            ),
            SockSourceConfig {
                path: socket_path.clone(),
                precision: Duration::from_f64_seconds(0.1),
                accuracy: Duration::from_f64_seconds(0.1),
            },
        );

        // Send example data to socket
        let sock = UnixDatagram::unbound().unwrap();
        sock.connect(socket_path).unwrap();
        let buf = [
            127, 136, 245, 102, 0, 0, 0, 0, 33, 129, 4, 0, 0, 0, 0, 0, 125, 189, 182, 209, 254,
            119, 19, 65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 75, 67, 79, 83,
        ];
        sock.send(&buf).unwrap();

        handle.abort();
    }

    #[test]
    fn test_deserialize_sample() {
        // Example sock sample
        let buf = [
            127, 136, 245, 102, 0, 0, 0, 0, 33, 129, 4, 0, 0, 0, 0, 0, 125, 189, 182, 209, 254,
            119, 19, 65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 75, 67, 79, 83,
        ];
        let sample = deserialize_sample(Ok(buf.len()), buf).unwrap();
        assert_eq!(sample.offset, 318975.704798661);
        assert_eq!(sample.pulse, 0);
        assert_eq!(sample.leap, 0);
        assert_eq!(sample.magic, SOCK_MAGIC);

        // Wrong magic value
        let buf = [
            127, 136, 245, 102, 0, 0, 0, 0, 33, 129, 4, 0, 0, 0, 0, 0, 125, 189, 182, 209, 254,
            119, 19, 65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
        ];
        assert!(matches!(
            dbg!(deserialize_sample(Ok(buf.len()), buf)),
            Err(SampleError::WrongMagic(_))
        ));

        // Wrong pulse value
        let buf = [
            127, 136, 245, 102, 0, 0, 0, 0, 33, 129, 4, 0, 0, 0, 0, 0, 125, 189, 182, 209, 254,
            119, 19, 65, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 75, 67, 79, 83,
        ];
        assert!(matches!(
            dbg!(deserialize_sample(Ok(buf.len()), buf)),
            Err(SampleError::WrongPulse(_))
        ));

        // Wrong data size
        let buf = [
            127, 136, 245, 102, 0, 0, 0, 0, 33, 129, 4, 0, 0, 0, 0, 0, 125, 189, 182, 209, 254,
            119, 19, 65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 75, 67, 79, 0,
        ];
        assert!(matches!(
            dbg!(deserialize_sample(Ok(buf.len() - 1), buf)),
            Err(SampleError::WrongSize(_))
        ));
    }
}
