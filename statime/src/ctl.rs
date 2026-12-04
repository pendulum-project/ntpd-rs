use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use crate::{
    daemon::{
        Config, ObservableState, config::CliArg, observer::ObservableDrivenLink, tracing::LogLevel,
    },
    force_sync,
};
use tokio::runtime::Builder;
use tracing_subscriber::util::SubscriberInitExt;

const USAGE_MSG: &str = "\
usage: statime validate [-c PATH]
       statime status [-f FORMAT] [-c PATH]
       statime list [-c PATH]
       statime force-sync [-c PATH]
       statime -h | statime -v";

const DESCRIPTOR: &str = "statime - statime-daemon monitoring";

const HELP_MSG: &str = "Options:
  -f, --format=FORMAT                  which format to use for printing statistics [plain, prometheus]
  -c, --config=CONFIG                  which configuration file to read the socket paths from
  -h, --help                           display this help text
  -v, --version                        display version information";

pub fn long_help_message() -> String {
    format!("{DESCRIPTOR}\n\n{USAGE_MSG}\n\n{HELP_MSG}")
}

#[derive(Debug, Default, PartialEq, Eq)]
enum Format {
    #[default]
    Plain,
    Prometheus,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub enum NtpCtlAction {
    #[default]
    Help,
    Version,
    Validate,
    Status,
    List,
    ForceSync,
}

#[derive(Debug, Default)]
pub(crate) struct NtpCtlOptions {
    config: Option<PathBuf>,
    format: Format,
    help: bool,
    version: bool,
    validate: bool,
    status: bool,
    list: bool,
    force_sync: bool,
    action: NtpCtlAction,
}

impl NtpCtlOptions {
    const TAKES_ARGUMENT: &'static [&'static str] = &["--config", "--format"];
    const TAKES_ARGUMENT_SHORT: &'static [char] = &['c', 'f'];

    /// parse an iterator over command line arguments
    pub fn try_parse_from<I, T>(iter: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str> + Clone,
    {
        let mut options = NtpCtlOptions::default();

        let it = iter.into_iter().map(|x| x.as_ref().to_string());

        let arg_iter =
            CliArg::normalize_arguments(Self::TAKES_ARGUMENT, Self::TAKES_ARGUMENT_SHORT, it)?
                .into_iter()
                .peekable();

        for arg in arg_iter {
            match arg {
                CliArg::Flag(flag) => match flag.as_str() {
                    "-h" | "--help" => {
                        options.help = true;
                    }
                    "-v" | "--version" => {
                        options.version = true;
                    }
                    option => {
                        Err(format!("invalid option provided: {option}"))?;
                    }
                },
                CliArg::Argument(option, value) => match option.as_str() {
                    "-c" | "--config" => {
                        options.config = Some(PathBuf::from(value));
                    }
                    "-f" | "--format" => match value.as_str() {
                        "plain" => options.format = Format::Plain,
                        "prometheus" => options.format = Format::Prometheus,
                        _ => Err(format!("invalid format option provided: {value}"))?,
                    },
                    option => {
                        Err(format!("invalid option provided: {option}"))?;
                    }
                },
                CliArg::Rest(rest) => {
                    if rest.len() > 1 {
                        eprintln!("Warning: Too many commands provided.");
                    }
                    for command in rest {
                        match command.as_str() {
                            "validate" => {
                                options.validate = true;
                            }
                            "status" => {
                                options.status = true;
                            }
                            "list" => {
                                options.list = true;
                            }
                            "force-sync" => {
                                options.force_sync = true;
                            }
                            unknown => {
                                eprintln!("Warning: Unknown command {unknown}");
                            }
                        }
                    }
                }
            }
        }

        options.resolve_action();
        // nothing to validate at the moment

        Ok(options)
    }

    /// from the arguments resolve which action should be performed
    fn resolve_action(&mut self) {
        if self.help {
            self.action = NtpCtlAction::Help;
        } else if self.version {
            self.action = NtpCtlAction::Version;
        } else if self.validate {
            self.action = NtpCtlAction::Validate;
        } else if self.status {
            self.action = NtpCtlAction::Status;
        } else if self.list {
            self.action = NtpCtlAction::List;
        } else if self.force_sync {
            self.action = NtpCtlAction::ForceSync;
        } else {
            self.action = NtpCtlAction::Help;
        }
    }
}

fn validate(config: Option<&Path>) -> ExitCode {
    // Late completion not needed, so ignore result.
    crate::daemon::tracing::tracing_init(LogLevel::Info, None, true)
        .0
        .init();
    match Config::from_args(config.as_ref(), false, vec![], vec![]) {
        Ok(config) => {
            if config.check() {
                eprintln!("Config looks good");
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("Error: Could not load configuration: {e}");
            ExitCode::FAILURE
        }
    }
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn main() -> std::io::Result<ExitCode> {
    let options = match NtpCtlOptions::try_parse_from(std::env::args()) {
        Ok(options) => options,
        Err(msg) => return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg)),
    };

    match options.action {
        NtpCtlAction::Help => {
            println!("{}", long_help_message());
            Ok(ExitCode::SUCCESS)
        }
        NtpCtlAction::Version => {
            eprintln!("statime {VERSION}");
            Ok(ExitCode::SUCCESS)
        }
        NtpCtlAction::Validate => Ok(validate(options.config.as_deref())),
        NtpCtlAction::ForceSync => Ok(force_sync::force_sync(options.config.as_deref())),
        NtpCtlAction::Status => {
            let config = Config::from_args(options.config.as_ref(), false, vec![], vec![]);

            if let Err(ref e) = config {
                println!("Warning: Unable to load configuration file: {e}");
            }

            let config = config.unwrap_or_default();

            let observation = config
                .observability
                .observation_path
                .unwrap_or_else(|| PathBuf::from("/var/run/statime/observe"));

            Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(async {
                    match options.format {
                        Format::Plain => print_state(Format::Plain, observation).await,
                        Format::Prometheus => print_state(Format::Prometheus, observation).await,
                    }
                })
        }
        NtpCtlAction::List => {
            let config = Config::from_args(options.config.as_ref(), false, vec![], vec![]);

            if let Err(ref e) = config {
                println!("Warning: Unable to load configuration file: {e}");
            }

            let config = config.unwrap_or_default();

            let observation = config
                .observability
                .observation_path
                .unwrap_or_else(|| PathBuf::from("/var/run/statime/observe"));
            Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(async { print_spawners(observation).await })
        }
    }
}

async fn print_state(print: Format, observe_socket: PathBuf) -> Result<ExitCode, std::io::Error> {
    let mut stream = match tokio::net::UnixStream::connect(&observe_socket).await {
        Ok(stream) => stream,
        Err(e) => {
            eprintln!("Could not open socket at {}: {e}", observe_socket.display(),);
            return Ok(ExitCode::FAILURE);
        }
    };

    let mut msg = Vec::with_capacity(16 * 1024);
    let mut output =
        match crate::daemon::sockets::read_json::<ObservableState>(&mut stream, &mut msg).await {
            Ok(output) => output,
            Err(e) => {
                eprintln!("Failed to read state from observation socket: {e}");

                return Ok(ExitCode::FAILURE);
            }
        };

    match print {
        Format::Plain => {
            // Sort sources by address and then id (to deal with pools), servers just by address
            output.sources.sort_by_key(|s| (s.name.clone(), s.id));
            output.servers.sort_by_key(|s| s.address);
            print_state_plain(&output);
        }
        Format::Prometheus => {
            let mut buf = String::new();
            if let Err(e) = crate::metrics::format_state(&mut buf, &output) {
                eprintln!("Failed to encode prometheus data: {e}");

                return Ok(ExitCode::FAILURE);
            }

            println!("{buf}");
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn print_state_plain(output: &ObservableState) {
    println!("Synchronization status:");
    println!(
        "\tDispersion:\t{:.6}s",
        output
            .system
            .time_snapshot
            .root_dispersion(output.program.now)
            .as_seconds(),
    );
    println!(
        "\tDelay:\t\t{:.6}s",
        output.system.time_snapshot.root_delay.as_seconds()
    );
    println!("\tStratum:\t{}", output.system.ntp_snapshot.stratum);
    println!();
    println!();
    println!("Sources:");
    for source in &output.sources {
        println!();
        println!(
            "{} {}{} ({})",
            //source.id,
            source.name,
            source.address,
            source.nts_cookies.map_or("", |_| " [NTS]"),
            source.id,
        );
        /*println!("\tOffset:\t\t\t{:+.6}", source.timedata.offset.to_seconds());
        println!(
            "\tUncertainty:\t\t±{:.6}",
            source.timedata.uncertainty.to_seconds()
        );
        println!("\tDelay:\t\t\t±{:.6}", source.timedata.delay.to_seconds());*/

        println!(
            "\tPoll interval:\t\t{:.0}s",
            source.poll_interval.as_duration().as_seconds(),
        );
        println!("\tMissing polls:\t\t{}", source.unanswered_polls,);
        /*println!(
            "\tRoot dispersion:\t{:.6}s",
            source.timedata.remote_uncertainty.to_seconds(),
        );
        println!(
            "\tRoot delay:\t\t{:.6}s",
            source.timedata.remote_delay.to_seconds()
        );*/
        if let Some(nts_cookies) = source.nts_cookies {
            println!(
                "\tNTS cookies:\t\t{}/{} available",
                nts_cookies,
                statime_ntp::MAX_COOKIES
            );
        }
    }
    if !output.servers.is_empty() {
        println!();
        println!();
        println!("Servers:");
    }
    for server in &output.servers {
        println!();
        println!("{}", server.address,);
        println!("\tIgnored\t\t\t{}", server.stats.ignored_packets.get());
        println!(
            "\tResponse send errors\t{}",
            server.stats.response_send_errors.get()
        );
        println!("\tNTS NAK\t\t\t{}", server.stats.nts_nak_packets.get());
        println!("\tReceived\t\t{}", server.stats.received_packets.get());
        println!("\tAccepted\t\t{}", server.stats.accepted_packets.get());
        println!("\tDenied\t\t\t{}", server.stats.denied_packets.get());
        println!(
            "\tRate limited\t\t{}",
            server.stats.rate_limited_packets.get()
        );
        println!(
            "\tNTS Received\t\t{}",
            server.stats.nts_received_packets.get()
        );
        println!(
            "\tNTS Accepted\t\t{}",
            server.stats.nts_accepted_packets.get()
        );
        println!("\tNTS Denied\t\t{}", server.stats.nts_denied_packets.get());
        println!(
            "\tNTS Rate limited\t{}",
            server.stats.nts_rate_limited_packets.get()
        );
        println!();
    }
}

async fn print_spawners(observe_socket: PathBuf) -> Result<ExitCode, std::io::Error> {
    let mut stream = match tokio::net::UnixStream::connect(&observe_socket).await {
        Ok(stream) => stream,
        Err(e) => {
            eprintln!("Could not open socket at {}: {e}", observe_socket.display(),);
            return Ok(ExitCode::FAILURE);
        }
    };

    let mut msg = Vec::with_capacity(16 * 1024);
    let output =
        match crate::daemon::sockets::read_json::<ObservableState>(&mut stream, &mut msg).await {
            Ok(output) => output,
            Err(e) => {
                eprintln!("Failed to read state from observation socket: {e}");

                return Ok(ExitCode::FAILURE);
            }
        };

    for spawner in output.spawners {
        let link_info = if spawner.desired_links > 1 {
            &format!(" {}/{}", spawner.driven_links.len(), spawner.desired_links)
        } else {
            ""
        };
        println!(
            "{}. {}{}: {}",
            spawner.id, spawner.kind, link_info, spawner.name
        );
        for link in spawner.driven_links {
            print_link(&link);
        }
        println!();
    }

    Ok(ExitCode::SUCCESS)
}

fn print_link(link: &ObservableDrivenLink) {
    println!(
        "{} ({})",
        link.network_address.as_ref().unwrap_or(&link.name),
        if link.active { "Active" } else { "Inactive" }
    );
    println!("\tOffset:\t\t{:+.6}", link.offset);
    println!(
        "\tDelay:\t\t±{:.6}",
        link.delay.unwrap_or(statime_base::Duration::ZERO)
    );
    println!(
        "\tPoll interval:\t{:.6?}",
        link.request_interval.unwrap_or(core::time::Duration::ZERO)
    );
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::{collections::HashMap, os::unix::prelude::PermissionsExt};

    use statime_ntp::{NtpSnapshot, SystemSnapshot};

    use crate::{
        daemon::{
            config::ObservabilityConfig,
            observer::ProgramData,
            sockets::{create_unix_socket_with_permissions, write_json},
        },
        test::alloc_port,
    };

    use super::*;

    async fn write_socket_helper<T: serde::Serialize>(
        command: Format,
        value: T,
    ) -> std::io::Result<Result<ExitCode, std::io::Error>> {
        let config: ObservabilityConfig = ObservabilityConfig::default();

        // be careful with copying: tests run concurrently and should use a unique socket name!
        let path = std::env::temp_dir().join(format!("ntp-test-stream-{}", alloc_port()));
        if path.exists() {
            std::fs::remove_file(&path).unwrap();
        }

        let permissions: std::fs::Permissions =
            PermissionsExt::from_mode(config.observation_permissions);

        let sources_listener = create_unix_socket_with_permissions(&path, permissions)?;

        let fut = super::print_state(command, path);
        let handle = tokio::spawn(fut);

        let (mut stream, _addr) = sources_listener.accept().await?;
        write_json(&mut stream, &value).await?;

        let result = handle.await.unwrap();

        Ok(result)
    }

    #[tokio::test]
    async fn test_control_socket_source() -> std::io::Result<()> {
        let value = ObservableState {
            program: ProgramData::default(),
            system: SystemSnapshot::default(),
            sources: vec![],
            servers: vec![],
            spawners: vec![],
            clocks: HashMap::new(),
            global_ntp: NtpSnapshot::default(),
        };
        let result = write_socket_helper(Format::Plain, value).await?;

        assert_eq!(
            format!("{:?}", result.unwrap()),
            format!("{:?}", ExitCode::SUCCESS)
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_control_socket_prometheus() -> std::io::Result<()> {
        let value = ObservableState {
            program: ProgramData::default(),
            system: SystemSnapshot::default(),
            sources: vec![],
            servers: vec![],
            spawners: vec![],
            clocks: HashMap::new(),
            global_ntp: NtpSnapshot::default(),
        };
        let result = write_socket_helper(Format::Prometheus, value).await?;

        assert_eq!(
            format!("{:?}", result.unwrap()),
            format!("{:?}", ExitCode::SUCCESS)
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_control_socket_source_invalid_input() -> std::io::Result<()> {
        let value = 42u32;
        let result = write_socket_helper(Format::Plain, value).await?;

        assert_eq!(
            format!("{:?}", result.unwrap()),
            format!("{:?}", ExitCode::FAILURE)
        );

        Ok(())
    }

    const BINARY: &str = "/usr/bin/statime";

    #[test]
    fn cli_config() {
        let config_str = "/foo/bar/statime.toml";
        let config = Path::new(config_str);
        let arguments = &[BINARY, "-c", config_str];

        let options = NtpCtlOptions::try_parse_from(arguments).unwrap();
        assert_eq!(options.config.unwrap().as_path(), config);
    }

    #[test]
    fn cli_format() {
        let arguments = &[BINARY, "-f", "plain"];
        let options = NtpCtlOptions::try_parse_from(arguments).unwrap();
        assert_eq!(options.format, Format::Plain);

        let arguments = &[BINARY, "-f", "prometheus"];
        let options = NtpCtlOptions::try_parse_from(arguments).unwrap();
        assert_eq!(options.format, Format::Prometheus);

        let arguments = &[BINARY, "-f", "yaml"];
        let err = NtpCtlOptions::try_parse_from(arguments).unwrap_err();
        assert_eq!(err, "invalid format option provided: yaml");
    }
}
