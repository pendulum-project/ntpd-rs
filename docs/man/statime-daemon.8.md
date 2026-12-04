<!-- ---
title: STATIME-DAEMON(8) Statime 2.0.0-alpha.20261204 | Statime
--- -->

# NAME

`statime-daemon` - Statime Time Synchronization Daemon

# SYNOPSIS

`statime-daemon` [`-c` *path*] [`-l` *loglevel*] \
`statime-daemon` `-h` \
`statime-daemon` `-v`

# DESCRIPTION

`statime-daemon` is the time synchronization service daemon for Statime, an
implementation with a focus on security and stability. The `statime-daemon` can
be configured as both a client and server for different protocols, including 
NTP and CSPTP. The daemon also works with the Network Time Security (NTS) 
protocol. Details of the configuration of the daemon and implementation details 
can be found in statime.toml(5), where several concepts of the statime-daemon 
are also explained.

# OPTIONS

`-c` *path*, `--config`=*path*
:   The configuration file path for the statime-daemon where settings for the
    configuration of Statime are stored. If not specified the default
    configuration file is `/etc/statime/statime.toml`.

`-h`, `--help`
:   Display usage instructions.

`-l` *loglevel*, `--log-level`=*loglevel*
:   Change which log messages are logged to stdout. Available log levels are
    *trace*, *debug*, *info*, *warn* and *error* (from lower to higher
    priority). Only messages with the given priority and higher will be
    displayed. The default log level is *info*.

`-v`, `--version`
:   Display version information.

# SEE ALSO

[statime(8)](statime.8.md),
[statime-metrics(8)](statime-metrics.8.md),
[statime.toml(5)](statime.toml.5.md)
