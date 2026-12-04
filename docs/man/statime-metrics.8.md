<!-- ---
title: STATIME-METRICS(8) Statime 2.0.0-alpha.20261204 | Statime
--- -->

# NAME

`statime-metrics` - Prometheus/OpenMetrics exporter for the Statime daemon

# SYNOPSIS

`statime-metrics` [`-c` *path*] \
`statime-metrics` `-h` \
`statime-metrics` `-v`

# DESCRIPTION

Exports the status metrics from the Statime daemon as Prometheus/OpenMetrics
via an HTTP socket.

# OPTIONS

`-c` *path*, `--config`=*path*
:   Path to the configuration file where the observation socket path for
    connecting with the statime-daemon is specified. This defaults to
    `/etc/statime/statime.toml` if not specified.

`-h`, `--help`
:   Display usage instructions.

`-v`, `--version`
:   Display version information.

# SEE ALSO

[statime-daemon(8)](statime-daemon.8.md), [statime(8)](statime.8.md),
[statime.toml(5)](statime.toml.5.md)
