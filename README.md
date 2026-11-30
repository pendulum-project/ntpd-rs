![checks](https://github.com/trifectatechfoundation/statime/actions/workflows/checks.yaml/badge.svg?branch=main)
[![codecov](https://codecov.io/gh/trifectatechfoundation/statime/branch/main/graph/badge.svg?token=WES1JIYUJH)](https://codecov.io/gh/trifectatechfoundation/statime)
[![Crates.io](https://img.shields.io/crates/v/statime.svg)](https://crates.io/crates/statime)
[![Docs](https://img.shields.io/badge/statime-blue?label=docs)](https://docs.ntpd-rs.pendulum-project.org/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/8054/badge)](https://www.bestpractices.dev/projects/8054)

# Statime (formerly ntpd-rs)

*Statime is the new name of ntpd-rs, you can [read more about it in our blog](https://trifectatech.org/blog/new-name-for-ntpd-rs-statime/)*

Statime is a tool for synchronizing your computer's clock, implementing the NTP, 
NTS, and CSPTP protocols, as well as other sources of time. It is written in 
Rust, with a focus on security and stability. It includes both client and server 
support.

If a feature you need is missing please let us know by opening an issue.

## Documentation

Be sure to check out the [documentation website] as it includes guides on 
getting started, installation and migration, as well as a high-level overview of 
the code structure.

## Usage

You can install the packages from the [releases page]. These packages configure 
Statime to synchronize your computers clock to servers from the [NTP pool]. 
After installation, check the status of the Statime daemon with

```console
$ sudo systemctl status statime
```

If Statime was not started automatically, you can do so now with

```console
$ sudo systemctl start statime
```

You should now be able to check the synchronization status with

```console
$ statime status
Synchronization status:
Dispersion: 0.000299s, Delay: 0.007637s
Desired poll interval: 16s
Stratum: 4

Sources:
ntpd-rs.pool.ntp.org:123/77.171.247.180:123 (1): +0.000024±0.000137(±0.016886)s
    poll interval: 16s, missing polls: 0
    root dispersion: 0.005905s, root delay:0.016190s
ntpd-rs.pool.ntp.org:123/45.137.101.154:123 (2): +0.000022±0.000081(±0.007414)s
    poll interval: 16s, missing polls: 0
    root dispersion: 0.004517s, root delay:0.005051s
ntpd-rs.pool.ntp.org:123/178.215.228.24:123 (3): +0.000117±0.000091(±0.009162)s
    poll interval: 16s, missing polls: 0
    root dispersion: 0.000549s, root delay:0.004318s
ntpd-rs.pool.ntp.org:123/162.159.200.123:123 (4): +0.000111±0.000076(±0.004066)s
    poll interval: 16s, missing polls: 0
    root dispersion: 0.000351s, root delay:0.003571s

Servers:
```
The top part shows the overall quality of the time synchronization, and the time 
sources section shows which servers are used as well as offsets and 
uncertainties of those individual servers.

For more details on how to install and use Statime, see our [documentation website].

## Roadmap

See [Project Pendulum] for our roadmap.

## History

### 2022

The project originates from ISRG's project [Prossimo], as part of their mission
to achieve memory safety for the Internet's most critical infrastructure.

<img alt="Prossimo" src="https://www.memorysafety.org/images/Prossimo%20Brand%20Assets/Prossimo%20Horizontal%20Full%20Color.svg" width="250px"/>

Prossimo funded the initial development of the NTP client and server, and NTS
support. The [NTP initiative page] on Prossimo's website tells the story.

### 2023

After completion of the initial development, the project's ownership moved from
Prossimo to Tweede golf in April 2023. See the [NTP announcement] for more
information.

Tweede golf initially published this software as ntpd-rs under the Project 
Pendulum banner, with the goal of building modern, open-source implementations 
of the Network Time Protocol and the Precision Time Protocol.

In July of 2023 the [Sovereign Tech Agency] invested in Pendulum, securing 
ntpd-rs development and maintenance in 2023, and maintenance and adoption work 
in 2024.

### 2024

In 2024, we completed the work for [Sovereign Tech Agency], which resulted in 
(among many other deliverables) a stable release for ntpd-rs. 

In June of 2024, ntpd-rs was deployed in the infrastructure of [Let's Encrypt].

![STF](https://tweedegolf.nl/images/logo-stf-blank.png)

### 2026

Pendulum projects moved under the banner of Trifecta Tech Foundation, a 
non-profit organization building open infrastructure software in the public
interest.

Work on version 2.0 of ntpd-rs started, integrating multiple protocols and
improving the algorithm at the core of the software. With the software now
supporting multiple protocols, it was renamed to Statime.

[releases page]: https://github.com/trifectatechfoundation/statime/releases
[NTP pool]: https://www.ntppool.org
[documentation website]: https://docs.ntpd-rs.pendulum-project.org/
[Prossimo]: https://www.memorysafety.org
[NTP initiative page]: https://www.memorysafety.org/initiative/ntp
[NTP announcement]: https://www.memorysafety.org/blog/ntp-and-nts-have-arrived/
[Project Pendulum]: https://github.com/pendulum-project
[Sovereign Tech Agency]: https://www.sovereign.tech/tech/pendulum
[Let's Encrypt]: https://letsencrypt.org/2024/06/24/ntpd-rs-deployment/
