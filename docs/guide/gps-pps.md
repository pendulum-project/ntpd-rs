# GPS / PPS time sources

## GPSd time source
Instead of using another NTP server as a time source, it is also possible to use time data from [GPSd](https://gpsd.gitlab.io/gpsd/) as a time source for Statime.
GPSd is able to interpret GPS signals from a GPS receiver, from which it can derive the current time.

To provide this information, gpsd tries to open a socket at `/run/chrony.XXXX.sock`, where `XXXX` is replaced with the device name of the GPS device. When running Statime with reduced permissions, this socket cannot be created by Statime. We therefore have to configure systemd (or an equivalent startup daemon) to create a symlink to a folder Statime can create the socket in. We recommend linking to `/run/statime/chrony.XXXX.sock`, which can be done with the following systemd unit:
```ini
[Unit]
Description=GPSD Socket Shim
Documentation=https://github.com/trifectatechfoundation/statime

[Service]
Type=oneshot
ExecStart=/bin/bash -c "ln -s /run/statime/chrony.XXXX.sock /run/chrony.XXXX.sock"
```

GPSd can then be added as a time source for Statime by adding the following to the configuration:
```toml
[[source]]
mode = "sock"
path = "/run/statime/chrony.XXXX.sock"
precision = 1e-3
```

For socket sources such as a GPS device from gpsd, Statime is unable to estimate the uncertainty of the timing data. Therefore, you must provide an estimate (corresponding to 1 standard deviation) of this noise yourself through the `precision` field. For typical GPS receivers, an uncertainty somewhere in the range of 1 to 100 ms is reasonable.

In addition, an accuracy can also be configured for sock sources. This allows you to deprioritize sock sources which have larger offset, or for whom the quality of the GPS signal is not particularly good. These are then still used for consensus of what time it should be, but have far less impact on the actual synchronization.

### Setting up GPSd
In order for GPSd to connect to Statime, GPSd must start after Statime and after the socket shim has been created. This is because Statime needs to create the socket for GPSd, which can only find the socket if it exists at the moment GPSd starts.

GPSd can be manually restarted using:
```sh
sudo systemctl restart gpsd.socket
```

Systemd can be told to enforce such a starting order using the [`Wants`, `Before` and `After` keys in the `Unit` section](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html#%5BUnit%5D%20Section%20Options). It is recommended to modify the unit files for Statime and gpsd through `systemctl edit` when making these changes.

For help with setting up GPSd on a Raspberry Pi, see for example [this guide](https://n4bfr.com/2020/04/raspberry-pi-with-chrony/2/).

## Pulse Per Second (PPS)
Statime also supports using PPS timing data via Kernel PPS, based on [RFC 2783](https://datatracker.ietf.org/doc/html/rfc2783).

Here is an example configuration of a 1 PPS device in Statime:
```toml
[[source]]
mode = "pps"
path = "/dev/pps0"
precision = 1e-7
```

By default, PPS sources are treated as 1 PPS sources, which send a pulse every rounded second. For e.g. a 10 PPS device, the source can be configured with a period of 0.1 seconds:
```toml
[[source]]
mode = "pps"
path = "/dev/pps0"
precision = 1e-7
period = 0.1
```

You may need to provide the user that Statime will run as the permissions to read from this device. Assuming you installed from our packages, you can do this by adding the following udev rule (typically put in a place like `/etc/udev/rules.d/99-statime-pps.rules`):
```
KERNEL=="pps0", GROUP="statime", MODE="0640"
```
This rule ensures that the pps0 device allows read access from the `statime` group once it is created by udev at boot. To apply it without having to reboot run
```sh
sudo udevadm control --reload
sudo udevadm trigger /dev/pps0
```

## Running with GPS/PPS sources only

When running without any other sources but a GPS and/or PPS device, your setup likely has less than 3 sources. This means you will also need to update the minimum number of sources that need to agree on the time before it is accepted. With only GPS/PPS as a source, the defense in depth of more than one agreeing source is less necessary as those are harder to attack, and this can be disabled by adding the following snippet to your `statime.toml`
```toml
[synchronization]
minimum-agreeing-sources = 1
```
