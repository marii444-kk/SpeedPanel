# SpeedPanel

SpeedPanel 9.1 is an experimental Python desktop app for setting per-client download limits on a 3X-UI server. It supports manual values from **1 to 100 Mbps** and can distinguish direct IPv4 TCP connections sharing one inbound port.

**Status** — The matching logic has been tested with simulated clients. Live enforcement has not been verified. Test on a non-production server first.

## Try it offline

Run the demo with Python 3.9+ and Tkinter. It uses sample clients and sends no SSH commands.

```sh
python speedpanel.py --demo
```

## Connect to your server

1. Use a Windows desktop with Python, Tkinter and OpenSSH. The SSH target is Ubuntu on port 22 with the username `ubuntu`. Verify the server host key independently before connecting. SpeedPanel requires a trusted host key and noninteractive key authentication.
2. The server needs Python 3, systemd, iproute2, nftables, and a local 3X-UI SQLite installation. Review the code before use. It invokes `sudo -n python3 -` over SSH, which executes code with root privileges. Use only on servers you administer.
3. Configure Xray file access logging, such as `./access.log`, then save and restart Xray if needed. Restarting interrupts active connections. Protect and rotate the access log because it can contain client identifiers, IP addresses and destinations.
4. Run `python speedpanel.py`. Enter the server IPv4 address, select your private key locally and click **Refresh clients**. Use **Log check** to inspect the configuration.
5. If an old SpeedPanel V8 port-wide rule appears, review and remove it before using individual limits. Removing that rule affects everyone sharing the port.
6. Enter a rate on one client row and click **Apply**. Reconnect that client, start a download, and refresh. Look for matched connections. Compare the result with an uncapped client on the same port.

## How it works

A temporary systemd worker reads new Xray access records and associates the inbound tag and client email with a live TCP peer address, port and socket inode. It maintains short-lived nftables sets in a separate IPv4 table. Download traffic above the selected rate is subject to packet drops. Throughput and latency can vary.

- The app expects direct VLESS, VMess or Trojan TCP listeners on port 443 or 20000–29999. It does not change inbound ports.
- IPv6, UDP, reverse proxies, masked peer addresses and unrecognized log formats are outside the supported scope. Unmatched traffic remains unlimited. A configured rate alone does not prove enforcement.
- Closing the desktop app leaves the worker running. Use **Remove cap** for each configured client to stop it. The temporary worker and limits reset on server reboot.
- The worker uses `/run/speedpanel9` for temporary state and `speedpanel9.service` for the transient unit. Keep private keys, logs, databases and personal configuration outside the repository.

## Tests

```sh
python -m unittest -v
```

These tests use synthetic records and do not modify network settings.
