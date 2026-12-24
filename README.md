# WireCanvas

[![CI](https://github.com/theititguy/wirecanvas/actions/workflows/ci.yml/badge.svg)](https://github.com/theititguy/wirecanvas/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)

WireCanvas is a browser-based virtual network lab. Build topologies, configure VLANs and ports, then trace simulated traffic through switches, routers and firewall rules.

## Features
- Interactive topology editor and guided network builder
- VLANs, trunks, DHCP, routing, firewall rules and NAT
- Connectivity diagnostics, TCP state tracking and isolation checks
- Synthetic packet capture and PCAP export
- Local user accounts, project sharing, snapshots and JSON import/export

## Run locally

Requires Python 3.10+ and a browser. No third-party Python packages.

On Windows, run `AVVIA_WINDOWS.bat`. On Linux or macOS:

```sh
python3 manage.py init-admin admin
python3 server.py
```

Open <http://127.0.0.1:8765> and sign in. The setup command is needed only once.

Start with an empty project, use the guided builder, or load the small example LAN. All traffic and captures are simulated; WireCanvas does not communicate with physical network devices.

## Tests

```sh
python3 -m unittest discover -v
node test_builder_import.cjs
node test_builder_flow.cjs
node test_cable_actions.cjs
node test_link_defaults.cjs
```

Node.js is needed only for JavaScript tests. The interface is currently in Italian. The application binds to loopback by default; see [Linux deployment](deploy/SERVIZIO_LINUX.txt) for remote access guidance.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and the [roadmap](ROADMAP.md).

## License

Licensed under the [GNU General Public License, version 3](LICENSE) (GPL-3.0-only).
