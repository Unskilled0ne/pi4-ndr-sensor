> **Moved.** This project now lives in [`defense-stack/pi4-ndr-sensor`](https://github.com/Unskilled0ne/defense-stack/tree/main/pi4-ndr-sensor) with its full history. This repository is archived.

# pi4-ndr-sensor

Passive network detection on a Raspberry Pi 4 (4 GB). Suricata and Zeek watch
a switch mirror port; a small Python forwarder tails their logs, normalises
the events, checks them against an IOC blocklist and ships batches to a SOAR
endpoint such as [aegis-soar](https://github.com/Unskilled0ne/aegis-soar).

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Latest run

`scripts/simulate_attack_pipeline.py` writes synthetic Suricata and Zeek logs
for one attacker (port scan, a DNS lookup of a C2 domain, a sqlmap probe),
runs them through the forwarder against a mock SOAR endpoint, and checks what
arrives:

```
[1] ndr-suricata | HIGH | 198.51.100.44 | [IOC-MATCH] ET MALWARE Known Malicious User-Agent Detected (sqlmap probe)
[2] ndr-zeek     | HIGH | 192.168.1.100 | [IOC-MATCH] Known malicious indicator: malicious-c2-beacon.xyz
[3] ndr-zeek     | HIGH | 198.51.100.44 | [IOC-MATCH] Scan::Port_Scan
```

The second line is the internal host that looked up the C2 domain: the
blocklist matches hostnames in DNS queries and answers, TLS SNI and HTTP Host,
including subdomains of a listed domain. `pytest` runs 50 tests covering the
tailer, normaliser, forwarder, IOC matching, rule pruner, health endpoint and
log hunter.

## What runs on the Pi

| Component | Role | Limits |
|---|---|---|
| Suricata | signatures over AF_PACKET, one worker | CPU-pinned; ET Open pruned to 3,500 rules by `deploy/rules_pruner.py` |
| Zeek | DNS, HTTP, TLS, conn and notice logs as JSON | SMB, Kerberos, DCE-RPC and RADIUS analyzers off; `MemoryMax=1G` |
| `dns-tunnel-detect.zeek` | long and high-volume subdomain queries | |
| forwarder | tail, normalise, dedupe, enrich, batch, send | `MemoryMax=350M`, systemd watchdog (`WatchdogSec=30`) |

The RAM figures in `deploy/` are budgets enforced by systemd, not measurements
from a busy network. Check them on your own traffic with `run_forwarder.py top`.

The forwarder:

- follows log rotation and truncation by inode, keeping offsets in
  `offset_state.json` so a restart neither resends nor skips events
- drops repeats of the same signature and IP pair within 60 seconds
- raises an event to HIGH when an IP or hostname is on the blocklist
  (`/var/lib/pi4-ndr/ioc_blocklist.txt`, re-read every 5 minutes)
- bounds its queue, evicting the oldest low-severity event first, and drops a
  batch after `max_retries` failed sends so it cannot block the rest
- sends either the normalised schema below (`mode: ndr_spec`) or aegis-soar
  `SecurityAlert` objects (`mode: aegis_soar`), with optional bearer auth and
  a custom CA bundle
- serves `/health` and Prometheus `/metrics` on port 9100, and writes a
  textfile copy to `/var/lib/pi4-ndr/metrics.prom`

```json
{
  "sensor_id": "pi4-ndr-01",
  "source": "suricata",
  "event_type": "alert",
  "timestamp": "2026-11-16T10:32:00Z",
  "src_ip": "198.51.100.44",
  "dest_ip": "192.168.1.100",
  "src_port": 54210,
  "dest_port": 80,
  "proto": "tcp",
  "severity": "high",
  "signature": "ET MALWARE Known Malicious User-Agent Detected",
  "raw": {"flow_id": 1829384910293, "http": {"hostname": "...", "http_user_agent": "sqlmap/1.6#stable"}}
}
```

## Install

On Raspberry Pi OS Lite (64-bit), with `eth0` on the mirror port:

```bash
git clone https://github.com/Unskilled0ne/pi4-ndr-sensor.git /opt/pi4-ndr-sensor
cd /opt/pi4-ndr-sensor
sudo ./deploy/install.sh
```

Point it at your SOAR in `/etc/pi4-ndr/forwarder.yaml`:

```yaml
sensor:
  id: "pi4-ndr-01"
forwarding:
  endpoint_url: "https://<soar-host>:8000/api/v1/alerts/investigate"
  mode: "aegis_soar"
  batch_size: 50
  flush_interval_seconds: 2.0
```

Use `https://` when the SOAR is not on the same host or a trusted link; the
batches carry internal IPs and hostnames.

Then:

```bash
sudo ./deploy/setup_storage.sh LOOT        # optional: logs on a USB SSD labelled LOOT
sudo ./deploy/setup_ram_storage.sh 256M    # or: logs on tmpfs, to spare the SD card
sudo systemctl start promiscuous-tap suricata pi4-ndr-forwarder
echo '15 4 * * * root /opt/pi4-ndr-sensor/scripts/update_threat_intel.sh' | sudo tee /etc/cron.d/pi4-ndr-intel
python3 run_forwarder.py test-config -c /etc/pi4-ndr/forwarder.yaml
python3 run_forwarder.py top               # live counters and queue depth
```

The installer schedules the daily Suricata rule update but not the IOC feed,
hence the cron line. The health endpoint binds `0.0.0.0` by default; pass `--health-host 127.0.0.1`
unless something scrapes it remotely.

## Hunting

`run_forwarder.py hunt` searches the local Suricata and Zeek logs:

```bash
python3 run_forwarder.py hunt --ip 192.168.1.100 -s dns,ssl -o host.md
python3 run_forwarder.py hunt -q 'beacon|c2' --regex --format json
```

## With aegis-soar and shadowpot

aegis-soar raises its confidence and recommends a firewall block when the same
source IP shows up in an NDR alert and in
[shadowpot](https://github.com/Unskilled0ne/shadowpot) session logs.

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest
python3 scripts/simulate_attack_pipeline.py
```

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.  
Copyright (c) 2026 Vasilis Tsiamouras.
