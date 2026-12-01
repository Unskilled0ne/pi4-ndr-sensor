import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ndr_sensor.forwarder import LogForwarder

logger = logging.getLogger("ndr_sensor.health")

_forwarder_ref = None


def _get_nic_stats(interface: str = "eth0") -> dict:
    """Read NIC counters from sysfs."""
    stats = {}
    stats_dir = f"/sys/class/net/{interface}/statistics"
    for counter in ["rx_bytes", "rx_packets", "rx_dropped", "rx_errors", "tx_bytes", "tx_packets"]:
        path = os.path.join(stats_dir, counter)
        try:
            with open(path) as f:
                stats[counter] = int(f.read().strip())
        except (OSError, ValueError):
            stats[counter] = -1
    return stats


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        forwarder = _forwarder_ref
        if forwarder is None:
            self.send_response(503)
            self.end_headers()
            return

        interface = getattr(forwarder.config.sensor, "interface", "eth0")

        if self.path == "/metrics":
            metrics = forwarder.metrics.as_dict()
            nic = _get_nic_stats(interface)
            uptime = round(time.time() - forwarder._start_time, 1) if forwarder._start_time else 0
            sensor_id = forwarder.config.sensor.id

            lines = [
                '# HELP ndr_events_read_total Total raw events read from Suricata and Zeek',
                '# TYPE ndr_events_read_total counter',
                f'ndr_events_read_total{{sensor_id="{sensor_id}"}} {metrics.get("events_read", 0)}',
                '# HELP ndr_events_normalized_total Total events successfully parsed and normalized',
                '# TYPE ndr_events_normalized_total counter',
                f'ndr_events_normalized_total{{sensor_id="{sensor_id}"}} {metrics.get("events_normalized", 0)}',
                '# HELP ndr_events_forwarded_total Total events dispatched to Aegis SOAR',
                '# TYPE ndr_events_forwarded_total counter',
                f'ndr_events_forwarded_total{{sensor_id="{sensor_id}"}} {metrics.get("events_forwarded", 0)}',
                '# HELP ndr_events_dropped_total Total events filtered or dropped',
                '# TYPE ndr_events_dropped_total counter',
                f'ndr_events_dropped_total{{sensor_id="{sensor_id}"}} {metrics.get("events_dropped", 0)}',
                '# HELP ndr_dispatch_errors_total Total dispatch failure errors',
                '# TYPE ndr_dispatch_errors_total counter',
                f'ndr_dispatch_errors_total{{sensor_id="{sensor_id}"}} {metrics.get("dispatch_errors", 0)}',
                '# HELP ndr_queue_depth Current batch queue backlog depth',
                '# TYPE ndr_queue_depth gauge',
                f'ndr_queue_depth{{sensor_id="{sensor_id}"}} {len(forwarder.batch_queue)}',
                '# HELP ndr_uptime_seconds Total runtime of the forwarder service',
                '# TYPE ndr_uptime_seconds gauge',
                f'ndr_uptime_seconds{{sensor_id="{sensor_id}"}} {uptime}',
                '# HELP ndr_nic_rx_bytes Total received bytes on TAP interface',
                '# TYPE ndr_nic_rx_bytes counter',
                f'ndr_nic_rx_bytes{{sensor_id="{sensor_id}",interface="{interface}"}} {max(0, nic.get("rx_bytes", 0))}',
                '# HELP ndr_nic_rx_packets Total received packets on TAP interface',
                '# TYPE ndr_nic_rx_packets counter',
                f'ndr_nic_rx_packets{{sensor_id="{sensor_id}",interface="{interface}"}} {max(0, nic.get("rx_packets", 0))}',
            ]
            body = "\n".join(lines) + "\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return

        if self.path != "/health":
            self.send_response(404)
            self.end_headers()
            return

        health = {
            "status": "ok" if forwarder.is_running else "stopped",
            "sensor_id": forwarder.config.sensor.id,
            "uptime_seconds": round(time.time() - forwarder._start_time, 1),
            "queue_depth": len(forwarder.batch_queue),
            "consecutive_failures": forwarder._consecutive_failures,
            "metrics": forwarder.metrics.as_dict(),
            "nic_stats": _get_nic_stats(interface)
        }

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(health, indent=2).encode("utf-8"))

    def log_message(self, format, *args):
        pass


def start_health_server(forwarder: "LogForwarder", host: str = "0.0.0.0", port: int = 9100):
    """Start a background health check and Prometheus metrics HTTP server."""
    global _forwarder_ref
    _forwarder_ref = forwarder
    server = HTTPServer((host, port), HealthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    logger.info("Health and metrics endpoint listening on http://%s:%d/health and /metrics", host, port)
    return server
