
"""
NetGuard-AI
File: proxy/monitor.py

Purpose:
Capture outbound HTTP/HTTPS traffic
and store network metadata in CSV.
"""

import csv
from pathlib import Path
from datetime import datetime, timezone

from mitmproxy import http


# ---------------------------------
# 1. File configuration
# ---------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

LOG_FOLDER = PROJECT_ROOT / "logs"

LOG_FOLDER.mkdir(parents=True, exist_ok=True)

CSV_FILE = LOG_FOLDER / "network_traffic.csv"

COLUMNS = [
    "timestamp",
    "destination",
    "port",
    "scheme",
    "method",
    "url",
    "request_size",
    "response_size",
    "status_code",
    "duration_ms",
    "error"
]


# ---------------------------------
# 2. Create CSV if not present
# ---------------------------------

def initialize_csv():

    if not CSV_FILE.exists():

        with open(
            CSV_FILE,
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=COLUMNS
            )

            writer.writeheader()


# ---------------------------------
# 3. Network monitoring addon
# ---------------------------------

class NetworkMonitor:

    def __init__(self):

        initialize_csv()

        print("NetGuard-AI Network Monitor started")

    # Called when a request is received
    def request(self, flow: http.HTTPFlow):

        flow.metadata["netguard_timestamp"] = (
            datetime.now(timezone.utc).isoformat()
        )

        print(
            f"[REQUEST] "
            f"{flow.request.method} "
            f"{flow.request.pretty_host}"
        )

    # Called when a response is received
    def response(self, flow: http.HTTPFlow):

        request = flow.request
        response = flow.response

        timestamp = flow.metadata.get(
            "netguard_timestamp",
            datetime.now(timezone.utc).isoformat()
        )

        request_size = len(request.raw_content or b"")

        response_size = len(response.raw_content or b"")

        duration = 0.0

        if (
            request.timestamp_start is not None
            and response.timestamp_end is not None
        ):

            duration = (
                response.timestamp_end
                - request.timestamp_start
            ) * 1000

        record = {
            "timestamp": timestamp,
            "destination": request.pretty_host,
            "port": request.port,
            "scheme": request.scheme,
            "method": request.method,
            "url": request.pretty_url,
            "request_size": request_size,
            "response_size": response_size,
            "status_code": response.status_code,
            "duration_ms": round(duration, 2),
            "error": ""
        }

        self.save_record(record)

        print(
            f"[CAPTURED] "
            f"{request.pretty_host} | "
            f"Status: {response.status_code}"
        )

    # Called when a network request fails
    def error(self, flow: http.HTTPFlow):

        request = flow.request

        record = {
            "timestamp": flow.metadata.get(
                "netguard_timestamp",
                datetime.now(timezone.utc).isoformat()
            ),
            "destination": request.pretty_host,
            "port": request.port,
            "scheme": request.scheme,
            "method": request.method,
            "url": request.pretty_url,
            "request_size": len(request.raw_content or b""),
            "response_size": 0,
            "status_code": "",
            "duration_ms": "",
            "error": str(flow.error)
        }

        self.save_record(record)

        print(
            f"[ERROR] {request.pretty_host}: {flow.error}"
        )

    # Save captured information to CSV
    def save_record(self, record):

        with open(
            CSV_FILE,
            "a",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=COLUMNS
            )

            writer.writerow(record)


# ---------------------------------
# 4. Register addon
# ---------------------------------

addons = [
    NetworkMonitor()
]
