"""
=============================================================================
OT/ICS Log Collector for CITADEL
=============================================================================
Listens for and normalizes:
  - Modbus TCP traffic (passive monitoring or active polling simulation)
  - DNP3 log ingestion via syslog
  - OPC-UA subscription events
Forwards normalized events to Graylog via GELF.

Author: Dr. Jovita T. Nsoh, Ph.D. — Nsoh Research Labs (jovita.io)
Repository: https://github.com/NsohResearch/CITADEL
=============================================================================
"""

import os
import sys
import json
import time
import socket
import logging
import threading
from datetime import datetime, timezone

import graypy

# =============================================================================
# Configuration
# =============================================================================
GRAYLOG_GELF_HOST = os.environ.get("GRAYLOG_GELF_HOST", "graylog")
GRAYLOG_GELF_PORT = int(os.environ.get("GRAYLOG_GELF_PORT", "12201"))
MODBUS_ENABLED = os.environ.get("MODBUS_ENABLED", "true").lower() == "true"
DNP3_ENABLED = os.environ.get("DNP3_ENABLED", "true").lower() == "true"
OPCUA_ENABLED = os.environ.get("OPCUA_ENABLED", "true").lower() == "true"
SYSLOG_PORT = int(os.environ.get("SYSLOG_PORT", "1514"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("ot-collector")

# GELF output
gelf_handler = graypy.GELFUDPHandler(GRAYLOG_GELF_HOST, GRAYLOG_GELF_PORT)
gelf_logger = logging.getLogger("ot-events")
gelf_logger.addHandler(gelf_handler)
gelf_logger.setLevel(logging.INFO)


# =============================================================================
# Syslog Listener for OT/ICS Devices
# =============================================================================
class OTSyslogListener:
    """
    Listens on a syslog port for OT/ICS device logs.
    Parses Modbus, DNP3, and generic ICS syslog formats.
    Normalizes and forwards to Graylog via GELF.
    """

    MODBUS_FC_NAMES = {
        1: "Read Coils", 2: "Read Discrete Inputs",
        3: "Read Holding Registers", 4: "Read Input Registers",
        5: "Write Single Coil", 6: "Write Single Register",
        8: "Diagnostics", 15: "Write Multiple Coils",
        16: "Write Multiple Registers", 17: "Report Server ID",
        43: "Read Device Identification",
    }

    DNP3_FC_NAMES = {
        0: "Confirm", 1: "Read", 2: "Write", 3: "Select",
        4: "Operate", 5: "Direct Operate", 13: "Cold Restart",
        14: "Warm Restart", 15: "Initialize Data",
        18: "Stop Application", 20: "Enable Unsolicited",
        21: "Disable Unsolicited", 129: "Response",
        130: "Unsolicited Response",
    }

    def __init__(self):
        self.running = True

    def start(self):
        """Start UDP syslog listener."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", SYSLOG_PORT))
        sock.settimeout(5.0)
        logger.info(f"OT Syslog listener started on UDP/{SYSLOG_PORT}")

        while self.running:
            try:
                data, addr = sock.recvfrom(4096)
                msg = data.decode("utf-8", errors="replace").strip()
                self._process_message(msg, addr[0])
            except socket.timeout:
                continue
            except Exception as e:
                logger.error(f"Syslog listener error: {e}")

    def _process_message(self, msg: str, source_ip: str):
        """Parse and classify OT/ICS syslog message."""
        normalized = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": source_ip,
            "raw_message": msg,
            "ot_protocol": "unknown",
            "ot_severity": "info",
            "_facility": "ot-ics-collector",
        }

        msg_lower = msg.lower()
        if "modbus" in msg_lower and MODBUS_ENABLED:
            normalized.update(self._parse_modbus(msg))
        elif "dnp3" in msg_lower and DNP3_ENABLED:
            normalized.update(self._parse_dnp3(msg))
        elif any(k in msg_lower for k in ["opcua", "opc-ua"]) and OPCUA_ENABLED:
            normalized.update(self._parse_opcua(msg))
        elif any(k in msg_lower for k in ["ics", "scada", "plc", "rtu", "hmi"]):
            normalized["ot_protocol"] = "ics_generic"

        # Classify severity
        if normalized.get("ot_is_write", False):
            normalized["ot_severity"] = "warning"
        if normalized.get("ot_is_critical", False):
            normalized["ot_severity"] = "critical"

        # Forward to Graylog
        gelf_logger.info(
            json.dumps(normalized),
            extra={k: v for k, v in normalized.items()
                   if k not in ("raw_message",) and isinstance(v, (str, int, float, bool))},
        )

    def _parse_modbus(self, msg: str) -> dict:
        """Extract Modbus TCP fields."""
        result = {"ot_protocol": "modbus"}
        # Parse: modbus src_ip=X dst_ip=Y unit_id=Z fc=N reg=R val=V
        parts = msg.split()
        for part in parts:
            if "=" in part:
                key, val = part.split("=", 1)
                if key == "fc":
                    fc = int(val)
                    result["modbus_function_code"] = fc
                    result["modbus_function_name"] = self.MODBUS_FC_NAMES.get(fc, f"FC_{fc}")
                    result["ot_is_write"] = fc in (5, 6, 15, 16)
                    result["ot_is_critical"] = fc in (8, 17)
                elif key == "unit_id":
                    result["modbus_unit_id"] = int(val)
                elif key == "reg":
                    result["modbus_register"] = val
                elif key == "val":
                    result["modbus_value"] = val
        return result

    def _parse_dnp3(self, msg: str) -> dict:
        """Extract DNP3 fields."""
        result = {"ot_protocol": "dnp3"}
        parts = msg.split()
        for part in parts:
            if "=" in part:
                key, val = part.split("=", 1)
                if key == "fc":
                    fc = int(val)
                    result["dnp3_function_code"] = fc
                    result["dnp3_function_name"] = self.DNP3_FC_NAMES.get(fc, f"FC_{fc}")
                    result["ot_is_write"] = fc in (2, 3, 4, 5)
                    result["ot_is_critical"] = fc in (13, 14, 15, 18, 20)
        return result

    def _parse_opcua(self, msg: str) -> dict:
        """Extract OPC-UA fields."""
        result = {"ot_protocol": "opcua"}
        parts = msg.split()
        for part in parts:
            if "=" in part:
                key, val = part.split("=", 1)
                if key == "service":
                    result["opcua_service"] = val
                    result["ot_is_write"] = val.lower() in ("write", "call")
                elif key == "node":
                    result["opcua_node_id"] = val
                elif key == "status":
                    result["opcua_status"] = val
                    result["ot_is_critical"] = val.startswith("Bad")
        return result


# =============================================================================
# Main
# =============================================================================
def main():
    logger.info("=" * 60)
    logger.info("OT/ICS Log Collector Starting")
    logger.info(f"  Modbus: {'enabled' if MODBUS_ENABLED else 'disabled'}")
    logger.info(f"  DNP3:   {'enabled' if DNP3_ENABLED else 'disabled'}")
    logger.info(f"  OPC-UA: {'enabled' if OPCUA_ENABLED else 'disabled'}")
    logger.info(f"  GELF:   {GRAYLOG_GELF_HOST}:{GRAYLOG_GELF_PORT}")
    logger.info("=" * 60)

    listener = OTSyslogListener()

    syslog_thread = threading.Thread(target=listener.start, daemon=True)
    syslog_thread.start()

    logger.info("OT/ICS collector running. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        listener.running = False
        logger.info("Shutting down...")


if __name__ == "__main__":
    main()
