"""
=============================================================================
AI Anomaly Detection Service for CITADEL
=============================================================================
Architecture:
    - Periodically queries Wazuh Indexer (OpenSearch) for recent events
    - Extracts feature vectors from authentication, network, and OT/ICS logs
    - Trains Isolation Forest models per event category
    - Scores incoming events and flags anomalies
    - Forwards anomaly alerts to Graylog via GELF for correlation

Models:
    1. Authentication Pattern Detector (login times, geoip, frequency)
    2. Network Behavior Baseline (bytes, connections, port distributions)
    3. OT/ICS Command Anomaly (function codes, timing, frequency)

Author: Dr. Jovita T. Nsoh, Ph.D. — Nsoh Research Labs (jovita.io)
Repository: https://github.com/NsohResearch/CITADEL
=============================================================================
"""

import os
import sys
import json
import time
import logging
import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import schedule
import yaml
import joblib
import graypy
from opensearchpy import OpenSearch
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# =============================================================================
# Configuration
# =============================================================================
INDEXER_URL = os.environ.get("INDEXER_URL", "https://wazuh.indexer:9200")
INDEXER_USER = os.environ.get("INDEXER_USERNAME", "admin")
INDEXER_PASS = os.environ.get("INDEXER_PASSWORD", "SecretPassword")
GRAYLOG_GELF_HOST = os.environ.get("GRAYLOG_GELF_HOST", "graylog")
GRAYLOG_GELF_PORT = int(os.environ.get("GRAYLOG_GELF_PORT", "12201"))
MODEL_TYPE = os.environ.get("MODEL_TYPE", "isolation_forest")
ANOMALY_THRESHOLD = float(os.environ.get("ANOMALY_THRESHOLD", "0.85"))
TRAINING_INTERVAL = int(os.environ.get("TRAINING_INTERVAL", "3600"))
MODEL_DIR = Path("/app/models")
RULES_DIR = Path("/app/rules")

# Logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("ai-anomaly-detector")

# GELF handler for forwarding anomalies back to Graylog
gelf_handler = graypy.GELFUDPHandler(GRAYLOG_GELF_HOST, GRAYLOG_GELF_PORT)
gelf_logger = logging.getLogger("anomaly-alerts")
gelf_logger.addHandler(gelf_handler)
gelf_logger.setLevel(logging.WARNING)


# =============================================================================
# OpenSearch Client
# =============================================================================
def get_os_client() -> OpenSearch:
    """Create authenticated OpenSearch client with TLS."""
    parsed = INDEXER_URL.replace("https://", "").replace("http://", "")
    host, port = parsed.split(":")
    return OpenSearch(
        hosts=[{"host": host, "port": int(port)}],
        http_auth=(INDEXER_USER, INDEXER_PASS),
        use_ssl=True,
        verify_certs=False,
        ssl_show_warn=False,
        timeout=30,
    )


# =============================================================================
# Feature Extraction
# =============================================================================
class FeatureExtractor:
    """Extract numerical feature vectors from SIEM events."""

    @staticmethod
    def auth_features(events: list[dict]) -> pd.DataFrame:
        """Extract authentication event features."""
        records = []
        for evt in events:
            rule = evt.get("_source", {}).get("rule", {})
            data = evt.get("_source", {}).get("data", {})
            agent = evt.get("_source", {}).get("agent", {})
            ts_str = evt.get("_source", {}).get("timestamp", "")

            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                hour = ts.hour + ts.minute / 60.0
            except (ValueError, AttributeError):
                hour = 12.0

            records.append({
                "hour_of_day": hour,
                "rule_level": int(rule.get("level", 0)),
                "agent_id_hash": int(hashlib.md5(
                    str(agent.get("id", "0")).encode()
                ).hexdigest()[:8], 16) % 10000,
                "is_failure": 1 if "failure" in str(rule.get("groups", [])) else 0,
                "day_of_week": ts.weekday() if ts_str else 3,
            })
        return pd.DataFrame(records) if records else pd.DataFrame()

    @staticmethod
    def network_features(events: list[dict]) -> pd.DataFrame:
        """Extract network connection features."""
        records = []
        for evt in events:
            data = evt.get("_source", {}).get("data", {})
            rule = evt.get("_source", {}).get("rule", {})
            ts_str = evt.get("_source", {}).get("timestamp", "")

            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                hour = ts.hour + ts.minute / 60.0
            except (ValueError, AttributeError):
                hour = 12.0

            srcport = int(data.get("srcport", 0) or 0)
            dstport = int(data.get("dstport", 0) or 0)

            records.append({
                "hour_of_day": hour,
                "src_port": srcport,
                "dst_port": dstport,
                "rule_level": int(rule.get("level", 0)),
                "is_high_port": 1 if dstport > 1024 else 0,
            })
        return pd.DataFrame(records) if records else pd.DataFrame()

    @staticmethod
    def ot_ics_features(events: list[dict]) -> pd.DataFrame:
        """Extract OT/ICS protocol features."""
        records = []
        for evt in events:
            data = evt.get("_source", {}).get("data", {})
            rule = evt.get("_source", {}).get("rule", {})
            ts_str = evt.get("_source", {}).get("timestamp", "")

            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                hour = ts.hour + ts.minute / 60.0
            except (ValueError, AttributeError):
                hour = 12.0

            fc = 0
            for key in ["modbus.function_code", "dnp3.function_code"]:
                try:
                    fc = int(data.get(key, 0) or 0)
                    if fc > 0:
                        break
                except (ValueError, TypeError):
                    pass

            records.append({
                "hour_of_day": hour,
                "function_code": fc,
                "rule_level": int(rule.get("level", 0)),
                "is_write": 1 if fc in [5, 6, 15, 16, 3, 4, 13] else 0,
                "day_of_week": ts.weekday() if ts_str else 3,
            })
        return pd.DataFrame(records) if records else pd.DataFrame()


# =============================================================================
# Anomaly Detection Engine
# =============================================================================
class AnomalyDetector:
    """Manages per-category Isolation Forest models."""

    def __init__(self):
        self.models: dict[str, IsolationForest] = {}
        self.scalers: dict[str, StandardScaler] = {}
        self.client = get_os_client()
        self.extractor = FeatureExtractor()
        self._load_models()

    def _model_path(self, category: str) -> Path:
        return MODEL_DIR / f"{category}_model.joblib"

    def _scaler_path(self, category: str) -> Path:
        return MODEL_DIR / f"{category}_scaler.joblib"

    def _load_models(self):
        """Load persisted models from disk."""
        for category in ["auth", "network", "ot_ics"]:
            mp = self._model_path(category)
            sp = self._scaler_path(category)
            if mp.exists() and sp.exists():
                self.models[category] = joblib.load(mp)
                self.scalers[category] = joblib.load(sp)
                logger.info(f"Loaded model: {category}")

    def _save_model(self, category: str):
        """Persist model and scaler to disk."""
        if category in self.models:
            joblib.dump(self.models[category], self._model_path(category))
            joblib.dump(self.scalers[category], self._scaler_path(category))
            logger.info(f"Saved model: {category}")

    def _query_events(self, query_body: dict, index: str = "wazuh-alerts-*") -> list:
        """Query OpenSearch for events."""
        try:
            response = self.client.search(index=index, body=query_body, size=5000)
            return response.get("hits", {}).get("hits", [])
        except Exception as e:
            logger.error(f"OpenSearch query failed: {e}")
            return []

    def train_auth_model(self):
        """Train authentication anomaly model on 24h of data."""
        logger.info("Training auth anomaly model...")
        query = {
            "query": {
                "bool": {
                    "must": [
                        {"range": {"timestamp": {"gte": "now-24h"}}},
                        {"terms": {"rule.groups": [
                            "authentication_success",
                            "authentication_failure",
                            "syslog", "sshd", "pam",
                        ]}},
                    ]
                }
            }
        }
        events = self._query_events(query)
        df = self.extractor.auth_features(events)
        if len(df) < 50:
            logger.warning(f"Insufficient auth data for training: {len(df)} events")
            return
        self._fit_model("auth", df)

    def train_network_model(self):
        """Train network behavior model."""
        logger.info("Training network anomaly model...")
        query = {
            "query": {
                "bool": {
                    "must": [
                        {"range": {"timestamp": {"gte": "now-24h"}}},
                        {"terms": {"rule.groups": [
                            "firewall", "ids", "network",
                            "sysmon_event3", "connection",
                        ]}},
                    ]
                }
            }
        }
        events = self._query_events(query)
        df = self.extractor.network_features(events)
        if len(df) < 50:
            logger.warning(f"Insufficient network data: {len(df)} events")
            return
        self._fit_model("network", df)

    def train_ot_model(self):
        """Train OT/ICS behavior model."""
        logger.info("Training OT/ICS anomaly model...")
        query = {
            "query": {
                "bool": {
                    "must": [
                        {"range": {"timestamp": {"gte": "now-24h"}}},
                        {"terms": {"rule.groups": [
                            "ot_ics", "modbus", "dnp3", "opcua",
                        ]}},
                    ]
                }
            }
        }
        events = self._query_events(query)
        df = self.extractor.ot_ics_features(events)
        if len(df) < 30:
            logger.warning(f"Insufficient OT/ICS data: {len(df)} events")
            return
        self._fit_model("ot_ics", df)

    def _fit_model(self, category: str, df: pd.DataFrame):
        """Fit Isolation Forest on feature DataFrame."""
        scaler = StandardScaler()
        X = scaler.fit_transform(df.values)

        model = IsolationForest(
            contamination=0.05,
            n_estimators=200,
            max_samples="auto",
            random_state=42,
            n_jobs=-1,
        )
        model.fit(X)

        self.models[category] = model
        self.scalers[category] = scaler
        self._save_model(category)
        logger.info(f"Model {category} trained on {len(df)} samples")

    def train_all(self):
        """Retrain all models."""
        self.train_auth_model()
        self.train_network_model()
        self.train_ot_model()
        logger.info("All models retrained successfully")

    def score_recent_events(self):
        """Score recent events (last 5 min) and flag anomalies."""
        logger.info("Scoring recent events...")

        categories = {
            "auth": {
                "groups": ["authentication_success", "authentication_failure",
                           "syslog", "sshd", "pam"],
                "extractor": self.extractor.auth_features,
                "anomaly_type": "auth_pattern",
            },
            "network": {
                "groups": ["firewall", "ids", "network",
                           "sysmon_event3", "connection"],
                "extractor": self.extractor.network_features,
                "anomaly_type": "network_behavior",
            },
            "ot_ics": {
                "groups": ["ot_ics", "modbus", "dnp3", "opcua"],
                "extractor": self.extractor.ot_ics_features,
                "anomaly_type": "ot_ics_command",
            },
        }

        for cat_name, cat_config in categories.items():
            if cat_name not in self.models:
                continue

            query = {
                "query": {
                    "bool": {
                        "must": [
                            {"range": {"timestamp": {"gte": "now-5m"}}},
                            {"terms": {"rule.groups": cat_config["groups"]}},
                        ]
                    }
                }
            }

            events = self._query_events(query)
            if not events:
                continue

            df = cat_config["extractor"](events)
            if df.empty:
                continue

            try:
                X = self.scalers[cat_name].transform(df.values)
                scores = self.models[cat_name].decision_function(X)
                predictions = self.models[cat_name].predict(X)

                for i, (score, pred) in enumerate(zip(scores, predictions)):
                    # Normalize score to 0-1 range (lower decision_function = more anomalous)
                    norm_score = max(0.0, min(1.0, 1.0 - (score + 0.5)))

                    if pred == -1 and norm_score >= ANOMALY_THRESHOLD:
                        event_source = events[i].get("_source", {})
                        self._emit_anomaly_alert(
                            event=event_source,
                            anomaly_type=cat_config["anomaly_type"],
                            anomaly_score=round(norm_score, 4),
                            category=cat_name,
                        )

            except Exception as e:
                logger.error(f"Scoring error for {cat_name}: {e}")

    def _emit_anomaly_alert(
        self,
        event: dict,
        anomaly_type: str,
        anomaly_score: float,
        category: str,
    ):
        """Send anomaly alert to Graylog via GELF."""
        alert = {
            "ai_anomaly_score": anomaly_score,
            "ai_anomaly_type": anomaly_type,
            "ai_anomaly_category": category,
            "ai_model_type": MODEL_TYPE,
            "ai_threshold": ANOMALY_THRESHOLD,
            "original_rule_id": event.get("rule", {}).get("id", ""),
            "original_rule_description": event.get("rule", {}).get(
                "description", ""
            ),
            "agent_name": event.get("agent", {}).get("name", "unknown"),
            "agent_id": event.get("agent", {}).get("id", ""),
            "source": "ai-anomaly-detector",
        }

        gelf_logger.warning(
            json.dumps(alert),
            extra={
                "ai_anomaly_score": anomaly_score,
                "ai_anomaly_type": anomaly_type,
                "ai_anomaly_category": category,
                "_facility": "ai-anomaly-detector",
            },
        )
        logger.info(
            f"ANOMALY DETECTED [{category}] score={anomaly_score} "
            f"type={anomaly_type} agent={alert['agent_name']}"
        )


# =============================================================================
# Main Loop
# =============================================================================
def main():
    logger.info("=" * 60)
    logger.info("AI Anomaly Detection Service Starting")
    logger.info(f"  Model Type:     {MODEL_TYPE}")
    logger.info(f"  Threshold:      {ANOMALY_THRESHOLD}")
    logger.info(f"  Train Interval: {TRAINING_INTERVAL}s")
    logger.info(f"  Indexer:        {INDEXER_URL}")
    logger.info(f"  GELF Target:    {GRAYLOG_GELF_HOST}:{GRAYLOG_GELF_PORT}")
    logger.info("=" * 60)

    detector = AnomalyDetector()

    # Initial training
    logger.info("Running initial model training...")
    detector.train_all()

    # Schedule periodic retraining
    train_minutes = TRAINING_INTERVAL // 60
    schedule.every(train_minutes).minutes.do(detector.train_all)

    # Score events every 5 minutes
    schedule.every(5).minutes.do(detector.score_recent_events)

    # Run scoring loop
    logger.info("Entering main scoring loop...")
    while True:
        schedule.run_pending()
        time.sleep(30)


if __name__ == "__main__":
    main()
