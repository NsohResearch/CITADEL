# CITADEL

**Critical Infrastructure Threat Analysis, Detection & Enrichment Layer**

> A full open-source SIEM stack with Zero Trust enforcement, AI-driven anomaly detection, and OT/ICS protocol defense.

**Author:** Dr. Jovita T. Nsoh, Ph.D.  
**Organization:** [Nsoh Research Labs](https://jovita.io)  
**Repository:** [NsohResearch/CITADEL](https://github.com/NsohResearch/CITADEL)  
**License:** GPL-3.0  
**Origin:** SOCFortress OSSIEM by Taylor Walton  

---

## What is CITADEL?

CITADEL (Critical Infrastructure Threat Analysis, Detection and Enrichment Layer) is a comprehensive, open-source Security Information and Event Management (SIEM) platform purpose-built for critical infrastructure defense. Designed and maintained by Nsoh Research Labs, CITADEL integrates twenty-plus security services into a unified, container-orchestrated architecture that spans ten functional layers, from endpoint telemetry collection through AI-driven anomaly detection, Zero Trust access enforcement, and automated incident response.
The platform addresses a fundamental gap in modern security operations: most open-source SIEM deployments are designed for enterprise IT environments and lack native support for Operational Technology (OT) and Industrial Control System (ICS) protocols. CITADEL closes this gap by incorporating protocol-aware log collectors for Modbus TCP, DNP3, and OPC-UA alongside a machine-learning-based anomaly detection engine that builds behavioral baselines for authentication patterns, network traffic, and industrial control commands.
CITADEL deploys as a single Docker Compose stack requiring no commercial licenses. Every service communicates over TLS-encrypted channels with mutual certificate authentication available at the gateway layer. Role-based access control operates independently at each tier, from the OpenSearch indexer through the visualization dashboards and SOAR orchestration layer, enforcing the principle of least privilege throughout the detection and response pipeline.

The stack deploys as a single `docker-compose.yml` with 20+ integrated services across 10 architectural layers.

---

## Architecture

![CITADEL Architecture](docs/CITADEL-Architecture.svg)

---

## Component Map

| # | Component | Version / Type | Description |
|-----|---------------------|-----------------|-------------|
| 1 | Wazuh-Indexer | Wazuh-Indexer 4.9.2 | mTLS, hardened OpenSearch |
| 2 | Graylog | Graylog 6.1 | OT/ICS pipeline rules |
| 3 | Wazuh Manager | Custom image + Fluent-Bit | AI anomaly rules, OT decoders |
| 4 | Wazuh Agents | Standard agents | OT/ICS endpoint support |
| 5 | Graylog Pipelines | Enhanced pipelines | Field normalization + OT fields |
| 6 | Grafana | Grafana 11.3 | OT/ICS + AI anomaly dashboards |
| 7 | Firewall Logs | Suricata + Syslog | Modbus/DNP3/OPC-UA ingestion |
| 8 | GreyNoise | GreyNoise + MISP API | Automated IoC enrichment |
| 9 | Log Normalization | ECS-style + OT fields | Industrial protocol fields |
| 10 | MISP | MISP (latest) | Automated threat sharing |
| 11 | MISP Automation | Graylog→MISP pipeline | Hash, IP, domain enrichment |
| 12 | SIGMA/Praeco | ElastAlert2 + Praeco | Pre-built SIGMA rules |
| 13| *New* | **AI Anomaly Detector** | Isolation Forest (auth, net, OT) |
| 14| *New* | **OT/ICS Collector** | Modbus, DNP3, OPC-UA parsing |
| 15 | *New* | **Zero Trust Gateway** | Nginx mTLS, RBAC, rate limits |
| 16 | *New* | **Suricata IDS** | Industrial protocol detection |
| 17| Shuffle | Shuffle SOAR | Automated playbook response |
| 18| CoPilot | SOCFortress CoPilot | Unified stack management |

---

## Prerequisites

- **OS:** Ubuntu 22.04+ / Debian 12+
- **RAM:** 16GB minimum (24GB+ recommended)
- **CPU:** 4+ cores
- **Disk:** 100GB+ SSD
- **Docker:** 24.0+ with Compose V2
- **OpenSSL:** For TLS certificate generation

---

## Deployment

```bash
cd /opt
git clone https://github.com/NsohResearch/CITADEL.git citadel && cd citadel

# Full automated deployment (all 5 phases)
sudo bash scripts/deploy.sh full

# Individual phases:
sudo bash scripts/deploy.sh preflight   # Check prerequisites
sudo bash scripts/deploy.sh certs       # Generate TLS certificates
sudo bash scripts/deploy.sh build       # Build custom Docker images
sudo bash scripts/deploy.sh deploy      # Start all services
sudo bash scripts/deploy.sh post        # Post-deployment config
sudo bash scripts/deploy.sh info        # Print access endpoints
sudo bash scripts/deploy.sh down        # Stop everything
```

---

## Service Endpoints

| Service | URL | Default Credentials |
|---------|-----|-------------------|
| Grafana | `http://localhost:3000` | admin / GrafanaAdm1n!ChangeMe |
| Graylog | `http://localhost:9000` | admin / admin |
| Wazuh Dashboard | `https://localhost:5601` | admin / SecretPassword!ChangeMeNow1 |
| MISP | `https://localhost:8443` | admin@jovita.io / MISPAdmin!ChangeMe123 |
| Velociraptor | `https://localhost:8001` | (generated on first run) |
| CoPilot | `https://localhost:5000` | (check docker logs) |
| Shuffle | `https://localhost:3443` | (set on first access) |
| Praeco | `http://localhost:3030` | — |
| Uptime Kuma | `http://localhost:3001` | (set on first access) |
| Wazuh API | `https://localhost:55000` | wazuh-wui / MyS3cr37Pa55w0rd! |
| OT Syslog | `localhost:1514` | — |
| OPC-UA | `localhost:4840` | — |
| Modbus TCP | `localhost:502` | — |

---

## Zero Trust Enhancements

**mTLS:** All inter-service communication uses TLS. Client certificate verification is pre-configured — uncomment in `nginx-proxy/nginx.conf` to enforce.

**RBAC:** Role mappings across Wazuh Indexer (OpenSearch Security), Graylog (built-in roles), Grafana (org-based multi-tenancy), and CoPilot (customer-scoped provisioning).

**Security Headers:** HSTS, CSP, X-Frame-Options, X-Content-Type-Options, and rate limiting enforced at the gateway.

---

## AI Anomaly Detection

Three Isolation Forest models retrain hourly on rolling 24-hour windows:

1. **Authentication Pattern Detector** — Login time distribution, failure velocity, agent clustering
2. **Network Behavior Baseline** — Port distribution, connection patterns, traffic volume
3. **OT/ICS Command Anomaly** — Function code frequency, off-hours activity, write-command density

Alerts feed back to Graylog via GELF and trigger Wazuh rules 100050–100052.

---

## OT/ICS Integration

**Protocols:** Modbus TCP (port 502), DNP3 (port 20000), OPC-UA (port 4840)

**Detection:** Wazuh rules 100100–100130, Suricata IDS with native Modbus/DNP3 parsing, custom syslog decoders, off-hours correlation.

---

## Post-Deployment Checklist

1. [ ] Change all default passwords in `.env`
2. [ ] Import Wazuh root CA into Graylog keystore
3. [ ] Create Graylog inputs (Syslog, GELF, Beats)
4. [ ] Configure Graylog pipeline rules for normalization
5. [ ] Deploy Wazuh agents to endpoints
6. [ ] Configure MISP feeds (Abuse.ch, AlienVault OTX)
7. [ ] Create Grafana dashboards
8. [ ] Configure Shuffle SOAR workflows
9. [ ] Set up Velociraptor client deployment
10. [ ] Configure CoPilot connectors
11. [ ] Enable mTLS for full Zero Trust enforcement
12. [ ] Test OT/ICS ingestion with simulated traffic

---

## Project Structure

**Critical Infrastructure Threat Analysis, Detection & Enrichment Layer**  
Nsoh Research Labs · jovita.io · github.com/NsohResearch/CITADEL

```
citadel/
│
├── .env                                        # Global configuration
│                                               #   Passwords, ports, domains, thresholds
│                                               #   AI_ANOMALY_THRESHOLD, feature flags
│
├── .gitignore                                  # Excludes certs, models, caches
├── LICENSE                                     # GPL-3.0 — Nsoh Research Labs
├── README.md                                   # Full project documentation
├── docker-compose.yml                          # 20+ services across 10 layers
│
│
│   ╔══════════════════════════════════════╗
│   ║           DOCUMENTATION              ║
│   ╚══════════════════════════════════════╝
│
├── docs/
│   ├── CITADEL-Architecture.svg                # 10-layer architecture diagram (SVG)
│   └── CITADEL-Description.docx                # Comprehensive layer descriptions
│
│
│   ╔══════════════════════════════════════╗
│   ║        DEPLOYMENT AUTOMATION         ║
│   ╚══════════════════════════════════════╝
│
├── scripts/
│   └── deploy.sh                               # 5-phase deployment script
│                                               #   Phase 0: Pre-flight (Docker, RAM, sysctl)
│                                               #   Phase 1: TLS cert generation (Root CA)
│                                               #   Phase 2: Build custom Docker images
│                                               #   Phase 3: Staged service startup
│                                               #   Phase 4: Post-deploy configuration
│                                               #   Phase 5: Print access info
│
│
│   ╔══════════════════════════════════════╗
│   ║  LAYER 0 — ZERO TRUST GATEWAY       ║
│   ╚══════════════════════════════════════╝
│
├── nginx-proxy/
│   ├── nginx.conf                              # Reverse proxy configuration
│   │                                           #   mTLS (client cert auth, opt-in)
│   │                                           #   Rate limiting: API 30r/s, Login 5r/m
│   │                                           #   Security headers: HSTS, CSP, X-Frame
│   │                                           #   Upstreams: Grafana, Graylog, Wazuh Dashboard
│   ├── certs/                                  # (generated by deploy.sh)
│   ├── conf.d/                                 # Additional Nginx includes
│   └── htpasswd/                               # Basic auth files (optional)
│
│
│   ╔══════════════════════════════════════╗
│   ║  LAYER 1 — BACKEND STORAGE          ║
│   ╚══════════════════════════════════════╝
│
├── wazuh/config/wazuh_indexer/
│   ├── opensearch.yml                          # OpenSearch 4.9.2 configuration
│   │                                           #   TLS: node-to-node + HTTP
│   │                                           #   Security plugin enabled
│   │                                           #   Single-node cluster (lab mode)
│   └── internal_users.yml                      # RBAC user definitions
│                                               #   admin, kibanaro, readall, snapshotrestore
│
│   # MongoDB configured in docker-compose.yml
│   #   Graylog config store · Named volume
│
│
│   ╔══════════════════════════════════════╗
│   ║  LAYER 2 — LOG INGESTION            ║
│   ╚══════════════════════════════════════╝
│
├── graylog/
│   ├── pipelines/                              # Graylog pipeline rule definitions
│   ├── lookup-tables/                          # Data adapter configs (GreyNoise, MISP)
│   ├── content-packs/                          # Importable Graylog content packs
│   └── root-ca.pem                             # (generated by deploy.sh for TLS trust)
│
│   # Graylog 6.1 configured in docker-compose.yml
│   #   Inputs: Syslog TCP/UDP, GELF, Beats
│   #   Pipeline: ECS normalization, OT field extraction, enrichment
│   #   Port: 9000
│
│
│   ╔══════════════════════════════════════╗
│   ║  LAYER 3 — ANALYSIS & DETECTION     ║
│   ╚══════════════════════════════════════╝
│
├── wazuh/custom-wazuh-manager/
│   ├── Dockerfile                              # Custom Wazuh Manager image
│   │                                           #   Base: wazuh/wazuh-manager:4.9.2
│   │                                           #   Adds: Fluent-Bit (alerts → Graylog GELF)
│   │                                           #   Adds: OT/ICS decoders and rules
│   ├── entrypoint.sh                           # Starts Wazuh Manager + Fluent-Bit
│   ├── fluent-bit.conf                         # Tails alerts.json → GELF output
│   └── parsers.conf                            # Fluent-Bit JSON parser
│
├── wazuh/config/wazuh_manager/
│   ├── ossec.conf                              # Wazuh Manager main configuration
│   │                                           #   Remote syslog: UDP/1514 (OT/ICS)
│   │                                           #   FIM: /etc, /usr/bin, /boot
│   │                                           #   Vulnerability detection: NVD, Canonical
│   │                                           #   Indexer connection: TLS on :9200
│   ├── local_rules.xml                         # 30+ custom detection rules
│   │                                           #   Zero Trust:  100001–100021
│   │                                           #     SSH brute force, off-hours login
│   │                                           #     Privilege escalation, direct root
│   │                                           #     FIM: passwd, shadow, sudoers
│   │                                           #   AI Integration: 100050–100052
│   │                                           #     High anomaly score, auth pattern
│   │                                           #     Data exfiltration indicator
│   │                                           #   OT/ICS: 100100–100130
│   │                                           #     Modbus write, diagnostic, flooding
│   │                                           #     DNP3 write, restart
│   │                                           #     OPC-UA write, errors
│   │                                           #     Off-hours industrial activity
│   └── local_decoder.xml                       # Custom decoders for AI/OT events
│
├── praeco/
│   ├── elastalert2/
│   │   ├── config.yaml                         # ElastAlert2 → Wazuh Indexer connection
│   │   └── rules/
│   │       ├── sigma_schtask_create.yaml       # SIGMA: Scheduled task creation
│   │       └── sigma_powershell_bypass.yaml    # SIGMA: PowerShell exec policy bypass
│   └── praeco/
│       └── praeco.config.json                  # Praeco UI configuration (:3030)
│
│
│   ╔══════════════════════════════════════╗
│   ║  LAYER 4 — ENDPOINT TELEMETRY       ║
│   ╚══════════════════════════════════════╝
│
│   # Wazuh Agents — deployed on monitored endpoints
│   #   Registration: :1516 (pre-shared key)
│   #   Telemetry: logs, FIM, SCA, software inventory
│   #   Config pushed via agent.conf from Manager
│
│   # Velociraptor — configured in docker-compose.yml
│   #   Server: :8001 (TLS, auto-generated creds)
│   #   Forensics: VQL queries, artifact collection
│   #   Out-of-band investigation channel
│
│
│   ╔══════════════════════════════════════╗
│   ║  LAYER 5 — THREAT INTELLIGENCE      ║
│   ╚══════════════════════════════════════╝
│
│   # MISP — configured in docker-compose.yml
│   #   Port: :8443 (TLS)
│   #   Feeds: Abuse.ch, AlienVault OTX
│   #   Integration: Graylog pipeline enrichment
│
│   # GreyNoise — Graylog data adapter
│   #   IP reputation / internet noise classification
│   #   Enriches events during pipeline processing
│
│
│   ╔══════════════════════════════════════╗
│   ║  LAYER 6 — VISUALIZATION            ║
│   ╚══════════════════════════════════════╝
│
├── grafana/
│   └── provisioning/
│       ├── datasources/
│       │   └── datasources.yml                 # Pre-configured data sources
│       │                                       #   Wazuh Indexer (OpenSearch) :9200
│       │                                       #   InfluxDB :8086
│       └── dashboards/
│           └── dashboards.yml                  # Dashboard provisioning config
│
├── wazuh/config/wazuh_dashboard/
│   ├── opensearch_dashboards.yml               # Dashboard server configuration
│   └── wazuh.yml                               # Wazuh app plugin settings
│
│   # Grafana 11.3 — :3000
│   #   Multi-tenant (org-based), alert rules
│   # Wazuh Dashboard — :5601 (TLS)
│   #   Agent mgmt, FIM, vuln inventory, SCA
│   # Praeco — :3030
│   #   ElastAlert2 visual rule builder
│
│
│   ╔══════════════════════════════════════╗
│   ║  LAYER 7 — SOAR & MANAGEMENT        ║
│   ╚══════════════════════════════════════╝
│
│   # Shuffle SOAR — :3443 (TLS)
│   #   Visual playbook builder
│   #   Alert-triggered automated response
│   #   Integrates: MISP, GreyNoise, Velociraptor
│
│   # CoPilot — :5000 (TLS)
│   #   Unified stack management console
│   #   Multi-tenant provisioning
│   #   Connectors: Wazuh, Graylog, Grafana
│
│   # Velociraptor Server — :8001 (TLS)
│   #   Client management, VQL distribution
│   #   Forensic artifact collection
│
│
│   ╔══════════════════════════════════════╗
│   ║  LAYER 8 — INFRASTRUCTURE MONITORING ║
│   ╚══════════════════════════════════════╝
│
├── monitoring/
│   └── telegraf/
│       └── telegraf.conf                       # Metrics collection agent
│                                               #   Docker: per-container CPU/mem/net/disk
│                                               #   Host: load, filesystem, interfaces
│                                               #   Services: HTTP probes (Wazuh, Graylog, Grafana)
│                                               #   Output → InfluxDB
│
│   # InfluxDB — time-series metrics store
│   # Uptime Kuma — :3001, service availability
│   # Docker Network: siem_net (172.25.0.0/16)
│   #   Named volumes, health checks
│
│
│   ╔══════════════════════════════════════╗
│   ║  LAYER 9 — AI ANOMALY DETECTION     ║
│   ╚══════════════════════════════════════╝
│
├── ai-anomaly/
│   ├── Dockerfile                              # Python 3.11 + scikit-learn + opensearch-py
│   ├── anomaly_detector.py                     # AI anomaly detection engine
│   │                                           #   Model 1: Authentication Patterns
│   │                                           #     Features: hour, rule_level, agent_hash,
│   │                                           #              is_failure, day_of_week
│   │                                           #   Model 2: Network Behavior
│   │                                           #     Features: hour, src_port, dst_port,
│   │                                           #              rule_level, is_high_port
│   │                                           #   Model 3: OT/ICS Commands
│   │                                           #     Features: hour, function_code, rule_level,
│   │                                           #              is_write, day_of_week
│   │                                           #   Isolation Forest: n_estimators=200,
│   │                                           #     contamination=0.05, threshold=0.85
│   │                                           #   Training: every 60min on 24h rolling window
│   │                                           #   Scoring: every 5min on last 5min of events
│   │                                           #   Output: GELF → Graylog → rules 100050–100052
│   ├── requirements.txt                        # scikit-learn, opensearch-py, numpy, graypy
│   ├── models/                                 # Serialized model files (.joblib)
│   └── rules/                                  # Anomaly rule definitions
│
│
│   ╔══════════════════════════════════════╗
│   ║  LAYER 10 — OT/ICS INGESTION        ║
│   ╚══════════════════════════════════════╝
│
├── ot-ics/
│   ├── Dockerfile                              # Python 3.11 + pymodbus + asyncua
│   ├── ot_collector.py                         # OT/ICS protocol log collector
│   │                                           #   Syslog listener: UDP/1514
│   │                                           #   Modbus TCP (:502)
│   │                                           #     FC 1–43, write detection (5,6,15,16)
│   │                                           #     Diagnostic (FC 8), identification (FC 17)
│   │                                           #   DNP3 (:20000)
│   │                                           #     FC 0–130, write/operate (2–5)
│   │                                           #     Cold/warm restart (13–14)
│   │                                           #     File transfer (15–16, 18, 20)
│   │                                           #   OPC-UA (:4840)
│   │                                           #     Service: Read/Write/Call/Browse
│   │                                           #     Status codes: Good/Bad/Uncertain
│   │                                           #   Output: GELF → Graylog
│   ├── requirements.txt                        # pymodbus, asyncua, graypy
│   ├── decoders/
│   │   └── ot_decoders.xml                     # Wazuh OT protocol decoders
│   │                                           #   Generic ICS syslog (PLC/RTU/HMI/SCADA)
│   │                                           #   Modbus: src/dst IP, unit_id, FC, register
│   │                                           #   DNP3: FC, IIN, object_type, group/variation
│   │                                           #   OPC-UA: service, node_id, status_code
│   ├── parsers/                                # Protocol parser modules
│   ├── rules/                                  # OT-specific detection rules
│   └── suricata/
│       ├── suricata.yaml                       # Suricata IDS configuration
│       │                                       #   Modbus app-layer parsing enabled
│       │                                       #   DNP3 app-layer parsing enabled
│       │                                       #   eve.json output → Wazuh Manager
│       └── ot-rules/                           # Custom Suricata IDS rules
│
│
│   ╔══════════════════════════════════════╗
│   ║         SERVICE ENDPOINTS            ║
│   ╚══════════════════════════════════════╝
│
│   Service              Port    Protocol    Default Credentials
│   ─────────────────    ─────   ────────    ─────────────────────────
│   Grafana              3000    HTTP        admin / GrafanaAdm1n!ChangeMe
│   Graylog              9000    HTTP        admin / admin
│   Wazuh Dashboard      5601    HTTPS       admin / SecretPassword!ChangeMeNow1
│   MISP                 8443    HTTPS       admin@jovita.io / MISPAdmin!ChangeMe123
│   Velociraptor         8001    HTTPS       (generated on first run)
│   CoPilot              5000    HTTPS       (check docker logs)
│   Shuffle SOAR         3443    HTTPS       (set on first access)
│   Praeco               3030    HTTP        —
│   Uptime Kuma          3001    HTTP        (set on first access)
│   Wazuh API            55000   HTTPS       wazuh-wui / MyS3cr37Pa55w0rd!
│   Nginx Gateway        443     HTTPS       (proxies all above)
│   Wazuh Agent Reg.     1516    TCP         —
│   OT Syslog            1514    UDP         —
│   Modbus Collector     502     TCP         —
│   OPC-UA Collector     4840    TCP         —
│   DNP3 Collector       20000   TCP         —
```

---

## Citation

```
Nsoh, J.T. (2026). CITADEL: Critical Infrastructure Threat Analysis,
Detection and Enrichment Layer. Nsoh Research Labs.
University of Houston, Cullen College of Engineering.
https://github.com/NsohResearch/CITADEL
```

---

## Credits

- [SOCFortress](https://github.com/socfortress) & [Taylor Walton](https://www.youtube.com/@taylorwalton_socfortress) — original OSSIEM stack
- [Wazuh](https://github.com/wazuh) — core HIDS platform
- [dLoProdz](https://github.com/dLoProdz/OSSIEM) — Docker composition groundwork
