#!/usr/bin/env bash
# =============================================================================
# CITADEL - Deployment Script
# =============================================================================
# Automates: prerequisite checks, TLS cert generation, image builds,
#            stack deployment, post-deployment configuration
#
# Author: Dr. Jovita T. Nsoh, Ph.D.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log() { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
error() { echo -e "${RED}[✗]${NC} $1" >&2; }
header() { echo -e "\n${CYAN}═══════════════════════════════════════════════════════════${NC}"; echo -e "${CYAN}  $1${NC}"; echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}\n"; }

# =============================================================================
# Phase 0: Pre-Flight Checks
# =============================================================================
preflight() {
    header "Phase 0: Pre-Flight Checks"

    # Docker
    if ! command -v docker &>/dev/null; then
        error "Docker not found. Install: https://docs.docker.com/engine/install/"
        exit 1
    fi
    log "Docker: $(docker --version)"

    # Docker Compose
    if ! docker compose version &>/dev/null; then
        error "Docker Compose V2 not found."
        exit 1
    fi
    log "Docker Compose: $(docker compose version --short)"

    # Git
    if ! command -v git &>/dev/null; then
        warn "Git not found (optional, needed for Wazuh rules)"
    else
        log "Git: $(git --version)"
    fi

    # System resources
    TOTAL_MEM_KB=$(grep MemTotal /proc/meminfo | awk '{print $2}')
    TOTAL_MEM_GB=$((TOTAL_MEM_KB / 1024 / 1024))
    if [ "$TOTAL_MEM_GB" -lt 12 ]; then
        warn "System has ${TOTAL_MEM_GB}GB RAM. Recommended: 16GB+ for full stack."
        warn "Consider reducing services or JVM heap sizes."
    else
        log "System RAM: ${TOTAL_MEM_GB}GB (OK)"
    fi

    # vm.max_map_count (required for OpenSearch)
    CURRENT_MAP_COUNT=$(sysctl -n vm.max_map_count 2>/dev/null || echo "0")
    if [ "$CURRENT_MAP_COUNT" -lt 262144 ]; then
        warn "vm.max_map_count=$CURRENT_MAP_COUNT (needs 262144)"
        log "Setting vm.max_map_count=262144..."
        sudo sysctl -w vm.max_map_count=262144
        echo "vm.max_map_count=262144" | sudo tee -a /etc/sysctl.conf
    else
        log "vm.max_map_count=$CURRENT_MAP_COUNT (OK)"
    fi

    log "Pre-flight checks passed."
}

# =============================================================================
# Phase 1: Generate TLS Certificates
# =============================================================================
generate_certs() {
    header "Phase 1: TLS Certificate Generation"

    CERT_DIR="$SCRIPT_DIR/wazuh/config/wazuh_indexer_ssl_certs"
    NGINX_CERT_DIR="$SCRIPT_DIR/nginx-proxy/certs"
    mkdir -p "$CERT_DIR" "$NGINX_CERT_DIR"

    if [ -f "$CERT_DIR/root-ca.pem" ]; then
        log "Certificates already exist. Skipping generation."
        log "To regenerate, delete: $CERT_DIR/root-ca.pem"
        return
    fi

    log "Generating Root CA..."
    openssl genrsa -out "$CERT_DIR/root-ca-key.pem" 4096
    openssl req -new -x509 -sha256 -key "$CERT_DIR/root-ca-key.pem" \
        -subj "/C=US/ST=TX/L=Houston/O=Nsoh Research Labs/OU=Security/CN=CITADEL-Root-CA" \
        -out "$CERT_DIR/root-ca.pem" -days 3650

    # Generate certs for each service
    for SVC in "wazuh.indexer" "wazuh.manager" "wazuh.dashboard" "admin"; do
        log "Generating cert for: $SVC"
        openssl genrsa -out "$CERT_DIR/${SVC}-key.pem" 2048
        openssl req -new -key "$CERT_DIR/${SVC}-key.pem" \
            -subj "/C=US/ST=TX/L=Houston/O=Nsoh Research Labs/OU=CITADEL/CN=${SVC}" \
            -out "$CERT_DIR/${SVC}.csr"

        cat > "$CERT_DIR/${SVC}.ext" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
subjectAltName = @alt_names
[alt_names]
DNS.1 = ${SVC}
DNS.2 = localhost
IP.1 = 127.0.0.1
EOF
        openssl x509 -req -in "$CERT_DIR/${SVC}.csr" \
            -CA "$CERT_DIR/root-ca.pem" -CAkey "$CERT_DIR/root-ca-key.pem" \
            -CAcreateserial -out "$CERT_DIR/${SVC}.pem" \
            -days 365 -sha256 -extfile "$CERT_DIR/${SVC}.ext"
        rm -f "$CERT_DIR/${SVC}.csr" "$CERT_DIR/${SVC}.ext"
    done

    # Copy root CA for Graylog
    cp "$CERT_DIR/root-ca.pem" "$SCRIPT_DIR/graylog/root-ca.pem"

    # Generate Nginx proxy certs
    log "Generating Nginx proxy TLS cert..."
    openssl genrsa -out "$NGINX_CERT_DIR/server-key.pem" 2048
    openssl req -new -key "$NGINX_CERT_DIR/server-key.pem" \
        -subj "/C=US/ST=TX/L=Houston/O=Nsoh Research Labs/CN=jovita.io" \
        -out "$NGINX_CERT_DIR/server.csr"
    openssl x509 -req -in "$NGINX_CERT_DIR/server.csr" \
        -CA "$CERT_DIR/root-ca.pem" -CAkey "$CERT_DIR/root-ca-key.pem" \
        -CAcreateserial -out "$NGINX_CERT_DIR/server.pem" -days 365 -sha256
    cp "$CERT_DIR/root-ca.pem" "$NGINX_CERT_DIR/ca.pem"
    rm -f "$NGINX_CERT_DIR/server.csr"

    log "All certificates generated successfully."
}

# =============================================================================
# Phase 2: Build Custom Images
# =============================================================================
build_images() {
    header "Phase 2: Building Custom Docker Images"

    log "Building custom Wazuh Manager image..."
    docker build -t citadel/wazuh-manager:4.9.2-custom \
        "$SCRIPT_DIR/wazuh/custom-wazuh-manager/" || {
        warn "Wazuh Manager build failed. Will use default image."
    }

    log "Building AI Anomaly Detector image..."
    docker build -t citadel/ai-anomaly-detector:1.0.0 \
        "$SCRIPT_DIR/ai-anomaly/" || {
        warn "AI Anomaly build failed. Service will be unavailable."
    }

    log "Building OT/ICS Log Collector image..."
    docker build -t citadel/ot-log-collector:1.0.0 \
        "$SCRIPT_DIR/ot-ics/" || {
        warn "OT/ICS collector build failed. Service will be unavailable."
    }

    log "All custom images built."
}

# =============================================================================
# Phase 3: Deploy Stack
# =============================================================================
deploy_stack() {
    header "Phase 3: Deploying CITADEL Stack"

    log "Starting core infrastructure (storage + ingestion)..."
    docker compose up -d wazuh.indexer mongodb
    log "Waiting for Wazuh Indexer to become healthy..."
    sleep 30

    log "Starting Graylog..."
    docker compose up -d graylog
    sleep 20

    log "Starting analysis and detection layer..."
    docker compose up -d wazuh.manager wazuh.dashboard elastalert2 praeco

    log "Starting visualization..."
    docker compose up -d grafana

    log "Starting threat intel..."
    docker compose up -d misp

    log "Starting forensics and IR..."
    docker compose up -d velociraptor

    log "Starting SOAR and management..."
    docker compose up -d shuffle-database shuffle-backend shuffle-frontend shuffle-orborus
    docker compose up -d copilot-backend copilot-frontend

    log "Starting infrastructure monitoring..."
    docker compose up -d influxdb telegraf uptime-kuma

    log "Starting AI and OT/ICS layers..."
    docker compose up -d ai-anomaly-detector ot-log-collector

    log "Starting Zero Trust gateway..."
    docker compose up -d nginx-proxy

    log "All services deployed."
}

# =============================================================================
# Phase 4: Post-Deployment Configuration
# =============================================================================
post_deploy() {
    header "Phase 4: Post-Deployment Configuration"

    log "Waiting for services to stabilize (60s)..."
    sleep 60

    # Import Wazuh custom rules
    log "Installing SOCFortress custom Wazuh rules..."
    docker exec -it wazuh.manager bash -c \
        'dnf install -y git 2>/dev/null; curl -so ~/wazuh_socfortress_rules.sh https://raw.githubusercontent.com/socfortress/OSSIEM/main/wazuh_socfortress_rules.sh && bash ~/wazuh_socfortress_rules.sh' 2>/dev/null || {
        warn "Failed to install SOCFortress rules. Install manually."
    }

    # Import Wazuh root CA into Graylog Java Keystore
    log "Importing Wazuh CA into Graylog keystore..."
    docker exec graylog bash -c '
        cp /opt/java/openjdk/lib/security/cacerts /usr/share/graylog/data/config/cacerts 2>/dev/null
        cd /usr/share/graylog/data/config/
        keytool -importcert -keystore cacerts -storepass changeit \
            -alias wazuh_root_ca -file root-ca.pem -noprompt 2>/dev/null
    ' || {
        warn "Graylog CA import needs manual completion."
    }

    # Retrieve CoPilot admin password
    log "Retrieving CoPilot admin password..."
    COPILOT_PASS=$(docker logs "$(docker ps --filter ancestor=ghcr.io/socfortress/copilot-backend:latest --format '{{.ID}}' 2>/dev/null)" 2>&1 | grep "Admin user password" || echo "Check logs manually")
    echo -e "${GREEN}CoPilot Admin Password:${NC} $COPILOT_PASS"

    log "Post-deployment configuration complete."
}

# =============================================================================
# Phase 5: Print Access Information
# =============================================================================
print_access_info() {
    header "Deployment Complete — Access Information"

    echo -e "
${CYAN}┌─────────────────────────────────────────────────────────┐${NC}
${CYAN}│          CITADEL — Service Endpoints            │${NC}
${CYAN}├─────────────────────────────────────────────────────────┤${NC}
${CYAN}│${NC}  Grafana              ${GREEN}http://localhost:3000${NC}             ${CYAN}│${NC}
${CYAN}│${NC}  Graylog              ${GREEN}http://localhost:9000${NC}             ${CYAN}│${NC}
${CYAN}│${NC}  Wazuh Dashboard      ${GREEN}https://localhost:5601${NC}            ${CYAN}│${NC}
${CYAN}│${NC}  MISP                 ${GREEN}https://localhost:8443${NC}            ${CYAN}│${NC}
${CYAN}│${NC}  Velociraptor GUI     ${GREEN}https://localhost:8001${NC}            ${CYAN}│${NC}
${CYAN}│${NC}  CoPilot              ${GREEN}https://localhost:5000${NC}            ${CYAN}│${NC}
${CYAN}│${NC}  Shuffle (SOAR)       ${GREEN}https://localhost:3443${NC}            ${CYAN}│${NC}
${CYAN}│${NC}  Praeco (SIGMA Rules) ${GREEN}http://localhost:3030${NC}             ${CYAN}│${NC}
${CYAN}│${NC}  Uptime Kuma          ${GREEN}http://localhost:3001${NC}             ${CYAN}│${NC}
${CYAN}│${NC}  Nginx Gateway        ${GREEN}https://localhost:443${NC}             ${CYAN}│${NC}
${CYAN}├─────────────────────────────────────────────────────────┤${NC}
${CYAN}│${NC}  Wazuh API            ${GREEN}https://localhost:55000${NC}           ${CYAN}│${NC}
${CYAN}│${NC}  Wazuh Registration   ${GREEN}localhost:1516${NC}                    ${CYAN}│${NC}
${CYAN}│${NC}  Syslog (OT/ICS)      ${GREEN}localhost:1514${NC}                   ${CYAN}│${NC}
${CYAN}│${NC}  OPC-UA Collector     ${GREEN}localhost:4840${NC}                    ${CYAN}│${NC}
${CYAN}│${NC}  Modbus Collector     ${GREEN}localhost:502${NC}                     ${CYAN}│${NC}
${CYAN}└─────────────────────────────────────────────────────────┘${NC}

${YELLOW}Default Credentials (CHANGE IMMEDIATELY):${NC}
  Grafana:         admin / GrafanaAdm1n!ChangeMe
  Graylog:         admin / admin
  Wazuh Dashboard: admin / SecretPassword!ChangeMeNow1
  Wazuh API:       wazuh-wui / MyS3cr37Pa55w0rd!
  MISP:            admin@jovita.io / MISPAdmin!ChangeMe123

${RED}SECURITY NOTICE:${NC}
  1. Change ALL default passwords immediately
  2. Enable mTLS in nginx-proxy/nginx.conf for Zero Trust
  3. Restrict network access to management ports
  4. Review and customize Wazuh rules for your environment
  5. Configure MISP feeds and threat intel sources
  6. Set up Graylog pipeline rules for log normalization
"
}

# =============================================================================
# Main Execution
# =============================================================================
main() {
    header "CITADEL — Full Stack SIEM Deployment"
    echo "Author: Dr. Jovita T. Nsoh, Ph.D. — Nsoh Research Labs (jovita.io)"
    echo "Repo:   https://github.com/NsohResearch/CITADEL"
    echo "Stack:  SOCFortress OSSIEM + Zero Trust + AI + OT/ICS"
    echo "Web:    https://jovita.io"
    echo ""

    case "${1:-full}" in
        preflight)  preflight ;;
        certs)      generate_certs ;;
        build)      build_images ;;
        deploy)     deploy_stack ;;
        post)       post_deploy ;;
        info)       print_access_info ;;
        full)
            preflight
            generate_certs
            build_images
            deploy_stack
            post_deploy
            print_access_info
            ;;
        down)
            header "Stopping CITADEL Stack"
            docker compose down
            log "All services stopped."
            ;;
        *)
            echo "Usage: $0 {full|preflight|certs|build|deploy|post|info|down}"
            exit 1
            ;;
    esac
}

main "$@"
