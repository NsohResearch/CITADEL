# =============================================================================
# Custom Wazuh Manager Image
# Adds: Fluent-Bit (log forwarding to Graylog), custom decoders, OT/ICS rules
# =============================================================================
FROM wazuh/wazuh-manager:4.9.2

# Install Fluent-Bit for forwarding alerts.json to Graylog
RUN rpm --import https://packages.fluentbit.io/fluentbit.key && \
    cat > /etc/yum.repos.d/fluent-bit.repo <<EOF
[fluent-bit]
name=Fluent Bit
baseurl=https://packages.fluentbit.io/centos/9/
gpgcheck=1
gpgkey=https://packages.fluentbit.io/fluentbit.key
enabled=1
EOF
RUN dnf install -y fluent-bit git && dnf clean all

# Fluent-Bit configuration: tail alerts.json → forward to Graylog GELF
COPY fluent-bit.conf /etc/fluent-bit/fluent-bit.conf
COPY parsers.conf /etc/fluent-bit/parsers.conf

# Start Fluent-Bit alongside Wazuh Manager
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
