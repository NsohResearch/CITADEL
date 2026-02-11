#!/bin/bash
# =============================================================================
# Custom Entrypoint: Wazuh Manager + Fluent-Bit
# Starts Fluent-Bit as a background process, then launches Wazuh normally
# =============================================================================

# Start Fluent-Bit in background
/opt/fluent-bit/bin/fluent-bit -c /etc/fluent-bit/fluent-bit.conf &

# Execute the original Wazuh entrypoint
exec /init
