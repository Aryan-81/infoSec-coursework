#!/bin/bash
# /usr/local/bin/network-metrics.sh
# Simple network metrics writer for Filebeat ingestion (ndjson)

OUTDIR="/var/log/network_metrics"
OUTFILE="${OUTDIR}/net.json"

# ensure directory exists and is writable
mkdir -p "$OUTDIR"
chmod 755 "$OUTDIR"

# Count TCP sockets excluding header line
# ss prints a header; skip it with tail -n +2
CONN=$(ss -tan | tail -n +2 | wc -l)

# Unique remote IPs (skip header)
UNIQUE_IP=$(ss -tan | tail -n +2 | awk '{print $5}' | cut -d: -f1 | sort -u | wc -l)

# Optionally capture established count
ESTABLISHED=$(ss -tan state established | tail -n +2 | wc -l)

# timestamp in ISO 8601
TS=$(date -Iseconds)

# Append newline-delimited JSON
printf '%s\n' "{\"@timestamp\":\"${TS}\",\"total_connections\":${CONN},\"unique_ips\":${UNIQUE_IP},\"established\":${ESTABLISHED}}" >> "${OUTFILE}"
