#!/bin/bash
# Simple network metrics writer for Filebeat ingestion
CONN=$(ss -tan | wc -l)
UNIQUE_IP=$(ss -tan | awk 'NR>1 {print $5}' | cut -d: -f1 | sort -u | wc -l)

echo "{\"@timestamp\":\"$(date -Iseconds)\",\"total_connections\":$CONN,\"unique_ips\":$UNIQUE_IP}" >> /var/log/network_metrics/net.json
