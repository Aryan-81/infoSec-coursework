FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install packages including systemd and tools
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
    systemd systemd-sysv sudo vim curl wget net-tools iproute2 auditd openssh-server cron ca-certificates gnupg lsb-release procps apt-transport-https \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# Create necessary directories
RUN mkdir -p /var/log/network_metrics /etc/audit/rules.d /var/run/sshd

# Copy configuration files and scripts
COPY filebeat.yml /etc/filebeat/filebeat.yml
COPY custom.rules /etc/audit/rules.d/custom.rules
COPY network-metrics.sh /usr/local/bin/network-metrics.sh
RUN chmod +x /usr/local/bin/network-metrics.sh \
 && chmod 644 /etc/audit/rules.d/custom.rules

# Download and install Filebeat (deb). If dpkg reports missing deps, fix with apt.
RUN cd /tmp \
 && curl -L -O https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-8.15.2-amd64.deb \
 && dpkg -i filebeat-8.15.2-amd64.deb || apt-get -y -f install \
 && rm -f filebeat-8.15.2-amd64.deb

# Add cron job for network metrics (every minute)
RUN (crontab -l 2>/dev/null || true; echo "*/1 * * * * /usr/local/bin/network-metrics.sh >> /var/log/network_metrics/cron.log 2>&1") | crontab -

# Expose SSH port
EXPOSE 22

# Required for systemd in container
VOLUME ["/sys/fs/cgroup"]

# Use systemd as PID 1 so services (ssh, auditd, cron, filebeat) can run.
STOPSIGNAL SIGRTMIN+3

CMD ["/sbin/init"]
