FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install system services & required tools
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    systemd systemd-sysv sudo vim curl wget \
    net-tools iproute2 auditd openssh-server cron \
    ca-certificates gnupg lsb-release procps apt-transport-https && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Create required directories
RUN mkdir -p /var/log/network_metrics /etc/audit/rules.d /var/run/sshd

# Copy configs
COPY filebeat.yml /etc/filebeat/filebeat.yml
COPY custom.rules /etc/audit/rules.d/custom.rules
COPY network-metrics.sh /usr/local/bin/network-metrics.sh

RUN chmod 644 /etc/audit/rules.d/custom.rules && \
    chmod +x /usr/local/bin/network-metrics.sh

# Install Filebeat
RUN cd /tmp && \
    curl -L -O https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-8.15.2-amd64.deb && \
    dpkg -i filebeat-8.15.2-amd64.deb || apt-get -y -f install && \
    rm -f filebeat-8.15.2-amd64.deb

# Add cronjob for network metrics
RUN (crontab -l 2>/dev/null || true; \
    echo "*/1 * * * * /usr/local/bin/network-metrics.sh") \
    | crontab -

# SSH: permit root login (optional) & ensure host keys
RUN mkdir -p /var/run/sshd && \
    sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config && \
    ssh-keygen -A

# Expose SSH
EXPOSE 22

# Systemd cgroup mount
VOLUME ["/sys/fs/cgroup"]

STOPSIGNAL SIGRTMIN+3

# Start systemd, which will start:
# - auditd
# - ssh
# - cron
# - filebeat (service)
CMD ["/sbin/init"]
