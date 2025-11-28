# Ubuntu systemd container with auditd, filebeat, network metrics and SSH

This image builds an Ubuntu container with systemd and the following features configured:

- systemd (PID 1)
- Installed packages: ssh, auditd, cron, vim, curl, wget, net-tools, iproute2
- Audit rules in `/etc/audit/rules.d/custom.rules` (ransomware indicators, cron & systemd persistence)
- Network metrics writer at `/usr/local/bin/network-metrics.sh` that appends JSON to `/var/log/network_metrics/net.json`
- Filebeat (deb version 8.15.2) installed and configured at `/etc/filebeat/filebeat.yml` (outputs to console)

Files added in this folder:

- `Dockerfile` — the container build recipe
- `filebeat.yml` — minimal Filebeat configuration (console output)
- `custom.rules` — auditd rules
- `network-metrics.sh` — script to produce network metric JSON lines

Build

```
docker build -t nssalt-ubuntu-systemd .
```

Run (recommended)

systemd requires extra privileges in Docker. Run with --privileged and mount cgroups:

```
docker run -d --privileged --name nssalt \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -p 2222:22 \
  nssalt-ubuntu-systemd
```

Notes / how to use

- Once the container is running you can exec in and start/inspect services. Example:

```
docker exec -it nssalt /bin/bash

# check logs
ls -l /var/log/auth.log || true
ls -l /var/log/audit/audit.log || true

# start services (systemd should have started many, but you can ensure):
service ssh start
service auditd restart
service cron start

# run Filebeat in the foreground to see logs on the console (Filebeat config outputs to console):
filebeat -e
```

Important

- Running systemd inside Docker typically requires `--privileged` and cgroup mounts as shown above. If you prefer not to use `--privileged`, consider using a VM or podman with systemd support.
- The image installs Filebeat deb and configures it. The default systemd unit may run Filebeat in background; to see Filebeat console output run `filebeat -e` manually.

Checks included in the original steps

- auth.log: `ls /var/log/auth.log`
- audit log: `ls /var/log/audit/audit.log`



✔ After Building

Build:

docker build -t ubuntu-secure-image .


Run:

docker run -d --name ubuntu-secure \
  --privileged \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -p 2222:22 \
  ubuntu-secure-image


Check running services inside container:

docker exec -it ubuntu-secure bash


Then inside:

systemctl status auditd
systemctl status filebeat
systemctl status cron
systemctl status ssh


All should be active (running).