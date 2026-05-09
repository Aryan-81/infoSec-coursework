#!/usr/bin/env python3
"""
DDoS Monitoring & Alert System (tcpdump SYN + UDP heuristics)
Run on target VM during attacks
Shows real-time alerts in bold red when attack thresholds are exceeded
"""

import os
import sys
import time
import psutil
import shutil
import subprocess
from datetime import datetime
from threading import Thread, Event
from collections import deque
import signal
import re
import math

ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')


class AlertColors:
    """ANSI escape codes for colors"""
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'

    @staticmethod
    def alert(message):
        """Display alert in bold red"""
        return f"{AlertColors.BOLD}{AlertColors.RED}{message}{AlertColors.END}"

    @staticmethod
    def strip_ansi(text):
        return ANSI_RE.sub('', text)


class AttackDetector:
    """Detect different types of DDoS attacks"""

    def __init__(self, tcpdump_interface="enp0s8"):
        self.alert_history = deque(maxlen=200)
        self.attack_state = {
            'syn_flood': False,
            'udp_flood': False,
            'http_flood': False,
            'slowloris': False,
            'resource_exhaustion': False
        }
        self.thresholds = {
            'syn_recv': 100,          # More than 100 half-open connections (legacy check)
            'syn_pps': 200,          # More than 200 SYN packets per second => SYN flood
            'udp_connections': 50,    # More than 50 UDP connections (fallback)
            'udp_pps': 500,          # More than 500 UDP packets per second => consider UDP flood
            'udp_single_ip_fraction': 0.6,  # if one IP accounts for >60% of UDP packets -> suspicious
            'udp_unique_ips': 5,     # fewer than this many unique IPs is more suspicious
            'udp_size_cv': 0.25,     # coefficient of variation (std/mean) threshold for size uniformity
            'connection_rate': 100,   # More than 100 new conn/sec
            'cpu_usage': 85,          # CPU usage > 85%
            'memory_usage': 90,       # Memory usage > 90%
            'network_in': 50,         # Network inbound > 50 MB/s
            'tcp_backlog': 80,        # TCP backlog queue > 80%
            'http_req_rate': 200,     # HTTP requests > 200/sec
            'file_descriptors': 80    # File descriptors > 80% used
        }

        # Historical data for rate calculation
        self.prev_connections = 0
        self.prev_time = time.time()
        self.connection_rates = deque(maxlen=10)

        # tcpdump interface and fallback flag
        self.tcpdump_interface = tcpdump_interface
        self.tcpdump_available = shutil.which("tcpdump") is not None

    def clear_screen(self):
        """Clear terminal screen"""
        os.system('clear' if os.name == 'posix' else 'cls')

    def get_syn_recv_count(self):
        """Get number of SYN_RECV (half-open) connections.
        Prefer `ss` with explicit state filter; fallback to `netstat` parsing.
        """
        # Try using ss first (more consistent on modern Linux)
        try:
            if shutil.which("ss"):
                # `ss -tn state syn-recv` lists SYN-RECV connections
                res = subprocess.run(["ss", "-tn", "state", "syn-recv"],
                                    capture_output=True, text=True, timeout=2)
                out = res.stdout.strip().splitlines()
                # If header present, remove it
                if out and any(h in out[0].upper() for h in ["STATE", "RECV-Q", "NETID"]):
                    count = max(0, len(out) - 1)
                else:
                    count = len([l for l in out if l.strip()])
                return count
        except Exception:
            pass

        # Fallback to netstat parsing (older systems)
        try:
            if shutil.which("netstat"):
                res = subprocess.run(["netstat", "-tan"], capture_output=True, text=True, timeout=2)
                out = res.stdout.upper()
                # Count occurrences of both conventions used by different tools
                syn_recv = out.count('SYN_RECV') + out.count('SYN-RECV')
                return syn_recv
        except Exception:
            pass

        return 0

    def get_syn_pps_via_tcpdump(self, duration=1.0):
        """
        Run tcpdump for `duration` seconds and count SYN (no-ACK) packets.
        Returns: (syn_count, pps, error_message)
        """
        if not self.tcpdump_available:
            return 0, 0.0, "tcpdump-not-found"

        cmd = [
            "tcpdump", "-l", "-nn", "-i", self.tcpdump_interface,
            "tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0"
        ]

        try:
            res = subprocess.run(cmd,
                                capture_output=True,
                                timeout=duration + 0.2)

            # ALWAYS decode → avoid TypeError
            stdout = (res.stdout or b"").decode(errors="ignore")
            lines = stdout.splitlines()

            syn_count = sum(1 for line in lines if "Flags [S]" in line or "Flags [S]" in line)
            pps = syn_count / duration if duration > 0 else float(syn_count)

            return syn_count, pps, None

        except subprocess.TimeoutExpired as e:
            # tcpdump dumped some bytes but timeout fired — decode safely
            raw = e.stdout or b""
            stdout = raw.decode(errors="ignore")
            lines = stdout.splitlines()

            syn_count = sum(1 for line in lines if "Flags [S]" in line or "Flags [S]" in line)
            pps = syn_count / duration if duration > 0 else float(syn_count)

            return syn_count, pps, None

        except PermissionError:
            return 0, 0.0, "permission-denied"

        except Exception as ex:
            return 0, 0.0, f"error:{ex}"

    def get_udp_pps_via_tcpdump(self, duration=1.0):
        """
        Count UDP packets per second using tcpdump and compute simple heuristics:
        Returns tuple:
          (udp_count, pps, unique_src_ips_count, unique_src_ports_count,
           max_src_fraction, avg_pkt_size, size_stddev, error_message)
        """
        # Default safe return
        default = (0, 0.0, 0, 0, 0.0, 0.0, 0.0, "tcpdump-not-found")

        if not self.tcpdump_available:
            return default

        # Capture UDP packets (short run). -c is not used since timeout handles termination
        cmd = [
            "tcpdump", "-l", "-nn", "-i", self.tcpdump_interface,
            "udp"
        ]

        try:
            res = subprocess.run(cmd, capture_output=True, timeout=duration + 0.2)
            raw = res.stdout or b""
            stdout = raw.decode(errors="ignore")
            lines = [ln for ln in stdout.splitlines() if ln.strip()]

            udp_count = len(lines)
            pps = udp_count / duration if duration > 0 else float(udp_count)

            src_ips = {}
            src_ports = set()
            sizes = []

            # Regexes
            ip_port_re = re.compile(r'IP\s+([\d\.]+)\.(\d+)\s+>\s+([\d\.]+)\.(\d+)')
            length_re = re.compile(r'length\s+(\d+)')
            # Some tcpdump variants print "IP6" for IPv6 — ignore IPv6 here for simplicity

            for ln in lines:
                # extract src ip/port
                m = ip_port_re.search(ln)
                if m:
                    src = m.group(1)
                    sport = m.group(2)
                    src_ips[src] = src_ips.get(src, 0) + 1
                    src_ports.add(sport)
                # extract length if present (tcpdump prints "length N")
                m2 = length_re.search(ln)
                if m2:
                    try:
                        sizes.append(int(m2.group(1)))
                    except Exception:
                        pass

            unique_src_ips_count = len(src_ips)
            unique_src_ports_count = len(src_ports)

            max_src_fraction = 0.0
            if udp_count > 0 and src_ips:
                max_src_count = max(src_ips.values())
                max_src_fraction = float(max_src_count) / float(udp_count)

            avg_pkt_size = 0.0
            size_stddev = 0.0
            if sizes:
                avg_pkt_size = sum(sizes) / len(sizes)
                # population stddev
                mean = avg_pkt_size
                variance = sum((s - mean) ** 2 for s in sizes) / len(sizes)
                size_stddev = math.sqrt(variance)

            return (udp_count, pps, unique_src_ips_count, unique_src_ports_count,
                    max_src_fraction, avg_pkt_size, size_stddev, None)

        except subprocess.TimeoutExpired as e:
            raw = e.stdout or b""
            stdout = raw.decode(errors="ignore")
            lines = [ln for ln in stdout.splitlines() if ln.strip()]

            udp_count = len(lines)
            pps = udp_count / duration if duration > 0 else float(udp_count)

            src_ips = {}
            src_ports = set()
            sizes = []
            ip_port_re = re.compile(r'IP\s+([\d\.]+)\.(\d+)\s+>\s+([\d\.]+)\.(\d+)')
            length_re = re.compile(r'length\s+(\d+)')

            for ln in lines:
                m = ip_port_re.search(ln)
                if m:
                    src = m.group(1)
                    sport = m.group(2)
                    src_ips[src] = src_ips.get(src, 0) + 1
                    src_ports.add(sport)
                m2 = length_re.search(ln)
                if m2:
                    try:
                        sizes.append(int(m2.group(1)))
                    except Exception:
                        pass

            unique_src_ips_count = len(src_ips)
            unique_src_ports_count = len(src_ports)

            max_src_fraction = 0.0
            if udp_count > 0 and src_ips:
                max_src_count = max(src_ips.values())
                max_src_fraction = float(max_src_count) / float(udp_count)

            avg_pkt_size = 0.0
            size_stddev = 0.0
            if sizes:
                avg_pkt_size = sum(sizes) / len(sizes)
                mean = avg_pkt_size
                variance = sum((s - mean) ** 2 for s in sizes) / len(sizes)
                size_stddev = math.sqrt(variance)

            return (udp_count, pps, unique_src_ips_count, unique_src_ports_count,
                    max_src_fraction, avg_pkt_size, size_stddev, None)

        except PermissionError:
            return (0, 0.0, 0, 0, 0.0, 0.0, 0.0, "permission-denied")

        except Exception as ex:
            return (0, 0.0, 0, 0, 0.0, 0.0, 0.0, f"error:{ex}")

    def get_udp_connection_count(self):
        """Get number of connected/established UDP 'connections' (best-effort)."""
        try:
            if shutil.which("ss"):
                res = subprocess.run(["ss", "-uan"], capture_output=True, text=True, timeout=2)
                lines = [l for l in res.stdout.splitlines() if l.strip()]
                # Count lines that explicitly say ESTAB or ESTABLISHED
                udp_count = sum(1 for l in lines if "ESTAB" in l.upper() or "ESTABLISHED" in l.upper())
                return udp_count
            elif shutil.which("netstat"):
                res = subprocess.run(["netstat", "-uan"], capture_output=True, text=True, timeout=2)
                out = res.stdout.upper()
                return out.count("ESTABLISHED") + out.count("ESTAB")
        except Exception:
            pass
        return 0

    def get_total_connections(self):
        """Get total number of TCP connections (ESTABLISHED + SYN_RECV)."""
        try:
            if shutil.which("ss"):
                res = subprocess.run(["ss", "-tan"], capture_output=True, text=True, timeout=2)
                lines = [l for l in res.stdout.splitlines() if l.strip()]
                # skip header if any
                if lines and any(h in lines[0].upper() for h in ["STATE", "RECV-Q", "NETID"]):
                    lines = lines[1:]
                # Count lines that contain ESTAB or SYN-RECV / SYN_RECV
                cnt = 0
                for l in lines:
                    up = l.upper()
                    if 'ESTAB' in up or 'ESTABLISHED' in up or 'SYN-RECV' in up or 'SYN_RECV' in up:
                        cnt += 1
                return cnt
            elif shutil.which("netstat"):
                res = subprocess.run(["netstat", "-tan"], capture_output=True, text=True, timeout=2)
                out = res.stdout.upper()
                return out.count("ESTABLISHED") + out.count("SYN_RECV") + out.count("SYN-RECV")
        except Exception:
            pass
        return 0

    def calculate_connection_rate(self):
        """Calculate connections per second (smoothed average)."""
        current_time = time.time()
        current_connections = self.get_total_connections()

        time_diff = current_time - self.prev_time
        if time_diff > 0:
            rate = (current_connections - self.prev_connections) / time_diff
            # avoid negative spike first-run or if connections drop rapidly — clamp to 0
            rate = max(rate, 0.0)
            self.connection_rates.append(rate)

            self.prev_connections = current_connections
            self.prev_time = current_time

            return sum(self.connection_rates) / len(self.connection_rates) if self.connection_rates else 0.0

        return 0.0

    def get_http_request_rate(self):
        """Estimate HTTP request rate from common logs (very coarse)."""
        try:
            log_files = [
                '/var/log/apache2/access.log',
                '/var/log/nginx/access.log',
                '/var/log/httpd/access_log'
            ]
            for log_file in log_files:
                if os.path.exists(log_file):
                    # Read tail lines and count HTTP methods
                    res = subprocess.run(["tail", "-1000", log_file], capture_output=True, text=True, timeout=2)
                    lines = [l for l in res.stdout.splitlines() if l.strip()]
                    recent = lines[-200:] if len(lines) > 200 else lines
                    recent_count = sum(1 for line in recent if any(m in line for m in ['GET ', 'POST ', 'HEAD ', 'PUT ', 'DELETE ']))
                    return recent_count / 5.0
            return 0.0
        except Exception:
            return 0.0

    def check_tcp_backlog(self):
        """Check TCP backlog queue usage (based on tcp_max_syn_backlog)."""
        try:
            with open('/proc/sys/net/ipv4/tcp_max_syn_backlog', 'r') as f:
                max_backlog = int(f.read().strip())
            syn_count = self.get_syn_recv_count()
            backlog_percent = (syn_count / max_backlog) * 100 if max_backlog > 0 else 0.0
            return backlog_percent
        except Exception:
            return 0.0

    def check_file_descriptors(self):
        """Check file descriptor usage from /proc/sys/fs/file-nr (allocated, unused, max)."""
        try:
            with open('/proc/sys/fs/file-nr', 'r') as f:
                allocated, unused, max_fd = f.read().split()
            allocated = int(allocated)
            max_fd = int(max_fd)
            return (allocated / max_fd) * 100 if max_fd > 0 else 0.0
        except Exception:
            return 0.0

    def detect_attacks(self):
        """Detect all types of attacks and print a dashboard."""
        alerts = []
        # Get metrics
        duration = 1.0
        syn_dd_count = 0
        syn_pps = 0.0
        udp_dd_count = 0
        udp_pps = 0.0
        udp_unique_ips = 0
        udp_unique_ports = 0
        udp_max_src_fraction = 0.0
        udp_avg_size = 0.0
        udp_size_std = 0.0
        tcpdump_err = None

        if self.tcpdump_available:
            syn_dd_count, syn_pps, tcpdump_err = self.get_syn_pps_via_tcpdump(duration=duration)
            (udp_dd_count, udp_pps, udp_unique_ips, udp_unique_ports,
             udp_max_src_fraction, udp_avg_size, udp_size_std, udp_err) = self.get_udp_pps_via_tcpdump(duration=duration)
            if udp_err:
                # propagate error string for display
                tcpdump_err = udp_err if tcpdump_err is None else tcpdump_err + " | " + udp_err

        syn_count = self.get_syn_recv_count()  # legacy backlog-based metric
        udp_count = self.get_udp_connection_count()
        conn_rate = self.calculate_connection_rate()
        cpu_percent = psutil.cpu_percent(interval=0.5)
        memory_percent = psutil.virtual_memory().percent
        net_io = psutil.net_io_counters()
        net_in_mbps = (net_io.bytes_recv / 1024 / 1024)  # MB received total - delta would be better
        http_rate = self.get_http_request_rate()
        backlog_percent = self.check_tcp_backlog()
        fd_percent = self.check_file_descriptors()

        # Clear previous terminal and display header
        self.clear_screen()
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}{'='*80}{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}DDoS MONITORING & ALERT SYSTEM{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}Target: {os.uname().nodename}{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}{'='*80}{AlertColors.END}\n")

        # Display metrics table
        print(f"{AlertColors.BOLD}{AlertColors.YELLOW}SYSTEM METRICS:{AlertColors.END}")
        print(f"{'─'*40}")
        print(f"CPU Usage:     {cpu_percent:6.1f}%")
        print(f"Memory Usage:  {memory_percent:6.1f}%")
        print(f"SYN_RECV:      {syn_count:6d}   (backlog-based)")
        if self.tcpdump_available:
            print(f"SYN (tcpdump): {syn_dd_count:6d} packets in {duration:.1f}s -> {syn_pps:6.1f} SYN/s")
            print(f"UDP (tcpdump): {udp_dd_count:6d} packets in {duration:.1f}s -> {udp_pps:6.1f} UDP/s")
            print(f" UDP unique IPs: {udp_unique_ips:3d}  unique src ports: {udp_unique_ports:3d}")
            print(f" UDP max-src-frac:{udp_max_src_fraction:4.2f}  avg-size:{udp_avg_size:6.1f} std-size:{udp_size_std:6.1f}")
        else:
            print(f"SYN (tcpdump): {'N/A':>6}  (tcpdump not available)")
            print(f"UDP (tcpdump): {'N/A':>6}  (tcpdump not available)")
        print(f"UDP Conns:     {udp_count:6d}")
        print(f"Conn Rate:     {conn_rate:6.1f}/s")
        print(f"HTTP Rate:     {http_rate:6.1f}/s")
        print(f"TCP Backlog:   {backlog_percent:6.1f}%")
        print(f"File Descript: {fd_percent:6.1f}%")
        print(f"{'─'*40}\n")

        # Check for SYN Flood using tcpdump PPS (preferred)
        if syn_pps > self.thresholds['syn_pps']:
            msg = f"⚠️  SYN FLOOD DETECTED (tcpdump): {syn_pps:.1f} SYN/s (Threshold: {self.thresholds['syn_pps']}/s)"
            alerts.append(AlertColors.alert(msg))
            self.attack_state['syn_flood'] = True
        else:
            # Fallback: check backlog-based counts too (legacy)
            if syn_count > self.thresholds['syn_recv']:
                msg = f"⚠️  SYN FLOOD DETECTED (backlog): {syn_count} half-open connections (Threshold: {self.thresholds['syn_recv']})"
                alerts.append(AlertColors.alert(msg))
                self.attack_state['syn_flood'] = True
            else:
                self.attack_state['syn_flood'] = False

        # If tcpdump returned an error-like code, show info (permission etc.)
        if tcpdump_err:
            if "permission-denied" in tcpdump_err:
                print(f"{AlertColors.YELLOW}[i] tcpdump: permission denied - try running the script with sudo{AlertColors.END}")
            elif "tcpdump-not-found" in tcpdump_err:
                print(f"{AlertColors.YELLOW}[i] tcpdump not found - install tcpdump to enable packet-level detection{AlertColors.END}")
            else:
                print(f"{AlertColors.YELLOW}[i] tcpdump info: {tcpdump_err}{AlertColors.END}")

        # Check for UDP Flood using PPS + heuristics (preferred) or connection count (fallback)
        udp_flag = False
        if udp_pps > self.thresholds['udp_pps']:
            # Heuristics to avoid false positives on legitimate high-pps UDP (QUIC/streaming, etc.)
            reasons = []
            # 1) single IP dominates
            if udp_max_src_fraction >= self.thresholds['udp_single_ip_fraction']:
                reasons.append("single-src-dominant")
            # 2) very few unique source IPs
            if udp_unique_ips <= self.thresholds['udp_unique_ips']:
                reasons.append("few-unique-src-ips")
            # 3) packet size uniformity (low coefficient of variation)
            size_cv = (udp_size_std / udp_avg_size) if udp_avg_size > 0 else 999.0
            if udp_avg_size > 0 and size_cv <= self.thresholds['udp_size_cv']:
                reasons.append("uniform-packet-size")
            # 4) if none of the heuristics hit, consider likely benign (informational)
            if reasons:
                msg = (f"⚠️  UDP FLOOD DETECTED (tcpdump): {udp_pps:.1f} UDP/s "
                       f"(Threshold: {self.thresholds['udp_pps']}/s) — reasons: {', '.join(reasons)}")
                alerts.append(AlertColors.alert(msg))
                udp_flag = True
            else:
                # High UDP PPS but heuristics suggest benign (e.g., QUIC/streaming). Show info.
                print(f"{AlertColors.YELLOW}[i] High UDP PPS observed ({udp_pps:.1f} UDP/s) but heuristics indicate likely normal traffic. No alert.{AlertColors.END}")
                udp_flag = False

        elif udp_count > self.thresholds['udp_connections']:
            msg = f"⚠️  UDP FLOOD DETECTED (connection-based): {udp_count} UDP connections (Threshold: {self.thresholds['udp_connections']})"
            alerts.append(AlertColors.alert(msg))
            udp_flag = True
        else:
            udp_flag = False

        self.attack_state['udp_flood'] = udp_flag

        # Check for High Connection Rate
        if conn_rate > self.thresholds['connection_rate']:
            msg = f"⚠️  HIGH CONNECTION RATE: {conn_rate:.1f} connections/sec (Threshold: {self.thresholds['connection_rate']})"
            alerts.append(AlertColors.alert(msg))

        # Check for HTTP Flood
        if http_rate > self.thresholds['http_req_rate']:
            msg = f"⚠️  HTTP FLOOD DETECTED: {http_rate:.1f} requests/sec (Threshold: {self.thresholds['http_req_rate']})"
            alerts.append(AlertColors.alert(msg))
            self.attack_state['http_flood'] = True
        else:
            self.attack_state['http_flood'] = False

        # Check for TCP Backlog Overflow
        if backlog_percent > self.thresholds['tcp_backlog']:
            msg = f"⚠️  TCP BACKLOG OVERFLOW: {backlog_percent:.1f}% full (Threshold: {self.thresholds['tcp_backlog']}%)"
            alerts.append(AlertColors.alert(msg))

        # Check for Resource Exhaustion
        if cpu_percent > self.thresholds['cpu_usage']:
            msg = f"⚠️  HIGH CPU USAGE: {cpu_percent:.1f}% (Threshold: {self.thresholds['cpu_usage']}%)"
            alerts.append(AlertColors.alert(msg))
            self.attack_state['resource_exhaustion'] = True

        if memory_percent > self.thresholds['memory_usage']:
            msg = f"⚠️  HIGH MEMORY USAGE: {memory_percent:.1f}% (Threshold: {self.thresholds['memory_usage']})"
            alerts.append(AlertColors.alert(msg))
            self.attack_state['resource_exhaustion'] = True

        if fd_percent > self.thresholds['file_descriptors']:
            msg = f"⚠️  HIGH FILE DESCRIPTOR USAGE: {fd_percent:.1f}% (Threshold: {self.thresholds['file_descriptors']})"
            alerts.append(AlertColors.alert(msg))

        # Display alerts
        if alerts:
            print(f"{AlertColors.BOLD}{AlertColors.RED}{'!'*80}{AlertColors.END}")
            print(f"{AlertColors.BOLD}{AlertColors.RED}🚨 ACTIVE ATTACKS DETECTED 🚨{AlertColors.END}")
            print(f"{AlertColors.BOLD}{AlertColors.RED}{'!'*80}{AlertColors.END}")

            for alert in alerts:
                print(f"\n{alert}")

            print(f"\n{AlertColors.BOLD}{AlertColors.RED}{'!'*80}{AlertColors.END}\n")

            # Store alert in history (store stripped/plain message for summary)
            plain_alerts = [AlertColors.strip_ansi(a) for a in alerts]
            self.alert_history.append({
                'time': datetime.now().strftime('%H:%M:%S'),
                'alerts': plain_alerts[:5]
            })
        else:
            print(f"{AlertColors.BOLD}{AlertColors.GREEN}✓ System Normal - No attacks detected{AlertColors.END}\n")

        # Display recent alert history
        if self.alert_history:
            print(f"{AlertColors.BOLD}{AlertColors.MAGENTA}RECENT ALERTS:{AlertColors.END}")
            print(f"{'─'*40}")
            for alert in list(self.alert_history)[-5:]:  # Last 5 alerts
                print(f"{AlertColors.YELLOW}[{alert['time']}]{AlertColors.END}")
                for a in alert['alerts'][:2]:  # Show first 2 alerts per entry
                    print(f"  • {a}")
            print()

        # Display attack state summary
        active_attacks = sum(1 for v in self.attack_state.values() if v)
        if active_attacks > 0:
            print(f"{AlertColors.BOLD}{AlertColors.RED}ATTACK SUMMARY:{AlertColors.END}")
            print(f"{'─'*40}")
            for attack, active in self.attack_state.items():
                status = f"{AlertColors.RED}ACTIVE{AlertColors.END}" if active else f"{AlertColors.GREEN}INACTIVE{AlertColors.END}"
                print(f"{attack.replace('_', ' ').title():20} {status}")
            print()

        # Show connection details
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}CONNECTION DETAILS:{AlertColors.END}")
        print(f"{'─'*40}")
        try:
            # Use `ss -tan` and parse
            if shutil.which("ss"):
                res = subprocess.run(["ss", "-tan"], capture_output=True, text=True, timeout=2)
                lines = [l for l in res.stdout.splitlines() if l.strip()]
                if lines and any(h in lines[0].upper() for h in ["STATE", "RECV-Q", "NETID"]):
                    lines = lines[1:]
                states = {}
                for line in lines:
                    up = line.upper()
                    if 'SYN-RECV' in up or 'SYN_RECV' in up:
                        states['SYN_RECV'] = states.get('SYN_RECV', 0) + 1
                    elif 'ESTAB' in up or 'ESTABLISHED' in up:
                        states['ESTABLISHED'] = states.get('ESTABLISHED', 0) + 1
                    elif 'TIME-WAIT' in up or 'TIME_WAIT' in up:
                        states['TIME_WAIT'] = states.get('TIME_WAIT', 0) + 1
                    elif 'CLOSE-WAIT' in up or 'CLOSE_WAIT' in up:
                        states['CLOSE_WAIT'] = states.get('CLOSE_WAIT', 0) + 1
                for state, count in sorted(states.items()):
                    color = AlertColors.RED if state == 'SYN_RECV' and count > 50 else AlertColors.YELLOW
                    print(f"{state:15} {color}{count:5d}{AlertColors.END}")

                # Show top source IPs if tcpdump measured high PPS (more accurate)
                if syn_pps > 50 and self.tcpdump_available:
                    print(f"\n{AlertColors.BOLD}Top Source IPs (recent tcpdump sample):{AlertColors.END}")
                    # Re-run a short tcpdump to collect source IPs (very short)
                    try:
                        cmd = [
                            "tcpdump", "-c", "200", "-nn", "-i", self.tcpdump_interface,
                            "tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0"
                        ]
                        res2 = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
                        ip_counts = {}
                        for ln in res2.stdout.splitlines():
                            m = re.search(r'IP\s+([\d\.]+)\.(\d+)\s+>\s+([\d\.]+)\.(\d+)', ln)
                            if m:
                                src = m.group(1)
                                ip_counts[src] = ip_counts.get(src, 0) + 1
                        for ip, count in sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
                            print(f"  {ip:40} {AlertColors.RED}{count:5d}{AlertColors.END}")
                    except Exception:
                        pass

            else:
                print("  ss not found; connection details unavailable")
        except Exception:
            print("  Unable to get connection details")

        print(f"\n{AlertColors.BOLD}{AlertColors.CYAN}{'='*80}{AlertColors.END}")

        return alerts


class DDoSMonitor:
    """Main monitoring class"""

    def __init__(self, interval=2, tcpdump_interface="enp0s8"):
        self.interval = interval
        self.detector = AttackDetector(tcpdump_interface=tcpdump_interface)
        self.running = True
        self.start_time = time.time()
        self.check_count = 0
        self.alert_count = 0

        # Setup signal handler for clean exit
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)

    def signal_handler(self, sig, frame):
        """Handle interrupt signals"""
        print(f"\n{AlertColors.BOLD}{AlertColors.YELLOW}\n[!] Monitoring stopped by user{AlertColors.END}")
        self.running = False

    def display_welcome(self):
        """Display welcome message"""
        self.detector.clear_screen()
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}{'='*80}{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}🚀 DDoS MONITORING & ALERT SYSTEM 🚀{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}{'='*80}{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.GREEN}Monitoring started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.GREEN}Check interval: {self.interval} seconds{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.YELLOW}Press Ctrl+C to stop monitoring{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}{'='*80}{AlertColors.END}\n")

        # Display initial system info
        print(f"{AlertColors.BOLD}System Information:{AlertColors.END}")
        print(f"  Hostname: {os.uname().nodename}")
        print(f"  OS: {os.uname().sysname} {os.uname().release}")
        print(f"  CPU Cores: {psutil.cpu_count()}")
        print(f"  Total RAM: {psutil.virtual_memory().total / (1024**3):.1f} GB")
        print()

        time.sleep(1)

    def run(self):
        """Main monitoring loop"""
        self.display_welcome()

        try:
            while self.running:
                self.check_count += 1

                # Detect attacks and display alerts
                alerts = self.detector.detect_attacks()

                if alerts:
                    self.alert_count += 1

                # Display monitoring stats
                elapsed = time.time() - self.start_time
                print(f"{AlertColors.BOLD}Monitoring Stats:{AlertColors.END}")
                print(f"  Checks: {self.check_count}, Alerts: {self.alert_count}, Elapsed: {int(elapsed)}s")
                print(f"{AlertColors.BOLD}  (Thresholds - SYN_RECV: {self.detector.thresholds['syn_recv']}, SYN_PPS: {self.detector.thresholds['syn_pps']}){AlertColors.END}")
                print(f"{AlertColors.CYAN}{'='*80}{AlertColors.END}\n")

                # Wait for next check
                for i in range(self.interval):
                    if not self.running:
                        break
                    time.sleep(1)

        except Exception as e:
            print(f"{AlertColors.BOLD}{AlertColors.RED}Error: {e}{AlertColors.END}")

        finally:
            self.display_summary()

    def display_summary(self):
        """Display summary when monitoring stops"""
        elapsed = time.time() - self.start_time
        hours = int(elapsed // 3600)
        minutes = int((elapsed % 3600) // 60)
        seconds = int(elapsed % 60)

        print(f"\n{AlertColors.BOLD}{AlertColors.CYAN}{'='*80}{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}📊 MONITORING SUMMARY{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}{'='*80}{AlertColors.END}")
        print(f"{AlertColors.BOLD}Monitoring Duration:{AlertColors.END} {hours:02d}:{minutes:02d}:{seconds:02d}")
        print(f"{AlertColors.BOLD}Total Checks:{AlertColors.END} {self.check_count}")
        print(f"{AlertColors.BOLD}Alerts Generated:{AlertColors.END} {self.alert_count}")

        if self.detector.alert_history:
            print(f"\n{AlertColors.BOLD}Alert Timeline:{AlertColors.END}")
            for alert in self.detector.alert_history:
                first = alert['alerts'][0] if alert['alerts'] else ''
                print(f"  [{alert['time']}] - {first[:80]}")
        print(f"\n{AlertColors.BOLD}{AlertColors.GREEN}✅ Monitoring stopped at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.CYAN}{'='*80}{AlertColors.END}")


def check_dependencies():
    """Check if required dependencies are installed"""
    required = ['psutil']
    missing = []

    for package in required:
        try:
            __import__(package)
        except ImportError:
            missing.append(package)

    if missing:
        print(f"{AlertColors.BOLD}{AlertColors.RED}Missing dependencies:{AlertColors.END}")
        for package in missing:
            print(f"  - {package}")

        print(f"\n{AlertColors.BOLD}Install with:{AlertColors.END}")
        print(f"  pip3 install {' '.join(missing)}")
        return False

    # Check for required system commands
    required_commands = ['ss', 'netstat', 'top', 'tcpdump']
    for cmd in required_commands:
        if shutil.which(cmd) is None:
            print(f"{AlertColors.BOLD}{AlertColors.YELLOW}Warning: {cmd} not found in PATH{AlertColors.END}")

    return True


def main():
    """Main function"""
    print(f"{AlertColors.BOLD}{AlertColors.CYAN}DDoS Monitoring & Alert System{AlertColors.END}")
    print(f"{AlertColors.BOLD}{AlertColors.YELLOW}Run this on the TARGET VM (10.0.2.15){AlertColors.END}\n")

    # Check dependencies
    if not check_dependencies():
        print(f"\n{AlertColors.BOLD}{AlertColors.RED}Please install missing dependencies first{AlertColors.END}")
        sys.exit(1)

    # Get monitoring interval
    try:
        interval = int(input(f"Enter check interval in seconds [default: 2]: ") or 2)
        if interval < 1:
            interval = 2
    except ValueError:
        interval = 2

    # Get tcpdump interface (optional)
    tcp_if = input(f"Enter tcpdump interface to monitor [default: enp0s8]: ") or "enp0s8"

    # Start monitoring
    monitor = DDoSMonitor(interval=interval, tcpdump_interface=tcp_if)
    monitor.run()


if __name__ == "__main__":
    # Ensure we're running on Linux
    if os.name != 'posix':
        print(f"{AlertColors.BOLD}{AlertColors.RED}This script requires Linux{AlertColors.END}")
        sys.exit(1)

    # Check if running as root (optional but helpful)
    if os.geteuid() != 0:
        print(f"{AlertColors.BOLD}{AlertColors.YELLOW}Warning: Some features may require root privileges{AlertColors.END}")
        print(f"{AlertColors.BOLD}{AlertColors.YELLOW}Consider running with: sudo python3 {sys.argv[0]}{AlertColors.END}")
        time.sleep(1)

    main()