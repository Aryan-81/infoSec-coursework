# Information & Network Security Coursework

This repository contains practical projects, tools, and scripts developed during my studies in Information Security and Network Security.

Each subdirectory contains a distinct, fully functional project exploring a specific domain of cybersecurity, ranging from offensive tooling to defensive monitoring and post-quantum cryptography.

---

## 📂 Projects Overview

### 1. [Web Vulnerability Penetration Tester (`/pentest_tool`)](./pentest_tool)

A web-based penetration testing suite built with Flask and Python. Designed to automate the discovery of common web vulnerabilities.

- **Key Features:** Automated scanning for Cross-Site Scripting (XSS), SQL Injection (SQLi), Server-Side Request Forgery (SSRF), Cross-Site Request Forgery (CSRF), and OS Command Injection.
- **Architecture:** Modular testing scripts (`test_xss.py`, `test_sqli.py`, etc.), dynamic payload generation, and JSON-based vulnerability reporting.
- **Concepts Covered:** Offensive Security, Web Application Security (OWASP Top 10), and automated vulnerability assessment.

### 2. [Post-Quantum Cryptography Readiness Scanner (`/pqc`)](./pqc)

A multi-threaded network scanning tool that evaluates mail servers (SMTP, IMAP, POP3) for Post-Quantum Cryptography (PQC) readiness.

- **Key Features:** Resolves DNS MX records to identify mail servers, initiates TLS 1.3 handshakes using `openssl s_client`, and parses the negotiated key exchange groups and signature algorithms.
- **Architecture:** Leverages `ThreadPoolExecutor` for concurrent scanning across large datasets of domains. Categorizes server algorithms into Classical, Hybrid, or purely Post-Quantum (e.g., Kyber, ML-KEM).
- **Concepts Covered:** Applied Cryptography, Network Protocols, TLS/SSL handshake internals, and DNS resolution.

### 3. [Threat Detection & Simulation Suite (`/Detection`)](./Detection)

A dual-purpose toolkit for simulating and detecting severe cyber threats in real-time. Contains attacker (simulation) and defender (detection) scripts for multiple attack vectors.

- **Key Features:**
  - **Ransomware:** Simulates file encryption and monitors for rapid file manipulation.
  - **Malware & Rogue Services:** Uses `inotify` to perform real-time filesystem monitoring, alerting on unauthorized access to sensitive files.
  - **DDoS:** Analyzes network traffic metrics (PPS, TCP backlogs) to detect SYN/UDP floods and resource exhaustion.
  - **Brute Force:** Simulates and detects rapid, consecutive authentication failures.
- **Concepts Covered:** Threat Hunting, Intrusion Detection Systems (IDS), System Administration, and behavioral monitoring.

### 4. [Encrypted Peer-to-Peer Chat (`/Secure_Chat`)](./Secure_Chat)

A secure messaging application designed to ensure complete confidentiality and forward secrecy between clients.

- **Key Features:** Implements Identity Keys (generated once) and Ephemeral Keys (updated automatically) to facilitate secure communications. The central server routes messages but is cryptographically unable to read them.
- **Concepts Covered:** Cryptographic Key Management, Forward Secrecy, Client-Server Architecture, and secure protocol implementation.

---

## 🛠️ Technical Stack

- **Languages:** Python 3, Bash
- **Security Domains:** Penetration Testing, Threat Detection (Blue Teaming), Cryptography, Network Security
- **Libraries & Tools:** Flask, `psutil`, `dnspython`, `inotify`, `openssl`, `tcpdump`, `concurrent.futures`

---

## 🚀 Getting Started

To explore any of these projects, navigate to their respective directories. Each project contains its own `README.md` with detailed instructions on installation, dependencies, and execution.

```bash
# Example: Running the Web Pentest Tool
cd pentest_tool
pip install -r requirements.txt
python3 app.py
```

---

_Disclaimer: All offensive security tools and simulations in this repository are developed for educational coursework and authorized testing only. Use them responsibly._
