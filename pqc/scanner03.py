import subprocess
import re
import dns.resolver
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

# ----------------------------
# PQC Detection
# ----------------------------
PQC_KEYWORDS = [
    "kyber", "mlkem", "pqc", "dilithium",
    "falcon", "hqc", "mldsa", "slhdsa"
]

def classify_pqc(group, sigalg):
    text = f"{group or ''} {sigalg or ''}".lower()

    if any(k in text for k in PQC_KEYWORDS):
        if "x25519" in text or "secp" in text:
            return "⚠️ Hybrid (Classical + PQC)"
        return "✅ PQC"
    return "❌ Classical"


# ----------------------------
# DNS Helpers
# ----------------------------
def resolves(host):
    try:
        socket.gethostbyname(host)
        return True
    except:
        return False


def get_mx(domain):
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        return sorted([str(r.exchange).rstrip('.') for r in answers])
    except:
        return []

def detect_provider(mx_records):
    for mx in mx_records:
        mx = mx.lower()
        if "google" in mx:
            return [
                ("SMTP", "smtp.gmail.com", 587, "smtp"),
                ("IMAP_SSL", "imap.gmail.com", 993, None),
                ("POP3_SSL", "pop.gmail.com", 995, None),
            ]
        if "outlook" in mx or "microsoft" in mx:
            return [
                ("SMTP", "smtp.office365.com", 587, "smtp"),
                ("IMAP_SSL", "outlook.office365.com", 993, None),
                ("POP3_SSL", "outlook.office365.com", 995, None),
            ]
    return []

def get_srv_records(domain):
    services = {
        "IMAP": ["_imap._tcp", "_imaps._tcp"],
        "POP3": ["_pop3._tcp", "_pop3s._tcp"],
        "SMTP": ["_submission._tcp", "_smtp._tcp"]
    }

    results = []

    for proto, records in services.items():
        for srv in records:
            try:
                answers = dns.resolver.resolve(f"{srv}.{domain}", "SRV")
                for r in answers:
                    results.append((
                        proto,
                        str(r.target).rstrip('.'),
                        r.port,
                        None if "s" in srv else proto.lower()
                    ))
            except:
                continue

    return results


# ----------------------------
# Target Generators
# ----------------------------
def get_smtp_targets(mx_records):
    targets = []
    for mx in mx_records:
        targets.extend([
            ("SMTP", mx, 25, "smtp"),
            ("SMTP", mx, 587, "smtp"),
            # ("SMTP_SSL", mx, 465, None),
        ])
    return targets


def get_common_hosts(domain):
    prefixes = ["mail", "smtp", "imap", "pop", "webmail"]
    targets = []

    for p in prefixes:
        host = f"{p}.{domain}"
        targets.extend([
            ("SMTP", host, 587, "smtp")   # BEST
            ("IMAP_SSL", host, 993, None)
            ("POP3_SSL", host, 995, None)
        ])

    return targets


# ----------------------------
# OpenSSL Scanner
# ----------------------------
def run_openssl(host, port, starttls=None):
    try:
        cmd = [
            "openssl", "s_client",
            "-connect", f"{host}:{port}",
            "-servername", host,
            "-ign_eof"
        ]

        if starttls:
            cmd += ["-starttls", starttls]

        result = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=10
        )

        output = result.stdout + result.stderr

        tls_version = re.search(r"Protocol\s*:\s*(TLSv[0-9.]+)", output)

        cipher = re.search(r"Cipher\s*:\s*([A-Z0-9_]+)", output) \
              or re.search(r"Cipher\s*is\s*([A-Z0-9_]+)", output)

        group = re.search(r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_\-]+)", output)
        sigalg = re.search(r"Peer signature type:\s*([A-Za-z0-9_\-]+)", output)

        if not group:
            group = re.search(r"Server Temp Key:\s*([A-Za-z0-9_\-]+)", output)

        group_val = group.group(1) if group else None
        sigalg_val = sigalg.group(1) if sigalg else None

        if "CONNECTED" in output or tls_version:
            status = "Success"
        else:
            status = "Failed"

        return {
            "status": status,
            "tls_version": tls_version.group(1) if tls_version else None,
            "cipher": cipher.group(1) if cipher else None,
            "group": group_val,
            "sigalg": sigalg_val,
            "pqc": classify_pqc(group_val, sigalg_val)
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "Timeout",
            "tls_version": None,
            "cipher": None,
            "group": None,
            "sigalg": None,
            "pqc": None
        }

    except Exception as e:
        return {
            "status": f"Error: {e}",
            "tls_version": None,
            "cipher": None,
            "group": None,
            "sigalg": None,
            "pqc": None
        }


# ----------------------------
# Result Filter
# ----------------------------
def is_meaningful(result):
    return (
        result["status"] == "Success"
        or result["status"] == "Timeout"
        or result["tls_version"] is not None
    )


# ----------------------------
# Main Scanner
# ----------------------------
def scan_domain(domain, max_workers=20):
    print(f"\n🔍 Scanning: {domain}")

    results = []

    mx_records = get_mx(domain)
    srv_targets = get_srv_records(domain)

    scan_targets = []

    # 1. SRV (highest priority)
    scan_targets.extend(srv_targets)

    # 2. MX (SMTP only)
    scan_targets.extend(get_smtp_targets(mx_records))
    scan_targets.extend(detect_provider(mx_records))
    # 3. Fallback ONLY if nothing found
    if not srv_targets and not mx_records:
        scan_targets.extend(get_common_hosts(domain))

    # Deduplicate
    scan_targets = list(set(scan_targets))

    # Filter non-resolving hosts
    scan_targets = [
        t for t in scan_targets if resolves(t[1])
    ]

    print(f"Filtered targets: {len(scan_targets)}")

    # Multithreading
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {
            executor.submit(run_openssl, host, port, starttls): (proto, host, port)
            for proto, host, port, starttls in scan_targets
        }

        for future in as_completed(future_map):
            proto, host, port = future_map[future]
            result = future.result()

            if is_meaningful(result):
                results.append({
                    "protocol": proto,
                    "host": host,
                    "port": port,
                    **result
                })

    return results


# ----------------------------
# Pretty Print
# ----------------------------
def print_results(results):
    for r in results:
        print("\n---------------------------")
        print(f"{r['protocol']} | {r['host']}:{r['port']}")
        print(f"Status       : {r['status']}")
        print(f"TLS Version  : {r['tls_version']}")
        print(f"Cipher       : {r['cipher']}")
        print(f"Key Exchange : {r['group']}")
        print(f"SignatureAlg : {r['sigalg']}")
        print(f"PQC Status   : {r['pqc']}")


# ----------------------------
# Run
# ----------------------------
if __name__ == "__main__":
    domain = "gmail.com"  # test with any domain
    results = scan_domain(domain, max_workers=20)
    print_results(results)