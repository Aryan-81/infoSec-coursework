# mail-protocol-scanner.py
import subprocess
import re
import dns.resolver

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
# DNS MX Lookup
# ----------------------------
def get_mx(domain):
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        return sorted(
            [str(r.exchange).rstrip('.') for r in answers],
            key=lambda x: x
        )
    except:
        return []


# ----------------------------
# Candidate Host Generator
# ----------------------------
def generate_hosts(domain, mx_records):
    hosts = set()

    # Add MX hosts
    for mx in mx_records:
        hosts.add(mx)

    # Add common subdomains
    prefixes = ["mail", "smtp", "imap", "pop"]
    for p in prefixes:
        hosts.add(f"{p}.{domain}")

    return list(hosts)


# ----------------------------
# OpenSSL Scanner
# ----------------------------
def run_openssl(host, port, starttls=None):
    try:
        cmd = ["openssl", "s_client", "-connect", f"{host}:{port}"]

        if starttls:
            cmd += ["-starttls", starttls]

        cmd += ["-tls1_3"]

        result = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=3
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

        return {
            "status": "Success" if tls_version else "Failed",
            "tls_version": tls_version.group(1) if tls_version else None,
            "cipher": cipher.group(1) if cipher else None,
            "group": group_val,
            "sigalg": sigalg_val,
            "pqc": classify_pqc(group_val, sigalg_val)
        }

    except subprocess.TimeoutExpired:
        return {"status": "Timeout", "tls_version": None, "cipher": None,
                "group": None, "sigalg": None, "pqc": None}

    except Exception as e:
        return {"status": f"Error: {e}", "tls_version": None,
                "cipher": None, "group": None,
                "sigalg": None, "pqc": None}


# ----------------------------
# Scan Logic (GENERALIZED)
# ----------------------------
def scan_domain(domain):
    print(f"\n🔍 Scanning: {domain}")

    results = []

    mx_records = get_mx(domain)
    hosts = generate_hosts(domain, mx_records)

    # Define scan targets
    scan_plan = [
        ("SMTP", 25, "smtp"),
        ("SMTP", 587, "smtp"),
        ("SMTP_SSL", 465, None),

        ("IMAP", 143, "imap"),
        ("IMAP_SSL", 993, None),

        ("POP3", 110, "pop3"),
        ("POP3_SSL", 995, None),
    ]

    for host in hosts:
        for proto, port, starttls in scan_plan:
            result = run_openssl(host, port, starttls)

            # Only keep meaningful responses
            if result["status"] == "Success":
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
    domain = "tuta.com"
    results = scan_domain(domain)
    print_results(results)