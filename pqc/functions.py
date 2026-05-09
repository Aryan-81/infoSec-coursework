import subprocess
import re
import dns.resolver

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

def get_mx(domain):
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        return sorted([str(r.exchange).rstrip('.') for r in answers])
    except:
        return []

def generate_candidate_hosts(domain, mx_records):
    """Return a list of hosts to scan: MX records + common mail subdomains."""
    hosts = set(mx_records)
    prefixes = ["smtp", "mail", "imap", "pop", "pop3"]
    for p in prefixes:
        hosts.add(f"{p}.{domain}")
    # Also add the domain itself (sometimes it's an A record)
    hosts.add(domain)
    return list(hosts)

def run_openssl(host, port, starttls=None):
    """
    Run openssl s_client with optional STARTTLS and TLS 1.3.
    Returns dict with tls_version, cipher, group, sigalg, pqc status.
    """
    try:
        cmd = ["openssl", "s_client", "-connect", f"{host}:{port}"]
        if starttls:
            cmd += ["-starttls", starttls]
        cmd += ["-tls1_3"]   # Force TLS 1.3 to catch PQC hybrid groups

        result = subprocess.run(
            cmd,
            input="",          # send EOF after handshake
            capture_output=True,
            text=True,
            timeout=5         # 5 seconds is enough
        )

        output = result.stdout + result.stderr

        # Extract fields using same regexes as your working script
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
                "cipher": None, "group": None, "sigalg": None, "pqc": None}