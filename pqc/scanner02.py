# scanner02.py
import subprocess
import re
import dns.resolver

# ----------------------------
# PQC Detection
# ----------------------------

# ----------------------------
# DNS MX Lookup
# ----------------------------
def get_mx(domain):
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        mx = [str(r.exchange).rstrip('.') for r in answers]
        print("MX servers:", mx)
        return mx
    except:
        return []


# ----------------------------
# Provider Mapping (IMPORTANT)
# ----------------------------
def detect_provider(mx_records):
    for mx in mx_records:
        if "google" in mx.lower():
            return {
                "smtp": "smtp.gmail.com",
                "imap": "imap.gmail.com",
                "pop3": "pop.gmail.com"
            }
        if "outlook" in mx.lower() or "microsoft" in mx.lower():
            return {
                "smtp": "smtp.office365.com",
                "imap": "outlook.office365.com",
                "pop3": "outlook.office365.com"
            }
    return None


# ----------------------------
# OpenSSL Scanner
# ----------------------------
def run_openssl(host, port, protocol=None):
    try:
        cmd = ["openssl", "s_client", "-connect", f"{host}:{port}"]

        if protocol:
            cmd += ["-starttls", protocol]

        # KEY FIXES:
        result = subprocess.run(
            cmd,
            input="",                 # send EOF
            capture_output=True,
            text=True,
            timeout=15               # increase timeout slightly
        )

        output = result.stdout + result.stderr

        # Extract fields
        tls_version = re.search(r"Protocol\s*:\s*(TLSv[0-9.]+)", output)
        cipher = re.search(r"Cipher\s*is\s*([A-Z0-9_]+)", output)
        group = re.search(r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)", output)

        return {
            "status": "Success",
            "tls_version": tls_version.group(1) if tls_version else None,
            "cipher": cipher.group(1) if cipher else None,
            "group": group.group(1) if group else None,
            "pqc": classify_pqc(group.group(1) if group else "")
        }

    except subprocess.TimeoutExpired as e:
        return {
            "status": "Timeout (likely waiting for input / filtered)",
            "tls_version": None,
            "cipher": None,
            "group": None,
            "pqc": None
        }

    except Exception as e:
        return {
            "status": f"Error: {str(e)}",
            "tls_version": None,
            "cipher": None,
            "group": None,
            "pqc": None
        }

# ----------------------------
# Main Scanner
# ----------------------------
def scan_domain(domain):
    print(f"\n🔍 Scanning domain: {domain}")

    results = []

    mx_records = get_mx(domain)
    provider = detect_provider(mx_records)

    print("provider: ", provider)

    # ---------------- SMTP ----------------
    if provider:
        print("Detected provider → using known endpoints")

        results.append({
            "protocol": "SMTP",
            "host": provider["smtp"],
            "port": 587,
            **run_openssl(provider["smtp"], 587, "smtp")
        })
    else:
        print("Unknown provider → trying MX (may fail)")

        for mx in mx_records:
            results.append({
                "protocol": "SMTP",
                "host": mx,
                "port": 25,
                **run_openssl(mx, 25, "smtp")
            })

    # ---------------- IMAP ----------------
    if provider:
        results.append({
            "protocol": "IMAP",
            "host": provider["imap"],
            "port": 993,
            **run_openssl(provider["imap"], 993)
        })

    # ---------------- POP3 ----------------
    if provider:
        results.append({
            "protocol": "POP3",
            "host": provider["pop3"],
            "port": 995,
            **run_openssl(provider["pop3"], 995)
        })

    return results


# ----------------------------
# Pretty Print
# ----------------------------
def print_results(results):
    for r in results:
        print("\n---------------------------")
        print(f"{r.get('protocol')} | {r.get('host')}:{r.get('port')}")
        print(f"Status     : {r.get('status')}")
        print(f"TLS Ver    : {r.get('tls_version')}")
        print(f"Cipher     : {r.get('cipher')}")
        print(f"Key Exchange: {r.get('group')}")
        print(f"PQC Status : {r.get('pqc')}")


# ----------------------------
# Run
# ----------------------------
if __name__ == "__main__":
    domain = "iitjammu.ac.in"
    results = scan_domain(domain)
    print_results(results)