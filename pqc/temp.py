import csv
import subprocess
import re
import dns.resolver
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
from itertools import islice

# ----------------------------
# CONFIG
# ----------------------------
MAX_WORKERS = 50

# ----------------------------
# Thread Lock (for safe writing)
# ----------------------------
write_lock = threading.Lock()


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
            return "Hybrid"
        return "PQC"
    return "Classical"


# ----------------------------
# DNS MX Lookup
# ----------------------------
def get_mx(domain):
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        return [str(r.exchange).rstrip('.') for r in answers]
    except:
        return []


# ----------------------------
# Host Generator
# ----------------------------
def generate_hosts(domain, mx_records):
    hosts = set(mx_records)

    prefixes = [ "smtp", "imap", "pop"]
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
            timeout=30
        )

        output = result.stdout + result.stderr

        tls_version = re.search(r"Protocol\s*:\s*(TLSv[0-9.]+)", output)
        cipher = re.search(r"Cipher\s*:\s*([A-Z0-9_]+)", output) \
              or re.search(r"Cipher\s*is\s*([A-Z0-9_]+)", output)

        group = re.search(r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_\-]+)", output)
        sigalg = re.search(r"Peer signature type:\s*([A-Za-z0-9_\-]+)", output)

        if not group:
            group = re.search(r"Server Temp Key:\s*([A-Za-z0-9_\-]+)", output)

        return {
            "status": "Success" if tls_version else "Failed",
            "tls_version": tls_version.group(1) if tls_version else "",
            "cipher": cipher.group(1) if cipher else "",
            "group": group.group(1) if group else "",
            "sigalg": sigalg.group(1) if sigalg else "",
            "pqc": classify_pqc(
                group.group(1) if group else "",
                sigalg.group(1) if sigalg else ""
            )
        }

    except:
        return {
            "status": "Error",
            "tls_version": "",
            "cipher": "",
            "group": "",
            "sigalg": "",
            "pqc": ""
        }


# ----------------------------
# Task Worker (ONE scan)
# ----------------------------
def scan_task(domain, proto, host, port, starttls):
    res = run_openssl(host, port, starttls)

    # Keep all results, even non-success, so output.csv isn't completely empty
    # if res["status"] != "Success":
    #    return None

    return [
        domain,
        proto,
        host,
        port,
        res["status"],
        res["tls_version"],
        res["cipher"],
        res["group"],
        res["sigalg"],
        res["pqc"]
    ]


# ----------------------------
# Parse status field
# ----------------------------
def parse_status(status_str):
    try:
        nums = [int(x) for x in status_str.strip("()").split(",")]

        # 🔥 KEY FIX
        if nums == [0, 0, 0]:
            return [1, 1, 1]  # scan all

        return nums

    except:
        return [1, 1, 1]

# ----------------------------
# Main Processing (THREADED)
# ----------------------------
def process_csv(input_file, output_file):
    tasks = []

    with open(input_file, newline='') as infile:
        reader = csv.DictReader(infile)

        for row in islice(reader, 50):
            domain = row["domain"]
            flags = parse_status(row["status"])

            mx_records = get_mx(domain)
            hosts = generate_hosts(domain, mx_records)

            scan_plan = []

            if flags[0]:
                scan_plan += [
                    ("SMTP", 25, "smtp"),
                    ("SMTP", 587, "smtp"),
                    ("SMTP_SSL", 465, None)
                ]

            if flags[1]:
                scan_plan += [
                    ("IMAP", 143, "imap"),
                    ("IMAP_SSL", 993, None)
                ]

            if flags[2]:
                scan_plan += [
                    ("POP3", 110, "pop3"),
                    ("POP3_SSL", 995, None)
                ]

            for host in hosts:
                for proto, port, starttls in scan_plan:
                    tasks.append((domain, proto, host, port, starttls))

    print(f"Total scan tasks: {len(tasks)}")

    # ----------------------------
    # Thread Execution
    # ----------------------------
    with open(output_file, "w", newline='') as outfile:
        writer = csv.writer(outfile)

        writer.writerow([
            "domain", "type", "host", "port",
            "status", "tls_version", "cipher",
            "key_exchange", "signature_alg", "pqc_status"
        ])

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = [
                executor.submit(scan_task, *task)
                for task in tasks
            ]

            total_tasks = len(futures)
            completed_tasks = 0

            for future in as_completed(futures):
                completed_tasks += 1
                if completed_tasks % 20 == 0 or completed_tasks == total_tasks:
                    print(f"Completed {completed_tasks}/{total_tasks} scans...")

                result = future.result()

                if result:
                    with write_lock:
                        writer.writerow(result)


# ----------------------------
# Run
# ----------------------------
if __name__ == "__main__":
    process_csv("sample.csv", "output.csv")