import functions as fs

TestDomains = [
    "iitjammu.ac.in", "gmail.com", "outlook.com",
    "zoho.com", "iitk.ac.in", "yahoo.com", "rediffmail.com"
]

# Protocol scan plan: (label, port, starttls_protocol)
# starttls=None means implicit TLS (SSL)
SCAN_PLAN = [
    ("SMTP",     25,  "smtp"),
    ("SMTP",     587, "smtp"),
    ("SMTP_SSL", 465, None),
    ("IMAP",     143, "imap"),
    ("IMAP_SSL", 993, None),
    ("POP3",     110, "pop3"),
    ("POP3_SSL", 995, None),
]

all_results = []

for domain in TestDomains:
    print(f"\n{'='*60}")
    print(f"🔍 Domain: {domain}")
    print(f"{'='*60}")

    mx_records = fs.get_mx(domain)
    hosts = fs.generate_candidate_hosts(domain, mx_records)

    print(f"Candidate hosts: {hosts}")

    domain_results = []
    for host in hosts:
        for proto_label, port, starttls in SCAN_PLAN:
            print(f"  Testing {host}:{port} ({proto_label}) ...")
            result = fs.run_openssl(host, port, starttls)
            if result["status"] == "Success":
                entry = {
                    "domain": domain,
                    "protocol": proto_label,
                    "host": host,
                    "port": port,
                    **result
                }
                domain_results.append(entry)
                print(f"    ✓ TLS {result['tls_version']} | Cipher {result['cipher']} | Group {result['group']} | {result['pqc']}")
            else:
                print(f"    ✗ {result['status']}")

    all_results.extend(domain_results)
    print("-"*60)

# Final summary
print("\n\n" + "="*80)
print("PQC DETECTION SUMMARY")
print("="*80)

pqc_found = [r for r in all_results if "Hybrid" in r["pqc"] or "PQC" in r["pqc"]]
if pqc_found:
    print("\n✅ PQC / Hybrid cryptography detected on:")
    for r in pqc_found:
        print(f"   {r['host']}:{r['port']} ({r['protocol']})")
        print(f"     Cipher: {r['cipher']}")
        print(f"     Key Exchange: {r['group']}")
        print(f"     Signature: {r['sigalg']}")
        print(f"     Status: {r['pqc']}\n")
else:
    print("\n❌ No PQC / Hybrid cryptography detected.")
    print("   (Expected for most email servers in 2026)")

# Show all successful connections
print("\n📋 All successful TLS connections:")
for r in all_results:
    print(f"   {r['host']}:{r['port']:3d} {r['protocol']:10} TLS {r['tls_version']:8} {r['cipher']:25} {r['pqc']}")