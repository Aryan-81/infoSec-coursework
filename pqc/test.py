import subprocess
import dns.resolver

def probe_pqc(host, port, mode="starttls"):
    """
    Probes an SMTP server for Hybrid PQC (X25519 + Kyber768) support.
    """
    # Use the group name for ML-KEM/Kyber hybrid
    pqc_group = "x25519_kyber768"
    
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-groups", pqc_group, "-brief"]
    
    if mode == "starttls":
        cmd += ["-starttls", "smtp"]

    try:
        # We send 'QUIT' to close the SMTP session immediately after the handshake
        process = subprocess.run(
            cmd, input=b"QUIT\n", capture_output=True, timeout=5
        )
        output = process.stdout.decode() + process.stderr.decode()
        
        # Check if the handshake actually used the PQC group
        if "Key Exchange: x25519_kyber768" in output or "Temp Key: x25519_kyber768" in output:
            return "✅ PQC ACTIVE"
        elif "CONNECTION ESTABLISHED" in output:
            return "⚠️ SECURE (But Classical Only)"
        else:
            return "❌ FAILED (No PQC Support)"
            
    except Exception:
        return "🚫 UNREACHABLE"

def check_service(domain):
    print(f"\n--- Checking {domain} ---")
    try:
        # 1. Get MX Records (For Port 25)
        mx_targets = [str(r.exchange).rstrip('.') for r in dns.resolver.resolve(domain, 'MX')]
        primary_mx = mx_targets[0]
        
        # 2. Check all common SMTP ports
        # Port 25 (Server-to-Server)
        print(f"Port 25  (MX: {primary_mx}): {probe_pqc(primary_mx, 25, 'starttls')}")
        
        # Port 587 (Submission - often uses the domain name directly or 'smtp.domain.com')
        print(f"Port 587 (Submission): {probe_pqc(f'smtp.{domain}', 587, 'starttls')}")
        
        # Port 465 (SMTPS - Implicit TLS)
        print(f"Port 465 (SMTPS):      {probe_pqc(f'smtp.{domain}', 465, 'implicit')}")
        
    except Exception as e:
        print(f"Error resolving {domain}: {e}")

domains = ["gmail.com", "outlook.com", "tuta.com"] # Tuta is a known PQC pioneer
for d in domains:
    check_service(d)