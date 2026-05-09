# PQC (Post-Quantum Cryptography) Readiness Scanner

This repository contains tools designed to scan domains and mail servers (SMTP, IMAP, POP3) to evaluate their readiness for Post-Quantum Cryptography (PQC). It analyzes the negotiated TLS 1.3 key exchange groups and signature algorithms to detect if a server supports classical cryptography, PQC algorithms, or hybrid (Classical + PQC) cryptography.

## Overview

The scanner uses `openssl s_client` to initiate TLS 1.3 handshakes with target servers and parses the resulting output. It specifically looks for post-quantum algorithms such as:
`kyber`, `mlkem`, `pqc`, `dilithium`, `falcon`, `hqc`, `mldsa`, and `slhdsa`.

## Dependencies

- Python 3.x
- `dnspython` (for DNS MX resolution)
- `openssl` (must be installed on the system and accessible in the system PATH)

## Usage

**Single Domain Scan:**
Run the individual protocol scanner and specify the target domain within the script's main execution block.

```bash
python3 mail-protocol-scanner.py
```

**Batch Scan:**
Run the batch scanner to process domains from your input CSV file.

```bash
python3 temp.py
```

_(By default, `temp.py` processes domains from `sample.csv` and outputs to `output.csv`)_

## CSV Input Format (`input_domains.csv`)

The batch scanner expects a CSV format containing the domain and a status string representing which protocols to scan:

```csv
domain,status
example.com,"(1,1,1)"
```

_(Where status flags represent SMTP, IMAP, and POP3 respectively)_

## Interpreting Results

- **Classical**: Uses traditional algorithms (e.g., ECDHE, RSA) and is vulnerable to quantum attacks.
- **Hybrid (Classical + PQC)**: Combines a classical algorithm (like X25519) with a post-quantum algorithm, providing strong security against both traditional and quantum threats.
- **PQC**: Purely post-quantum algorithms negotiated.
