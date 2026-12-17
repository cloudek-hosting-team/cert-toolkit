# cert-toolkit

Four small OpenSSL scripts for the certificate jobs that come up on every Exchange, IIS, VPN or web server renewal:

| Script | What it does |
|---|---|
| [`make-csr.sh`](bin/make-csr.sh) | Creates a private key and a CSR with Subject Alternative Names (RSA 2048/3072/4096 or EC P-256/P-384). The key stays on your machine with permissions 600; it never overwrites an existing key. |
| [`pfx-to-pem.sh`](bin/pfx-to-pem.sh) | Splits a `.pfx` / `.p12` into certificate, chain and key PEM files. Asks for the password at a prompt (never on the command line), and handles older PFX files that need `-legacy` on OpenSSL 3. |
| [`cert-expiry.sh`](bin/cert-expiry.sh) | Shows expiry dates for live servers (`host[:port]`) and certificate files. Exits 1 if any expire within `-w` days, so it works in cron or CI. |
| [`check-chain.sh`](bin/check-chain.sh) | Connects to a server and checks the chain verifies, warns when the server sends no intermediate certificate, and checks the certificate covers the name (including wildcard rules). |

All scripts are plain Bash plus the `openssl` command, and work on Linux and macOS (OpenSSL 1.1, 3.x or LibreSSL).

## Examples

```bash
# Key + CSR for an Exchange or web server, three names
bin/make-csr.sh -n mail.example.com -a "autodiscover.example.com www.example.com" -o "Example Ltd" -c GB

# EC key for a wildcard
bin/make-csr.sh -n '*.example.com' -k ec256

# PFX from Windows to PEM for nginx, Apache or a load balancer
bin/pfx-to-pem.sh ./exported.pfx ./pem

# Which certificates expire in the next 30 days?
bin/cert-expiry.sh -w 30 www.example.com mail.example.com:443 vpn.example.com:8443 ./old.crt

# Is the chain complete and does the name match?
bin/check-chain.sh www.example.com
```

Sample `check-chain.sh` output against a test server that sends no intermediate:

```text
Server:        incomplete-chain.badssl.com:443 (SNI incomplete-chain.badssl.com)
Certificates:  1 sent by the server
  0 s:/CN=*.badssl.com
PASS  chain verifies against this machine's trusted roots
WARN  the server sends no intermediate certificate. It verified here only because this
      machine already has the intermediate; many clients do not. Install the full chain.
PASS  certificate covers incomplete-chain.badssl.com
```

## Safety notes

- Private keys are created with permissions 600 and are never printed. Send only the `.csr` to your certificate authority.
- `pfx-to-pem.sh` writes the key **unencrypted** so servers can read it. Protect it, and delete copies you do not need.
- Nothing is uploaded anywhere. `cert-expiry.sh` and `check-chain.sh` only open a TLS connection to the hosts you name.

## Tested

On macOS with LibreSSL 3.3.6: CSRs with SANs, RSA and EC keys, a wildcard, input validation and refusal to overwrite; PFX split with the key matching the certificate and a wrong password rejected; expiry for files, live hosts and an unreachable host; chain checks against a good chain, a missing intermediate and a wrong host name.

## Prefer a browser?

The [Engineer Workspace](https://www.cloudekhosting.com/workspace.html) does this in your browser, with no files uploaded: generate a CSR, add the issued certificate and CA chain, and convert to PFX, CER, CRT or P7B. It can also get a free Let's Encrypt certificate (wildcards included) with the private key made in the browser. More free tools: [cloudekhosting.com/tools](https://www.cloudekhosting.com/tools.html).

## Licence

MIT. See [LICENSE](LICENSE). Maintained by [Cloudek](https://www.cloudekhosting.com).
