#!/usr/bin/env bash
# check-chain.sh - check that a server sends a complete, valid certificate chain
# and that the certificate covers the name you connect to.
# Usage: check-chain.sh host[:port] [servername]
# Examples: check-chain.sh www.example.com
#           check-chain.sh mail.example.com:443
# MIT licence - https://github.com/cloudek-hosting-team/cert-toolkit
set -euo pipefail

[[ $# -ge 1 ]] || { sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
target="$1"; host="${target%%:*}"; port="${target##*:}"; [[ "$port" == "$target" ]] && port=443
sni="${2:-$host}"

out=$(openssl s_client -connect "$host:$port" -servername "$sni" -showcerts </dev/null 2>&1) || true
if ! grep -q -- '-----BEGIN CERTIFICATE-----' <<<"$out"; then
  echo "FAIL  could not get a certificate from $host:$port"; exit 1
fi

count=$(grep -c -- '-----BEGIN CERTIFICATE-----' <<<"$out")
verify=$(grep -m1 -E 'Verify return code|Verification' <<<"$out" | sed 's/^ *//')
echo "Server:        $host:$port (SNI $sni)"
echo "Certificates:  $count sent by the server"
grep -E '^ *[0-9]+ s:' <<<"$out" | sed 's/^ */  /'

leaf=$(sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p;/-----END CERTIFICATE-----/q' <<<"$out")
sans=$(openssl x509 -noout -text <<<"$leaf" | grep -A1 'Subject Alternative Name' | tail -1 | tr -d ' ')

rc=0
if grep -q 'Verify return code: 0 (ok)' <<<"$out"; then
  echo "PASS  chain verifies against this machine's trusted roots"
  issuer=$(openssl x509 -noout -issuer <<<"$leaf" | sed 's/^issuer= *//')
  subject=$(openssl x509 -noout -subject <<<"$leaf" | sed 's/^subject= *//')
  if (( count == 1 )) && [[ "$issuer" != "$subject" ]]; then
    echo "WARN  the server sends no intermediate certificate. It verified here only because this"
    echo "      machine already has the intermediate; many clients do not. Install the full chain."
    rc=1
  fi
else
  echo "FAIL  chain does not verify: $verify"; rc=1
  (( count == 1 )) && echo "      Only one certificate was sent: the intermediate is probably missing. Install the full chain on the server."
fi

match=1
IFS=',' read -r -a names <<<"$sans"
for n in "${names[@]}"; do
  n="${n#DNS:}"
  base="${n#\*.}"
  if [[ "$n" == "$sni" ]]; then match=0
  elif [[ "$n" == \*.* && "$sni" == *."$base" && "${sni%."$base"}" != *.* ]]; then match=0; fi   # wildcard covers one label
done
if (( match == 0 )); then echo "PASS  certificate covers $sni"; else echo "FAIL  certificate does not list $sni (SANs: ${sans:-none})"; rc=1; fi

end=$(openssl x509 -noout -enddate <<<"$leaf" | cut -d= -f2)
echo "INFO  expires $end"
exit $rc
