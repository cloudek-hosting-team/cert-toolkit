#!/usr/bin/env bash
# pfx-to-pem.sh - split a .pfx/.p12 file into PEM files: certificate, chain and private key.
# Usage: pfx-to-pem.sh file.pfx [outdir]
# You are asked for the PFX password by OpenSSL; it is never stored or printed.
# The key is written unencrypted with permissions 600: protect or delete it when done.
# MIT licence - https://github.com/cloudek-hosting-team/cert-toolkit
set -euo pipefail

[[ $# -ge 1 && -f "$1" ]] || { sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
pfx="$1"; outdir="${2:-.}"; base="$(basename "${pfx%.*}")"
mkdir -p "$outdir"
cert="$outdir/$base.crt"; chain="$outdir/$base.chain.pem"; key="$outdir/$base.key"
for f in "$cert" "$chain" "$key"; do [[ -e "$f" ]] && { echo "error: $f already exists; not overwriting" >&2; exit 1; }; done

# OpenSSL 3 needs -legacy for older PFX files (RC2/3DES); try without first, then with.
legacy=()
read -r -s -p "PFX password: " PFXPASS; echo
export PFXPASS
if ! openssl pkcs12 -in "$pfx" -nokeys -passin env:PFXPASS -noout 2>/dev/null; then
  if openssl pkcs12 -help 2>&1 | grep -q -- '-legacy' && openssl pkcs12 -legacy -in "$pfx" -nokeys -passin env:PFXPASS -noout 2>/dev/null; then
    legacy=(-legacy)
  else
    unset PFXPASS; echo "error: could not open $pfx (wrong password or not a PFX file)" >&2; exit 1
  fi
fi

openssl pkcs12 ${legacy[@]+"${legacy[@]}"} -in "$pfx" -passin env:PFXPASS -clcerts -nokeys 2>/dev/null | sed -n '/-----BEGIN/,/-----END/p' > "$cert"
openssl pkcs12 ${legacy[@]+"${legacy[@]}"} -in "$pfx" -passin env:PFXPASS -cacerts -nokeys 2>/dev/null | sed -n '/-----BEGIN/,/-----END/p' > "$chain"
( umask 077; openssl pkcs12 ${legacy[@]+"${legacy[@]}"} -in "$pfx" -passin env:PFXPASS -nocerts -nodes 2>/dev/null | sed -n '/-----BEGIN/,/-----END/p' > "$key" )
unset PFXPASS

[[ -s "$chain" ]] || { rm -f "$chain"; chain="(none in the PFX)"; }
echo "Certificate: $cert"
echo "Chain:       $chain"
echo "Private key: $key (unencrypted, permissions 600)"
openssl x509 -in "$cert" -noout -subject -enddate
