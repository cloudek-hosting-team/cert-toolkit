#!/usr/bin/env bash
# make-csr.sh - create a private key and a CSR with Subject Alternative Names.
# Usage: make-csr.sh -n mail.example.com [-a "autodiscover.example.com www.example.com"]
#                    [-o "Example Ltd"] [-c GB] [-k rsa2048|rsa3072|rsa4096|ec256|ec384] [-d outdir]
# The key never leaves your machine. Send only the .csr file to the certificate authority.
# MIT licence - https://github.com/cloudek-hosting-team/cert-toolkit
set -euo pipefail

usage() { sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-2}"; }

cn="" alt="" org="" country="" keytype="rsa2048" outdir="."
while getopts ":n:a:o:c:k:d:h" opt; do
  case "$opt" in
    n) cn="$OPTARG" ;; a) alt="$OPTARG" ;; o) org="$OPTARG" ;; c) country="$OPTARG" ;;
    k) keytype="$OPTARG" ;; d) outdir="$OPTARG" ;; h) usage 0 ;; *) usage ;;
  esac
done
[[ -n "$cn" ]] || { echo "error: -n common name is required" >&2; usage; }
name_re='^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$'
[[ "$cn" =~ $name_re ]] || { echo "error: '$cn' is not a valid DNS name" >&2; exit 2; }
if [[ -n "$country" && ! "$country" =~ ^[A-Za-z]{2}$ ]]; then echo "error: -c must be a two-letter country code" >&2; exit 2; fi
for n in $alt; do [[ "$n" =~ $name_re ]] || { echo "error: '$n' is not a valid DNS name" >&2; exit 2; }; done

base="${cn/\*/wildcard}"
key="$outdir/$base.key"; csr="$outdir/$base.csr"; cnf="$(mktemp)"
trap 'rm -f "$cnf"' EXIT
[[ -e "$key" ]] && { echo "error: $key already exists; not overwriting" >&2; exit 1; }
mkdir -p "$outdir"

# Subject: escape characters that are special in OpenSSL config values.
esc() { printf '%s' "$1" | sed 's/[\\"]/\\&/g'; }
{
  echo "[req]"; echo "prompt = no"; echo "distinguished_name = dn"; echo "req_extensions = ext"
  echo "[dn]"; echo "CN = \"$(esc "$cn")\""
  [[ -n "$org" ]] && echo "O = \"$(esc "$org")\""
  [[ -n "$country" ]] && echo "C = $(printf '%s' "$country" | tr '[:lower:]' '[:upper:]')"
  echo "[ext]"; echo "subjectAltName = @san"; echo "keyUsage = critical, digitalSignature, keyEncipherment"
  echo "extendedKeyUsage = serverAuth"; echo "[san]"
  i=1; echo "DNS.$i = $cn"
  for n in $alt; do [[ "$n" == "$cn" ]] && continue; i=$((i+1)); echo "DNS.$i = $n"; done
} > "$cnf"

umask 077
case "$keytype" in
  rsa2048|rsa3072|rsa4096) openssl genrsa -out "$key" "${keytype#rsa}" 2>/dev/null ;;
  ec256) openssl ecparam -name prime256v1 -genkey -noout -out "$key" ;;
  ec384) openssl ecparam -name secp384r1 -genkey -noout -out "$key" ;;
  *) echo "error: unknown key type $keytype" >&2; exit 2 ;;
esac
umask 022
openssl req -new -key "$key" -config "$cnf" -sha256 -out "$csr"

echo "Private key: $key (keep this secret; permissions 600)"
echo "CSR:         $csr (send this to the certificate authority)"
echo
openssl req -in "$csr" -noout -subject
openssl req -in "$csr" -noout -text | grep -A1 "Subject Alternative Name" | tail -1 | sed 's/^ */SANs:        /'
