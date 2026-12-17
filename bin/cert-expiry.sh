#!/usr/bin/env bash
# cert-expiry.sh - show when TLS certificates expire, from live servers or files.
# Usage: cert-expiry.sh [-w days] host[:port] ... | file.crt ...
#   -w days  exit 1 if any certificate expires within this many days (default 30)
# Examples: cert-expiry.sh www.example.com mail.example.com:465 ./site.crt
# MIT licence - https://github.com/cloudek-hosting-team/cert-toolkit
set -euo pipefail

warn=30
while getopts ":w:h" opt; do
  case "$opt" in w) warn="$OPTARG" ;; h) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;; *) exit 2 ;; esac
done
shift $((OPTIND-1))
[[ $# -ge 1 ]] || { sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ "$warn" =~ ^[0-9]+$ ]] || { echo "error: -w needs a number of days" >&2; exit 2; }

epoch() {  # parse "Mar  1 12:00:00 2027 GMT" on GNU or BSD date
  date -u -d "$1" +%s 2>/dev/null || date -u -j -f "%b %e %T %Y %Z" "$1" +%s
}

status=0
now=$(date -u +%s)
printf '%-40s %-12s %6s  %s\n' "TARGET" "EXPIRES" "DAYS" "SUBJECT"
for target in "$@"; do
  if [[ -f "$target" ]]; then
    pem=$(cat "$target")
  else
    host="${target%%:*}"; port="${target##*:}"; [[ "$port" == "$target" ]] && port=443
    pem=$(openssl s_client -connect "$host:$port" -servername "$host" </dev/null 2>/dev/null | sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p;/-----END CERTIFICATE-----/q') || true
  fi
  if [[ -z "$pem" ]]; then
    printf '%-40s %s\n' "$target" "ERROR: no certificate (unreachable, or not TLS on that port)"; status=1; continue
  fi
  end=$(printf '%s\n' "$pem" | openssl x509 -noout -enddate | cut -d= -f2)
  subj=$(printf '%s\n' "$pem" | openssl x509 -noout -subject | sed 's/^subject= *//')
  days=$(( ($(epoch "$end") - now) / 86400 ))
  printf '%-40s %-12s %6s  %s\n' "$target" "$(date -u -d "@$(epoch "$end")" +%F 2>/dev/null || date -u -r "$(epoch "$end")" +%F)" "$days" "$subj"
  (( days <= warn )) && status=1
done
exit $status
