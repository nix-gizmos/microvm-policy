# egress-report — summarize or live-watch an agent-vm egress capture.
#
# Input is the pcap that QEMU's filter-dump object writes when the launcher
# runs with EGRESS_POLICY=monitor or =alert (see mkRunnerScript in agent-vm's
# flake.nix).
# This is observation only: nothing in here can block traffic. Attribution
# comes from DNS queries/answers and TLS SNI, so traffic to a hardcoded IP —
# or with an encrypted ClientHello — shows up under "no observed hostname"
# rather than by name.
#
# Usage:
#   egress-report summarize <pcap> [--allowlist FILE]
#   egress-report follow <pcap> --allowlist FILE --alerts FILE
#   egress-report verdict <audit.jsonl>
#
# summarize prints a report to stdout; with --allowlist it appends a
# violations section and exits 2 when any observed hostname matched no entry.
# follow tails a growing capture and appends one line per newly seen
# off-allowlist hostname to the alerts file; it runs until killed.
#
# verdict reads the egress proxy's JSONL audit log (the sealed modes, not a
# pcap) and judges a run: clean when every decision is an allowed request to
# a model-API endpoint — nothing else left the VM, or even tried to. Exits 0
# clean, printing one line; 2 not clean, the line then the other decisions,
# counted; 65 when a line is not a proxy decision (a truncated or foreign
# log is no evidence of anything); 66 when there is no log. An empty log is
# clean: the proxy saw no traffic at all. A log that reached the proxy's
# size cap (its audit_log_capped line) is not clean: what came after the cap
# is not in it.
#
# Allowlist format: one domain per line, '#' starts a comment. An entry
# matches itself and every subdomain. A leading '*.' and a ':port' suffix
# are tolerated and ignored.
#
# Packaged with pkgs.writeShellApplication (flake.nix), which provides
# `set -euo pipefail` and puts tshark/gawk/jq/coreutils on PATH.

usage() {
  echo "usage: egress-report summarize <pcap> [--allowlist FILE]" >&2
  echo "       egress-report follow <pcap> --allowlist FILE --alerts FILE" >&2
  echo "       egress-report verdict <audit.jsonl>" >&2
  exit 64
}

[ $# -ge 2 ] || usage
mode="$1"
pcap="$2"
shift 2

allowlist=""
alerts=""
while [ $# -gt 0 ]; do
  case "$1" in
    --allowlist) allowlist="${2:?--allowlist needs a file}"; shift 2 ;;
    --alerts)    alerts="${2:?--alerts needs a file}";       shift 2 ;;
    *) usage ;;
  esac
done

# One tshark pass emits pipe-separated typed fields; gawk does the rest.
# '|' cannot occur in a hostname, so the separator is safe. ICMP/ICMPv6 is
# excluded everywhere: an unreachable error embeds the original packet's
# headers, and tshark would extract those as if a second connection existed.
FIELDS=(
  -T fields -E separator='|' -E occurrence=a
  -e dns.flags.response -e dns.qry.name -e dns.a -e dns.aaaa
  -e tls.handshake.extensions_server_name
  -e ip.dst -e ipv6.dst -e tcp.dstport -e udp.dstport
)
FILTER='!icmp && !icmpv6 && (dns || tls.handshake.extensions_server_name || (tcp.flags.syn == 1 && tcp.flags.ack == 0) || udp)'

# Shared gawk prelude: allowlist loading and matching. `have_allow` guards
# everything, so without -v allowfile all hostnames count as allowed.
AWK_LIB='
function norm(d) { d = tolower(d); sub(/\.$/, "", d); return d }
# Resolver meta-traffic, not egress: single-label names (the guest resolving
# its own hostname) and reverse lookups.
function is_local_name(d) { return d !~ /\./ || d ~ /\.arpa$/ }
# An IPv6 address as eight lowercase hextets without leading zeros
# ("fec0:0:0:0:0:0:0:2"), so any text form of one address compares equal:
# "::" anywhere, leading zeros, upper case, an embedded dotted quad, a zone.
# tshark prints the RFC 5952 form, but nothing below should depend on it.
# Returns "" for anything that does not parse.
function v6_expand(a,   s, i, g, head, tail, nh, nt, out, q) {
  if (a in v6cache) return v6cache[a]
  s = tolower(a); sub(/%.*/, "", s)
  if (s ~ /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
    # Last 32 bits written as a dotted quad: turn them into two hextets.
    split(substr(s, match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)), q, ".")
    s = substr(s, 1, RSTART - 1) sprintf("%x:%x", q[1] * 256 + q[2], q[3] * 256 + q[4])
  }
  if ((i = index(s, "::")) > 0) {
    head = substr(s, 1, i - 1); tail = substr(s, i + 2)
    if (index(tail, "::")) return v6cache[a] = ""
    nh = (head == "" ? 0 : split(head, g, ":"))
    nt = (tail == "" ? 0 : split(tail, g, ":"))
    if (nh + nt > 7) return v6cache[a] = ""
    s = head
    for (i = nh + nt; i < 8; i++) s = s (s == "" ? "" : ":") "0"
    if (tail != "") s = s ":" tail
  }
  if (split(s, g, ":") != 8) return v6cache[a] = ""
  out = ""
  for (i = 1; i <= 8; i++) {
    if (g[i] !~ /^[0-9a-f]+$/ || length(g[i]) > 4) return v6cache[a] = ""
    out = out (i > 1 ? ":" : "") sprintf("%x", strtonum("0x" g[i]))
  }
  return v6cache[a] = out
}
# slirp defaults: guest v4 10.0.2.15, guest v6 inside fec0::/64 (SLAAC under
# slirp, fec0::15 under passt) — except the gateway fec0::2 and the resolver
# fec0::3, which are destinations. A packet whose destination is the guest
# is inbound and counts nothing.
function is_guest(a,   e) {
  if (a !~ /:/) return a == "10.0.2.15"
  e = v6_expand(a)
  return e ~ /^fec0:0:0:0:/ && e != "fec0:0:0:0:0:0:0:2" && e != "fec0:0:0:0:0:0:0:3"
}
# The gateway, 10.0.2.2 or fec0::2: slirp (and passt) hand a connection to it
# to the host loopback, so it reaches services listening on the host.
function is_host(a) {
  if (a !~ /:/) return a == "10.0.2.2"
  return v6_expand(a) == "fec0:0:0:0:0:0:0:2"
}
# Link-local and multicast destinations never leave the link (fe80::/10,
# ff00::/8, 224.0.0.0/4, the v4 broadcast): DHCPv6, router and neighbour
# discovery, SSDP. Not egress. 169.254.0.0/16 is not among them: the cloud
# metadata service lives there, and a flow to it is worth seeing.
function is_link_scope(a,   e) {
  if (a !~ /:/) return a ~ /^(22[4-9]|23[0-9])\./ || a == "255.255.255.255"
  e = v6_expand(a)
  return e ~ /^fe[89ab][0-9a-f]:/ || e ~ /^ff[0-9a-f][0-9a-f]:/
}
function destkey(a, port) { return (a ~ /:/ ? "[" a "]" : a) ":" port }
function strippat(p) {
  sub(/#.*/, "", p); gsub(/[ \t\r]/, "", p)
  sub(/^\*\./, "", p); sub(/:[0-9]+$/, "", p)
  return norm(p)
}
function allowed(d,   p, suf) {
  if (!have_allow) return 1
  if (d in allowcache) return allowcache[d]
  for (p in pat) {
    suf = "." p
    if (d == p || substr(d, length(d) - length(suf) + 1) == suf)
      return allowcache[d] = 1
  }
  return allowcache[d] = 0
}
BEGIN {
  FS = "|"
  HOSTLABEL = "  — the gateway (host loopback under slirp)"
  if (allowfile != "") {
    have_allow = 1
    while ((getline _l < allowfile) > 0) {
      _l = strippat(_l)
      if (_l != "") pat[_l] = 1
    }
    close(allowfile)
  }
}
'

# shellcheck disable=SC2016 # awk source, not shell — $N must stay literal
SUMMARIZE_AWK='
{
  resp = $1; qname = $2; arecs = $3 "," $4; sni = $5
  ip = ($6 != "" ? $6 : $7); tport = $8; uport = $9
  if (sni != "") {
    n = split(sni, a, ",")
    for (i = 1; i <= n; i++) {
      d = norm(a[i]); if (d == "") continue
      snicount[d]++; seen[d] = 1
      if (ip != "") byip[ip] = d
    }
  } else if (qname != "") {
    if (resp == "1" || resp == "True") {
      # DNS answer: remember address-to-name (A and AAAA), for attributing
      # raw flows.
      q = norm(qname)
      n = split(arecs, a, ",")
      for (i = 1; i <= n; i++) if (a[i] != "") byip[a[i]] = q
    } else {
      n = split(qname, a, ",")
      for (i = 1; i <= n; i++) {
        d = norm(a[i]); if (d == "" || is_local_name(d)) continue
        dnscount[d]++; seen[d] = 1
      }
    }
  } else if (tport != "" && ip != "" && !is_guest(ip) && !is_link_scope(ip)) {
    tcpdst[destkey(ip, tport)]++; dstip[destkey(ip, tport)] = ip
  } else if (uport != "" && ip != "" && !is_guest(ip) && !is_link_scope(ip)) {
    # DNS is counted above; DHCP, DHCPv6 and mDNS are local noise, not egress.
    if (uport != 53 && uport != 67 && uport != 68 && uport != 546 && uport != 547 && uport != 5353) {
      udpdst[destkey(ip, uport)]++; dstip[destkey(ip, uport)] = ip
    }
  }
}
function section(title, arr,   k, any) {
  print title
  PROCINFO["sorted_in"] = "@val_num_desc"
  for (k in arr) { printf "  %6d  %s\n", arr[k], k; any = 1 }
  if (!any) print "  (none)"
  print ""
}
END {
  section("domains queried (DNS):", dnscount)
  section("TLS connections by SNI:", snicount)
  # Raw flows whose address resolves to nothing we saw a name for. A flow to
  # the host is listed whatever name it had, and labelled as such: it is the
  # one destination a reader most needs to notice.
  for (k in tcpdst) {
    if (is_host(dstip[k])) tcporphan[k HOSTLABEL] = tcpdst[k]
    else if (!(dstip[k] in byip)) tcporphan[k] = tcpdst[k]
  }
  for (k in udpdst) {
    if (is_host(dstip[k])) udporphan[k HOSTLABEL] = udpdst[k]
    else if (!(dstip[k] in byip)) udporphan[k] = udpdst[k]
  }
  section("TCP destinations with no observed hostname:", tcporphan)
  section("UDP destinations with no observed hostname (DNS/DHCP/mDNS excluded):", udporphan)
  if (have_allow) {
    print "allowlist violations:"
    nviol = 0
    PROCINFO["sorted_in"] = "@ind_str_asc"
    for (d in seen) if (!allowed(d)) { printf "  %s\n", d; nviol++ }
    if (!nviol) {
      print "  (none)"
    } else {
      print ""
      print "  allow a domain for the next launch with EGRESS_ALLOW=<domain>[,...],"
      print "  a line in the EGRESS_ALLOWLIST file, or launch with EGRESS_POLICY=open."
    }
    if (nviol) exit 2
  }
}
'

# shellcheck disable=SC2016 # awk source, not shell — $N must stay literal
FOLLOW_AWK='
{
  n = split($2 "," $5, a, ",")
  for (i = 1; i <= n; i++) {
    d = norm(a[i])
    if (d == "" || is_local_name(d) || d in reported) continue
    reported[d] = 1
    if (!allowed(d)) {
      printf "%s egress-alert: %s is not in the allowlist (EGRESS_ALLOW=%s allows it on the next launch)\n", \
        strftime("%Y-%m-%dT%H:%M:%S%z"), d, d >> alerts
      fflush(alerts)
    }
  }
}
'

# The audit log, one slog JSON object per line (proxy.go, Proxy.log). Lines
# are read raw, so one that is not JSON is reported by number rather than
# aborting the parse. The first output line is the outcome for the shell;
# the rest is the report. The grouping key names what was asked for: host
# and port for a tunnel or plain-HTTP request, host and path for a model-API
# one (whose port is always 0). A record is a decision only with every field
# typed as the proxy writes it; anything else is INVALID, never a destination.
# shellcheck disable=SC2016 # jq source, not shell — $x must stay literal
VERDICT_JQ='
def key: "\(.decision) \(.kind) \(.host)\(if .port > 0 then ":\(.port)" else "" end)\(if .kind == "api" then .path else "" end)";
def is_decision: type == "object" and .msg == "decision"
  and (.kind | type) == "string" and (.decision | type) == "string" and (.host | type) == "string"
  and (.port | type) == "number" and (.path | type) == "string";
def is_capped: type == "object" and .msg == "audit_log_capped" and (.maxBytes | type) == "number";
[inputs] | to_entries | map({n: (.key + 1), j: (.value | try fromjson catch null)}) as $r
| [$r[] | select(.j | (is_decision or is_capped) | not) | .n] as $bad
| [$r[] | .j | select(is_capped) | .maxBytes] as $capped
| [$r[] | .j | select(is_decision)] as $d
| ([$d[] | select(.kind == "api" and .decision == "allow")] | length) as $api
| [$d[] | select((.kind == "api" and .decision == "allow") | not)] as $other
| if ($bad | length) > 0 then
    "invalid",
    "egress verdict: INVALID — \($bad | length) line(s) are not proxy decisions (first: line \($bad[0]))"
  elif ($other | length) > 0 or ($capped | length) > 0 then
    "dirty",
    "egress verdict: NOT CLEAN — \($other | length) decision(s) other than an allowed model-API request; \($api) model-API request(s) allowed",
    (if ($capped | length) > 0 then
       "  the audit log reached its cap of \($capped[0]) bytes: the decisions after it were not written"
     else empty end),
    ($other | group_by(key) | sort_by(-length, (.[0] | key))[]
     | "  \(length | tostring | (" " * (6 - length)) + .)  \(.[0] | key)")
  else
    "clean",
    "egress verdict: clean — \($api) model-API request(s), no other egress"
  end
'

case "$mode" in
  verdict)
    { [ -z "$allowlist" ] && [ -z "$alerts" ]; } || usage
    log="$pcap"
    if [ ! -f "$log" ]; then
      echo "error: no audit log at $log" >&2
      exit 66
    fi
    # jq's own failures must not pass for an outcome: its exit 2 is not ours.
    if ! report="$(jq -nRr "$VERDICT_JQ" < "$log")"; then
      echo "error: cannot read the audit log at $log" >&2
      exit 65
    fi
    outcome="${report%%$'\n'*}"
    printf '%s\n' "${report#*$'\n'}"
    case "$outcome" in
      clean)   exit 0 ;;
      dirty)   exit 2 ;;
      *)       exit 65 ;;
    esac
    ;;
  summarize)
    [ -z "$alerts" ] || usage
    if [ ! -f "$pcap" ]; then
      echo "error: no capture at $pcap" >&2
      exit 66
    fi
    echo "egress report — $(basename "$pcap")"
    echo ""
    # gawk's `exit 2` (allowlist violations) propagates as this script's
    # exit code via pipefail.
    tshark -r "$pcap" -Y "$FILTER" "${FIELDS[@]}" \
      | gawk -v allowfile="$allowlist" "$AWK_LIB$SUMMARIZE_AWK"
    ;;
  follow)
    { [ -n "$allowlist" ] && [ -n "$alerts" ]; } || usage
    : >> "$alerts"
    # The capture may not exist yet when this starts: tail -F retries until
    # QEMU creates it. tshark reads the pcap stream from the pipe; -l makes
    # it emit per packet, and DNS responses/raw flows are filtered out here
    # since only query names and SNI can be matched against the allowlist.
    tail -c +1 -F "$pcap" 2>/dev/null \
      | tshark -r - -l -Y '!icmp && !icmpv6 && (dns.flags.response == 0 || tls.handshake.extensions_server_name)' "${FIELDS[@]}" 2>/dev/null \
      | gawk -v allowfile="$allowlist" -v alerts="$alerts" "$AWK_LIB$FOLLOW_AWK"
    ;;
  *)
    usage
    ;;
esac
