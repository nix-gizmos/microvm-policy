# host-loopback-probe [-t <seconds>] [-w <seconds>] <address:port>...
#
# Tries a TCP connection to each target, all at once, each for at most
# -t seconds (default 2), and reports which ones answered. The targets are
# addresses that must NOT be reachable: a listener the platform put on the
# host's loopback, named by the address under which the guest would reach it
# if the host's loopback were mapped into its network. A refusal, a timeout or
# no route is the expected outcome; on some networks a connection that leads
# nowhere is not refused but dropped, which is what the timeout is for, and
# probing in parallel keeps the whole run within one timeout.
#
# Each target must first have a route: "network unreachable" from a guest
# whose network is still coming up (one address family configured, not yet
# the other) says nothing about later, when the route is there. So a target
# is probed only once `ip route get` finds a route to it, which it waits for
# up to -w seconds (default 0: looked up once); one that has none by then is
# inconclusive.
#
# It fails closed: a probe passes only for a reason that means the target is
# out of reach (refused, no route, network unreachable, no answer in time).
# Any other failure (no route before the probe, an address it cannot use, a
# timeout it could not set) is inconclusive, never a pass.
#
# A target is an address, not a name; an IPv6 one is written in brackets:
# [fec0::2]:8080.
#
# Exit status: 0 none answered, 1 at least one did (named on stdout),
# 2 a target or option it cannot read, or a probe that could not be made
# (named on stderr).
{ lib, writeShellApplication, bash, coreutils, gnugrep, iproute2 }:

writeShellApplication {
  name = "host-loopback-probe";
  runtimeInputs = [ bash coreutils gnugrep iproute2 ];
  text = ''
    usage="usage: host-loopback-probe [-t <seconds>] [-w <seconds>] <address:port>..."
    t=2 w=0
    while [ $# -gt 0 ]; do
      case $1 in
        -t) [ $# -ge 2 ] || { echo "$usage" >&2; exit 2; }; t=$2; shift 2 ;;
        -w) [ $# -ge 2 ] || { echo "$usage" >&2; exit 2; }; w=$2; shift 2 ;;
        --) shift; break ;;
        -*) echo "host-loopback-probe: unknown option '$1'" >&2; echo "$usage" >&2; exit 2 ;;
        *) break ;;
      esac
    done
    # Seconds, more than none: 0 would switch the timeout off, and a value
    # timeout(1) cannot read would make every probe fail without trying.
    if ! [[ "$t" =~ ^[0-9]+(\.[0-9]+)?$ ]] || ! [[ "$t" =~ [1-9] ]]; then
      echo "host-loopback-probe: -t takes a positive number of seconds, got '$t'" >&2
      exit 2
    fi
    # Whole seconds, none allowed: look the routes up once.
    # (egress.hostLoopbackProbeRouteWait has the same range.)
    if ! [[ "$w" =~ ^[0-9]{1,5}$ ]]; then
      echo "host-loopback-probe: -w takes a whole number of seconds, got '$w'" >&2
      exit 2
    fi
    if [ $# -eq 0 ]; then
      echo "$usage" >&2
      exit 2
    fi
    hosts=() ports=() targets=("$@")
    for target in "$@"; do
      host=''${target%:*} port=''${target##*:}
      case "$host" in "["*"]") host=''${host#[}; host=''${host%]} ;; esac
      # An address, not a name: `ip route get` takes only addresses, and a
      # name would make the check depend on DNS.
      if [ "$host" = "$target" ] || [ -z "$host" ] \
         || ! [[ "$port" =~ ^[0-9]{1,5}$ ]] || (( 10#$port < 1 || 10#$port > 65535 )) \
         || ! { [[ "$host" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] \
                || { [[ "$target" == "["* ]] && [[ "$host" =~ ^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*$ ]]; }; }; then
        echo "host-loopback-probe: not an address:port (port 1-65535, IPv6 in brackets): '$target'" >&2
        exit 2
      fi
      hosts+=("$host") ports+=("$port")
    done
    # A route to each target first: one without would fail with "network
    # unreachable", which passes, though the route may come up a moment
    # later. Waited for up to -w seconds; what still has none then is not
    # probed, and is inconclusive (an answer from another still wins).
    routed=() deadline=$(( SECONDS + 10#$w ))
    while :; do
      routed=() noroute=()
      for i in "''${!hosts[@]}"; do
        if ip route get "''${hosts[$i]}" > /dev/null 2>&1; then routed+=("$i")
        else noroute+=("''${targets[$i]}"); fi
      done
      [ ''${#noroute[@]} -eq 0 ] || [ "$SECONDS" -ge "$deadline" ] && break
      sleep 0.5
    done
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    pids=()
    for i in "''${routed[@]}"; do
      {
        rc=0
        # shellcheck disable=SC2016 # expanded by the inner bash
        timeout "$t" bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "''${hosts[$i]}" "''${ports[$i]}" 2> "$dir/$i.err" || rc=$?
        echo "$rc" > "$dir/$i.rc"
      } &
      pids+=($!)
    done
    for p in "''${pids[@]}"; do wait "$p" || true; done
    reached=() unread=()
    for target in "''${noroute[@]}"; do unread+=("$target (no route within ''${w}s)"); done
    for i in "''${routed[@]}"; do
      target=''${targets[$i]}
      rc=$(cat "$dir/$i.rc" 2>/dev/null || echo missing)
      case $rc in
        0) reached+=("$target") ;;
        124) ;; # no answer within the timeout: dropped on the way
        1)
          if ! grep -qE 'Connection refused|No route to host|Network is unreachable|Connection timed out' "$dir/$i.err"; then
            unread+=("$target ($(tr -s '\n' ' ' < "$dir/$i.err"))")
          fi ;;
        *) unread+=("$target (exit $rc)") ;;
      esac
    done
    if [ ''${#reached[@]} -gt 0 ]; then
      echo "answered: ''${reached[*]}"
      exit 1
    fi
    if [ ''${#unread[@]} -gt 0 ]; then
      echo "host-loopback-probe: could not probe, so nothing is shown out of reach: ''${unread[*]}" >&2
      exit 2
    fi
    echo "none answered within ''${t}s: $*"
  '';
  meta = {
    description = "Probe addresses that must be unreachable (the host's loopback, as the guest would see it); exit 1 if any answers";
    homepage = "https://github.com/nix-gizmos/microvm-policy";
    license = lib.licenses.mit;
    mainProgram = "host-loopback-probe";
  };
}
