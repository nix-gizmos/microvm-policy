# host-loopback-probe [-t <seconds>] <host:port>...
#
# Tries a TCP connection to each target, all at once, each for at most
# <seconds> (default 2), and reports which ones answered. The targets are
# addresses that must NOT be reachable: a listener the platform put on the
# host's loopback, named by the address under which the guest would reach it
# if the host's loopback were mapped into its network. A refusal, a timeout or
# no route is the expected outcome; on some networks a connection that leads
# nowhere is not refused but dropped, which is what the timeout is for, and
# probing in parallel keeps the whole run within one timeout.
#
# It fails closed: a probe passes only for a reason that means the target is
# out of reach (refused, no route, network unreachable, no answer in time).
# Any other failure (an address it cannot use, a name that does not resolve,
# a timeout it could not set) is inconclusive, never a pass.
#
# An IPv6 target is written in brackets: [fec0::2]:8080.
#
# Exit status: 0 none answered, 1 at least one did (named on stdout),
# 2 a target or option it cannot read, or a probe that could not be made
# (named on stderr).
{ lib, writeShellApplication, bash, coreutils, gnugrep }:

writeShellApplication {
  name = "host-loopback-probe";
  runtimeInputs = [ bash coreutils gnugrep ];
  text = ''
    t=2
    if [ "''${1:-}" = -t ]; then
      t=''${2:-}
      shift 2 || true
    fi
    # Seconds, more than none: 0 would switch the timeout off, and a value
    # timeout(1) cannot read would make every probe fail without trying.
    if ! [[ "$t" =~ ^[0-9]+(\.[0-9]+)?$ ]] || ! [[ "$t" =~ [1-9] ]]; then
      echo "host-loopback-probe: -t takes a positive number of seconds, got '$t'" >&2
      exit 2
    fi
    if [ $# -eq 0 ]; then
      echo "usage: host-loopback-probe [-t <seconds>] <host:port>..." >&2
      exit 2
    fi
    hosts=() ports=() targets=("$@")
    for target in "$@"; do
      host=''${target%:*} port=''${target##*:}
      case "$host" in "["*"]") host=''${host#[}; host=''${host%]} ;; esac
      if [ "$host" = "$target" ] || [ -z "$host" ] \
         || ! [[ "$port" =~ ^[0-9]{1,5}$ ]] || (( 10#$port < 1 || 10#$port > 65535 )) \
         || [[ "$host" == *[][/\ ]* ]] \
         || { [[ "$host" == *:* ]] && [[ "$target" != "["* ]]; }; then
        echo "host-loopback-probe: not a host:port (port 1-65535, IPv6 in brackets): '$target'" >&2
        exit 2
      fi
      hosts+=("$host") ports+=("$port")
    done
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    pids=()
    for i in "''${!hosts[@]}"; do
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
    for i in "''${!hosts[@]}"; do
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
