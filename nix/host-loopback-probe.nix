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
# An IPv6 target is written in brackets: [fec0::2]:8080.
#
# Exit status: 0 none answered, 1 at least one did (named on stdout),
# 2 a target or option it cannot read (nothing was probed).
{ lib, writeShellApplication, bash, coreutils }:

writeShellApplication {
  name = "host-loopback-probe";
  runtimeInputs = [ bash coreutils ];
  text = ''
    t=2
    if [ "''${1:-}" = -t ]; then
      t=''${2:-}
      shift 2 || true
    fi
    case "$t" in "" | *[!0-9.]*)
      echo "host-loopback-probe: -t takes seconds, got '$t'" >&2
      exit 2 ;;
    esac
    if [ $# -eq 0 ]; then
      echo "usage: host-loopback-probe [-t <seconds>] <host:port>..." >&2
      exit 2
    fi
    hosts=() ports=()
    for target in "$@"; do
      host=''${target%:*} port=''${target##*:}
      case "$host" in "["*"]") host=''${host#[}; host=''${host%]} ;; esac
      if [ "$host" = "$target" ] || [ -z "$host" ] || [ -z "$port" ] \
         || [[ "$port" == *[!0-9]* ]] || [[ "$host" == *[][/\ ]* ]] \
         || { [[ "$host" == *:* ]] && [[ "$target" != "["* ]]; }; then
        echo "host-loopback-probe: not a host:port (IPv6 in brackets): '$target'" >&2
        exit 2
      fi
      hosts+=("$host") ports+=("$port")
    done
    pids=()
    for i in "''${!hosts[@]}"; do
      # shellcheck disable=SC2016 # expanded by the inner bash
      timeout "$t" bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "''${hosts[$i]}" "''${ports[$i]}" 2>/dev/null &
      pids+=($!)
    done
    reached=()
    for i in "''${!pids[@]}"; do
      if wait "''${pids[$i]}"; then reached+=("''${@:i+1:1}"); fi
    done
    if [ ''${#reached[@]} -gt 0 ]; then
      echo "answered: ''${reached[*]}"
      exit 1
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
