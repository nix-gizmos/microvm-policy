# host-loopback-probe on its own, no VM: what it refuses to read (2), what
# it cannot probe (2, never a pass: it fails closed), a refused target (0)
# and one that answers (1). The VM test covers it as the guest runs it.
{ pkgs, lib }:

let
  probe = pkgs.callPackage ../nix/host-loopback-probe.nix { };
in
pkgs.runCommand "host-loopback-probe-cli" { nativeBuildInputs = [ pkgs.socat ]; } ''
  fail=0
  expect () { # status, then the probe's arguments
    want=$1; shift
    rc=0; ${probe}/bin/host-loopback-probe "$@" > out 2> err || rc=$?
    if [ "$rc" = "$want" ]; then echo "ok: $* -> $rc"
    else echo "FAIL: $* -> $rc, want $want: $(cat out err)" >&2; fail=1; fi
  }

  # A port nothing listens on, and one a listener answers.
  socat TCP-LISTEN:7100,bind=127.0.0.1,fork,reuseaddr SYSTEM:true &
  for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/7100) 2>/dev/null && break; sleep 0.1; done

  # Options and targets it cannot read: nothing probed.
  expect 2 -t 1.2.3 127.0.0.1:7101
  expect 2 -t 0 127.0.0.1:7101
  expect 2 -t 0.0 127.0.0.1:7101
  expect 2 -t abc 127.0.0.1:7101
  expect 2 127.0.0.1:70000
  expect 2 127.0.0.1:0
  expect 2 127.0.0.1:
  expect 2 fec0::2:7101
  # Read, but not probeable: inconclusive, not a pass.
  expect 2 '[:::]:7101'
  expect 2 no-such-host.invalid:7101
  # Refused: out of reach.
  expect 0 -t 0.5 127.0.0.1:7101
  expect 0 '[::1]:7101'
  # Answered, alone or among refused ones.
  expect 1 127.0.0.1:7100
  expect 1 127.0.0.1:7101 127.0.0.1:7100
  grep -qx 'answered: 127.0.0.1:7100' out || { echo "FAIL: not named: $(cat out)" >&2; fail=1; }
  # One answered and one unreadable: the answer wins, it is the finding.
  expect 1 127.0.0.1:7100 '[:::]:7101'

  kill %1 2>/dev/null || true
  [ "$fail" = 0 ] && touch $out
''
