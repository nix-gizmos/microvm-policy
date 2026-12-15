# The boot-time host-loopback check (modules/egress.nix, host-loopback-probe):
# the state file's HOST_LOOPBACK_PROBE names addresses that must not answer,
# and a guest whose probe target answers must not let the workload start.
#
# `target` stands in for the host's loopback as a guest would see it if it
# were mapped: a listener on :7000 (IPv4 and IPv6), :7002 open in its firewall
# with nothing listening (refused), every other port dropped by the firewall
# (no answer, as under passt, where a connection to the gateway leaves as an
# ordinary flow and leads nowhere).
#
#   - `reachable` boots with one target that answers (IPv6) beside one that
#     refuses: the unit FAILS before any login, and /run/host-loopback-probe-failed
#     names the one that answered; an IPv4 one that answers does the same;
#   - `unreachable` boots with targets that are dropped and one that refuses:
#     the unit passes, and in about one timeout, not one per target (the
#     probes run in parallel); without HOST_LOOPBACK_PROBE it does nothing;
#     a target it cannot read fails it as INCONCLUSIVE, and so does one it
#     has no route to; a route that comes up while it waits is probed.
{ pkgs, lib }:

let
  stateFile = "/etc/microvm-policy/state.env";
  guest = probes: {
    imports = [ ../modules/egress.nix ];
    microvmPolicy.stateFile = stateFile;
    microvmPolicy.stateAfter = [ ];
    # Short, for the no-route case below.
    microvmPolicy.egress.hostLoopbackProbeRouteWait = 4;
    # A copy rather than a link into the store, so the test can rewrite it.
    environment.etc."microvm-policy/state.env" = {
      mode = "0644";
      text = "EGRESS_POLICY=open\nHOST_LOOPBACK_PROBE=${probes}\n";
    };
    networking.firewall.enable = false;
  };
in
pkgs.testers.runNixOSTest {
  name = "host-loopback-probe";
  globalTimeout = 600;

  nodes = {
    target = { ... }: {
      # The default firewall drops what it does not allow, rather than
      # refusing it: the "no answer" case.
      networking.firewall.allowedTCPPorts = [ 7000 7002 ];
      systemd.services.canary = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.socat}/bin/socat TCP6-LISTEN:7000,ipv6only=0,reuseaddr,fork /dev/null";
      };
    };
    reachable = { nodes, ... }: guest (with nodes.target.networking;
      "${primaryIPAddress}:7002,[${primaryIPv6Address}]:7000");
    unreachable = { nodes, ... }: guest (with nodes.target.networking;
      "${primaryIPAddress}:7001,[${primaryIPv6Address}]:7001,${primaryIPAddress}:7003,${primaryIPAddress}:7002");
  };

  testScript = { nodes, ... }: let
    t4 = nodes.target.networking.primaryIPAddress;
    t6 = nodes.target.networking.primaryIPv6Address;
  in ''
    # The canary must be up before the guests' boot-time check runs.
    target.start()
    target.wait_for_unit("canary.service")
    target.wait_for_open_port(7000)
    start_all()

    def state(machine, text):
        machine.succeed(f"printf '%s\\n' {text!r} > ${stateFile}")
        machine.execute("systemctl restart host-loopback-probe.service")

    with subtest("a target that answers fails the check at boot, before any login"):
        reachable.wait_until_succeeds("systemctl is-failed host-loopback-probe.service", timeout=120)
        marker = reachable.succeed("cat /run/host-loopback-probe-failed")
        print(marker)
        assert "host-loopback-probe: FAILED" in marker, marker
        assert "answered: [${t6}]:7000" in marker, marker
        assert "${t4}:7002" not in marker, f"the refused target is named as answering: {marker}"

    with subtest("an IPv4 target that answers fails it too"):
        state(reachable, "HOST_LOOPBACK_PROBE=${t4}:7000")
        reachable.succeed("systemctl is-failed host-loopback-probe.service")
        assert "answered: ${t4}:7000" in reachable.succeed("cat /run/host-loopback-probe-failed")

    with subtest("dropped and refused targets pass, within about one timeout"):
        unreachable.wait_for_unit("host-loopback-probe.service")
        unreachable.fail("test -e /run/host-loopback-probe-failed")
        journal = unreachable.succeed("journalctl -b -u host-loopback-probe --no-pager")
        print(journal)
        assert "host-loopback-probe: verified" in journal, journal
        start = int(unreachable.succeed("systemctl show -p InactiveExitTimestampMonotonic --value host-loopback-probe").strip())
        end = int(unreachable.succeed("systemctl show -p ActiveEnterTimestampMonotonic --value host-loopback-probe").strip())
        took = (end - start) / 1e6
        print(f"the check took {took:.1f}s")
        # Three dropped targets at 2s each: 6s or more one after the other.
        assert took < 5, f"the check took {took:.1f}s: the probes did not run in parallel"

    with subtest("no HOST_LOOPBACK_PROBE: nothing to check, the unit passes"):
        state(unreachable, "EGRESS_POLICY=open")
        unreachable.succeed("systemctl is-active host-loopback-probe.service")
        unreachable.fail("test -e /run/host-loopback-probe-failed")
        assert "nothing to check" in unreachable.succeed("journalctl -b -u host-loopback-probe --no-pager")

    with subtest("a target it cannot read fails it as INCONCLUSIVE"):
        state(unreachable, "HOST_LOOPBACK_PROBE=fec0::2:7000")
        unreachable.succeed("systemctl is-failed host-loopback-probe.service")
        marker = unreachable.succeed("cat /run/host-loopback-probe-failed")
        assert "host-loopback-probe: INCONCLUSIVE" in marker and "fec0::2:7000" in marker, marker

    # fd00:dead::/64 has no route (an unreachable one, so that a default
    # route does not cover it), until it is replaced by one that leads on.
    with subtest("a target with no route fails it as INCONCLUSIVE, after the wait"):
        unreachable.succeed("ip -6 route add unreachable fd00:dead::/64")
        state(unreachable, "HOST_LOOPBACK_PROBE=${t4}:7001,[fd00:dead::1]:7001")
        unreachable.succeed("systemctl is-failed host-loopback-probe.service")
        marker = unreachable.succeed("cat /run/host-loopback-probe-failed")
        print(marker)
        assert "host-loopback-probe: INCONCLUSIVE" in marker, marker
        assert "[fd00:dead::1]:7001 (no route within 4s)" in marker, marker

    with subtest("a route that comes up while it waits: the target is probed, and passes"):
        unreachable.succeed("(sleep 2; ip -6 route replace fd00:dead::/64 dev eth1) >/dev/null 2>&1 &")
        state(unreachable, "HOST_LOOPBACK_PROBE=${t4}:7001,[fd00:dead::1]:7001")
        unreachable.succeed("systemctl is-active host-loopback-probe.service")
        unreachable.fail("test -e /run/host-loopback-probe-failed")
        unreachable.succeed("ip -6 route del fd00:dead::/64 dev eth1")
  '';
}
