# Guest half of the restricted egress modes (EGRESS_POLICY=shadow|enforce).
# The host half — the seal itself and the proxy — lives outside the guest;
# this module only makes the guest behave well inside a sealed network.
# Everything here is inert under open/monitor/alert: the mode is read from
# the policy state file at boot. The one exception is the host-loopback
# check (host-loopback-probe), which runs in any mode the state file names
# probe targets for (HOST_LOOPBACK_PROBE).
#
# The seal is the platform's, and this module does not care which one it is:
#
#   - microvm.nix (claude-microvm): QEMU's user-mode netdev with restrict=on
#     and one guestfwd hole to a host-side proxy; slirp's resolver at
#     10.0.2.3. These are the defaults.
#   - a platform that owns the hypervisor (KubeVirt on a pod network): a
#     default-deny network policy for the VM whose only egress is the proxy's
#     address; the resolver is whatever DHCP hands out
#     (`egress.nameservers = null`), and the proxy settings reach the guest's
#     services and login shells through `egress.proxyEnvironment`, because no
#     launcher writes them into a session.
#
# Part of the microvm-policy layer — see modules/policy.nix for the options
# that decouple it from any one VM's layout.
{ config, lib, pkgs, ... }:

let
  cfg = config.microvmPolicy;
  ecfg = cfg.egress;
  # Reads the proxy address from the state file into $addr; with
  # egress.proxyAddress set, that is the fallback. (Spliced into the scripts
  # so that, without a fallback, they are byte-for-byte what they were.)
  addrLine = "addr=$(${pkgs.gnused}/bin/sed -n 's/^EGRESS_PROXY_ADDR=//p' ${cfg.stateFile} | tail -n1)";
  addrFallback = lib.optionalString (ecfg.proxyAddress != null)
    "\n[ -n \"$addr\" ] || addr=${lib.escapeShellArg ecfg.proxyAddress}";
  hostLoopbackProbe = pkgs.callPackage ../nix/host-loopback-probe.nix { };
in
{
  imports = [ ./policy.nix ];

  options.microvmPolicy.proxyEnv = {
    file = lib.mkOption {
      type = lib.types.str;
      default = "/run/microvm-policy/proxy.env";
      description = ''
        Environment file carrying HTTP(S)_PROXY / NO_PROXY for the egress
        proxy, written at boot in the sealed modes only (absent otherwise).
        System services that should reach the network through the proxy read
        it with `EnvironmentFile=-<file>`; `services` wires that up.
      '';
    };
    services = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "nix-daemon" ];
      example = [ "nix-daemon" "docker" "containerd" ];
      description = ''
        systemd services (without `.service`) that get the proxy env file.
        System services inherit neither the workload's proxy variables nor
        any global ones, so under a sealed netdev they have no route out
        unless listed here. nix-daemon is the default because, with
        `NIX_REMOTE=daemon`, it performs every substitute download and every
        fixed-output fetch.
      '';
    };
  };

  options.microvmPolicy.egress = {
    nameservers = lib.mkOption {
      type = lib.types.nullOr (lib.types.listOf lib.types.str);
      default = [ "10.0.2.3" ];
      example = null;
      description = ''
        The guest's resolver in the open modes, written as a static
        resolv.conf that DHCP leaves alone (so the seal's emptying of it
        sticks). The default is slirp's resolver, i.e. what QEMU's user-mode
        DHCP would hand out. `null` keeps the platform's own (DHCP-supplied)
        resolver, for networks where the resolver's address is not fixed; the
        seal still empties resolv.conf.
      '';
    };
    proxyAddress = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "10.96.0.31:3128";
      description = ''
        host:port of the egress proxy, used when the state file carries no
        EGRESS_PROXY_ADDR. null: the state file is the only source (a
        microvm.nix launcher always writes it).
      '';
    };
    proxyEnvironment = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Under the sealed modes, hand the proxy env file (proxyEnv.file) to
        every service started after it (systemctl set-environment) and to
        login shells (sourced from /etc/profile), not only to
        proxyEnv.services. For platforms where no launcher writes the proxy
        variables into the session; off by default because a microvm.nix
        launcher does exactly that itself.
      '';
    };
    sealProbes = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "10.96.0.1:443" "10.96.0.10:53" ];
      description = ''
        host:port addresses that are reachable when the seal is ABSENT and
        must be refused when it is present: the negative control of the
        boot-time seal self-test, added to EGRESS_SEAL_PROBE from the state
        file (comma-separated). Pick addresses that are always up and that
        only the seal blocks: on microvm.nix, the host side of the proxy
        (10.0.2.2:<the proxy's host port>, which the launcher knows); on a pod
        network, cluster services every pod may reach unless the VM's policy
        denies them (the API server's and the DNS service's ClusterIPs). No
        probe at all makes the self-test inconclusive, which fails it.
      '';
    };
    sealProxyWait = lib.mkOption {
      type = lib.types.ints.positive;
      default = 10;
      description = "Seconds the seal self-test waits for the proxy to answer (its positive control) before it fails as inconclusive.";
    };
    hostLoopbackProbeTimeout = lib.mkOption {
      type = lib.types.ints.positive;
      default = 2;
      description = ''
        Seconds the boot-time host-loopback check (HOST_LOOPBACK_PROBE in the
        state file) gives each probe to connect. The probes run in parallel,
        so this bounds the whole check: a network that drops what leads
        nowhere, rather than refusing it, costs one timeout at boot.
      '';
    };
    hostLoopbackProbeRouteWait = lib.mkOption {
      # What host-loopback-probe -w takes.
      type = lib.types.ints.between 0 99999;
      default = 30;
      description = ''
        Seconds the boot-time host-loopback check waits for a route to each
        of its targets before it probes any. network-online.target can come
        with one address family configured and not yet the other, and a
        target without a route would only show that it is unreachable for
        now. One still without a route by then fails the check as
        INCONCLUSIVE.
      '';
    };
    noProxy = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "localhost" "127.0.0.1" "::1" ];
      description = "NO_PROXY entries of the proxy env file; the proxy's own host is appended.";
    };
  };

  config = lib.mkMerge [ {
    environment.systemPackages = [ pkgs.socat ];

    # A static resolv.conf pointing at slirp's resolver — the same resolver
    # DHCP would hand out, so the open modes behave as before. dhcpcd keeps
    # its hands off the file, which is what lets the seal service's emptying
    # of it stick for the whole session. With nameservers = null the platform's
    # DHCP owns the file; the seal empties it once, at boot.
    networking.dhcpcd.extraConfig = lib.mkIf (ecfg.nameservers != null) "nohook resolv.conf";
    networking.nameservers = lib.mkIf (ecfg.nameservers != null) ecfg.nameservers;

    environment.extraInit = lib.mkIf ecfg.proxyEnvironment ''
      if [ -r ${cfg.proxyEnv.file} ]; then
        set -a; . ${cfg.proxyEnv.file}; set +a
      fi
    '';

    # ssh for every host goes through this wrapper, which connects directly in
    # the open modes and speaks HTTP CONNECT to the egress proxy in the sealed
    # ones. System-wide ssh_config keeps the persistent agent home untouched —
    # the same home may serve sealed and open sessions on different days.
    programs.ssh.extraConfig = ''
      Host *
        ProxyCommand ${pkgs.writeShellScript "microvm-policy-ssh-proxy" ''
          policy=""
          if [ -f ${cfg.stateFile} ]; then
            policy=$(${pkgs.gnused}/bin/sed -n 's/^EGRESS_POLICY=//p' ${cfg.stateFile} | tail -n1)
          fi
          case "$policy" in
            shadow|enforce)
              ${addrLine}${addrFallback}
              exec ${pkgs.socat}/bin/socat STDIO "PROXY:''${addr%%:*}:$1:$2,proxyport=''${addr##*:}"
              ;;
            *)
              exec ${pkgs.socat}/bin/socat STDIO "TCP:$1:$2"
              ;;
          esac
        ''} %h %p
    '';

    # A fresh agent home has no known_hosts and no terminal to answer the
    # first-connection prompt, so git-over-SSH to the one host the default
    # allowlist grants port 22 for would always fail host-key verification.
    # Pin GitHub's published keys (https://api.github.com/meta, fetched
    # 2026-10-14) instead of weakening to accept-new.
    programs.ssh.knownHosts."github.com" = {
      publicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    };

    systemd.services.egress-seal = {
      description = "Verify the sealed netdev and remove the blackholed resolver";
      after = [ "network-online.target" ] ++ cfg.stateAfter;
      wants = [ "network-online.target" ];
      # Before any login, on whatever terminal: every login waits for
      # systemd-user-sessions, so the workload never starts before the seal
      # is checked.
      before = [ "systemd-user-sessions.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        policy=""
        if [ -f ${cfg.stateFile} ]; then
          policy=$(${pkgs.gnused}/bin/sed -n 's/^EGRESS_POLICY=//p' ${cfg.stateFile} | tail -n1)
        fi
        case "$policy" in shadow|enforce) ;; *) exit 0 ;; esac

        # Under restrict=on, slirp silently *drops* UDP to 10.0.2.3, so a
        # configured resolver turns every blocked lookup into a five-second
        # hang — the worst failure mode this track has. An empty resolv.conf
        # makes getaddrinfo fail instantly; the proxy does all resolution.
        rm -f /etc/resolv.conf
        : > /etc/resolv.conf

        # Boot-time seal self-test (Anthropic's containment lesson: their
        # breaches happened in environments *believed* sealed and never
        # verified). A refused connection proves nothing on its own — an
        # offline host refuses too, and that is how v0.1.0 reported an
        # UNSEALED guest as "verified". So the test needs both controls:
        #
        #   1. positive: the proxy answers an HTTP CONNECT with a status line
        #      (it refuses the probe name; any HTTP answer will do). If it
        #      does not, nothing can be concluded: the network may be dead.
        #   2. negative: every seal probe — an address that IS reachable when
        #      the seal is absent (EGRESS_SEAL_PROBE in the state file, plus
        #      egress.sealProbes) — must NOT connect. With no probe declared,
        #      the test is inconclusive. 1.1.1.1:443 is tried as well, as an
        #      extra tripwire only: its failure proves nothing.
        #
        # Any failure or inconclusive result FAILS this unit (exit 1) and
        # leaves /run/egress-seal-failed with the reason: the consumer's loud
        # stop (claude-microvm's login shell, vdesk's Lumen) keys off either.
        rm -f /run/egress-seal-failed
        seal_fail() {
          {
            echo "egress-seal: $1 under EGRESS_POLICY=$policy."
            echo "$2"
          } > /run/egress-seal-failed
          cat /run/egress-seal-failed >&2
          exit 1
        }
        ${addrLine}${addrFallback}
        [ -n "$addr" ] || seal_fail "INCONCLUSIVE" \
          "No proxy address (EGRESS_PROXY_ADDR / microvmPolicy.egress.proxyAddress): nothing to test against."
        proxy_answers() {
          timeout 3 ${pkgs.bash}/bin/bash -c '
            exec 3<>"/dev/tcp/$1/$2" || exit 1
            printf "CONNECT egress-seal.invalid:9 HTTP/1.1\r\nHost: egress-seal.invalid:9\r\n\r\n" >&3
            IFS= read -r line <&3 && case "$line" in "HTTP/1."[01]" "*) exit 0 ;; esac
            exit 1' _ "''${addr%:*}" "''${addr##*:}" 2>/dev/null
        }
        answered=
        for _ in $(seq 1 ${toString ecfg.sealProxyWait}); do
          if proxy_answers; then answered=1; break; fi
          sleep 1
        done
        [ -n "$answered" ] || seal_fail "INCONCLUSIVE" \
          "The proxy at $addr did not answer within ${toString ecfg.sealProxyWait}s: a sealed network cannot be told from a dead one."
        probes=$(${pkgs.gnused}/bin/sed -n 's/^EGRESS_SEAL_PROBE=//p' ${cfg.stateFile} | tail -n1)
        probes="$probes ${lib.concatStringsSep " " ecfg.sealProbes}"
        probes=$(echo "$probes" | tr ', ' '\n\n' | ${pkgs.gnused}/bin/sed '/^$/d')
        [ -n "$probes" ] || seal_fail "INCONCLUSIVE" \
          "No seal probe (EGRESS_SEAL_PROBE in ${cfg.stateFile}, or microvmPolicy.egress.sealProbes): no address that the seal must block was named."
        for p in $probes 1.1.1.1:443; do
          if timeout 3 ${pkgs.bash}/bin/bash -c 'echo > "/dev/tcp/$1/$2"' _ "''${p%:*}" "''${p##*:}" 2>/dev/null; then
            seal_fail "FAILED" \
              "A direct connection to $p succeeded, so the network is NOT sealed. The session would run with open networking while claiming to be sealed."
          fi
        done
        echo "egress-seal: verified — the proxy at $addr answers, direct connections to $(echo $probes | tr '\n' ' ')are blocked"
      '';
    };

    # Boot-time host-loopback check, for networks that are not sealed but
    # must still keep the host's loopback out of the guest's reach (a
    # user-mode network that could map its gateway there). The platform puts
    # a listener on the host's loopback and names, in HOST_LOOPBACK_PROBE in
    # the state file (comma-separated address:port, IPv6 in brackets), the
    # addresses under which the guest would reach it if the loopback were
    # mapped. None of them may connect: a refusal, a timeout or no route is
    # the expected outcome, and a network that drops such connections costs
    # one timeout, as the probes run in parallel. Each target must have a
    # route before any is probed (hostLoopbackProbeRouteWait): the network
    # can be online with one address family and not yet the other, and a
    # probe then would pass on a route that comes up a moment later. No
    # HOST_LOOPBACK_PROBE: the platform asks for no check (the loopback is
    # open on purpose, or the seal covers it), and the unit does nothing.
    #
    # Like the seal self-test, a target that answers, or one it cannot read,
    # FAILS this unit (exit 1) and leaves /run/host-loopback-probe-failed with
    # the reason, before any login: the consumer refuses to start the
    # workload on either.
    systemd.services.host-loopback-probe = {
      description = "Verify that the host's loopback is out of the guest's reach";
      after = [ "network-online.target" ] ++ cfg.stateAfter;
      wants = [ "network-online.target" ];
      before = [ "systemd-user-sessions.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        rm -f /run/host-loopback-probe-failed
        probes=""
        if [ -f ${cfg.stateFile} ]; then
          probes=$(${pkgs.gnused}/bin/sed -n 's/^HOST_LOOPBACK_PROBE=//p' ${cfg.stateFile} | tail -n1)
        fi
        probes=$(echo "$probes" | tr ', ' '\n\n' | ${pkgs.gnused}/bin/sed '/^$/d')
        if [ -z "$probes" ]; then
          echo "host-loopback-probe: no HOST_LOOPBACK_PROBE in ${cfg.stateFile}, nothing to check"
          exit 0
        fi
        rc=0
        # One target per line, no spaces: safe to word-split.
        result=$(${hostLoopbackProbe}/bin/host-loopback-probe -t ${toString ecfg.hostLoopbackProbeTimeout} -w ${toString ecfg.hostLoopbackProbeRouteWait} $probes 2>&1) || rc=$?
        case $rc in
          0)
            echo "host-loopback-probe: verified — $(echo $probes | tr '\n' ' ')did not connect (refused or no answer within ${toString ecfg.hostLoopbackProbeTimeout}s)" ;;
          1)
            {
              echo "host-loopback-probe: FAILED — the host's loopback is reachable from this guest."
              echo "A direct connection to a listener on it succeeded ($result), though the"
              echo "network was meant to keep it out of reach."
            } > /run/host-loopback-probe-failed
            cat /run/host-loopback-probe-failed >&2
            exit 1 ;;
          *)
            {
              echo "host-loopback-probe: INCONCLUSIVE — HOST_LOOPBACK_PROBE in ${cfg.stateFile} could not be read, a target had no route within ${toString ecfg.hostLoopbackProbeRouteWait}s, or one could not be probed."
              echo "$result"
            } > /run/host-loopback-probe-failed
            cat /run/host-loopback-probe-failed >&2
            exit 1 ;;
        esac
      '';
    };

    # The workload gets its proxy variables from the state file; system
    # services get nothing, so under a sealed netdev they have no route out.
    # For nix-daemon that silently breaks every substitute download and
    # fixed-output fetch while `nix` itself (client-side flake fetches) keeps
    # working. Write the proxy env once at boot, sealed modes only, and hand
    # it to the listed services. Lowercase variants are the ones curl honours
    # for plain http and the ones Nix's fetchers pass through to builds.
    # With egress.proxyEnvironment the same file also goes to every later
    # service and to login shells, which must then start after it.
    systemd.services.egress-proxy-env = {
      description = "Proxy env for system services under a sealed egress netdev";
      unitConfig.RequiresMountsFor = [ (dirOf cfg.stateFile) ];
      # Pulled in by, and ordered before, each listed service — not via
      # multi-user.target alone, because socket-activated daemons such as
      # nix-daemon can start before it.
      after = lib.mkIf ecfg.proxyEnvironment cfg.stateAfter;
      before = map (s: "${s}.service") cfg.proxyEnv.services
        ++ lib.optional ecfg.proxyEnvironment "systemd-user-sessions.service";
      wantedBy = [ "multi-user.target" ] ++ map (s: "${s}.service") cfg.proxyEnv.services;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        rm -f ${cfg.proxyEnv.file}
        policy="" addr=""
        if [ -f ${cfg.stateFile} ]; then
          policy=$(${pkgs.gnused}/bin/sed -n 's/^EGRESS_POLICY=//p' ${cfg.stateFile} | tail -n1)
          ${addrLine}
        fi${addrFallback}
        case "$policy" in shadow|enforce) ;; *) exit 0 ;; esac
        if [ -z "$addr" ]; then
          echo "egress-proxy-env: EGRESS_POLICY=$policy but EGRESS_PROXY_ADDR is unset — not writing ${cfg.proxyEnv.file}" >&2
          exit 0
        fi
        mkdir -p "$(dirname ${cfg.proxyEnv.file})"
        umask 022
        cat > ${cfg.proxyEnv.file} <<EOF
        HTTP_PROXY=http://$addr
        HTTPS_PROXY=http://$addr
        http_proxy=http://$addr
        https_proxy=http://$addr
        NO_PROXY=${lib.concatStringsSep "," ecfg.noProxy},''${addr%:*}
        no_proxy=${lib.concatStringsSep "," ecfg.noProxy},''${addr%:*}
        EOF
        echo "egress-proxy-env: ${lib.concatStringsSep ", " cfg.proxyEnv.services} will use the egress proxy at $addr"
      '' + lib.optionalString ecfg.proxyEnvironment ''
        # One KEY=value per line, no spaces: safe to word-split.
        ${config.systemd.package}/bin/systemctl set-environment $(cat ${cfg.proxyEnv.file})
        echo "egress-proxy-env: proxy environment exported to services and login shells (http://$addr)"
      '';
    };

  } {
    systemd.services = lib.genAttrs cfg.proxyEnv.services (_: {
      serviceConfig.EnvironmentFile = [ "-${cfg.proxyEnv.file}" ];
    });
  } ];
}
