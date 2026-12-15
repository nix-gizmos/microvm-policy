# Where the state file may lie (modules/policy.nix): whoever can write it sets
# the session's policy, so the default is outside every share and a stateFile
# under agentHome or workspaceDir — the workload's to write — fails the
# evaluation. The path comparison is on normalised segments: a trailing
# slash, "//", "." or ".." does not slip a path past it, and a sibling that
# merely shares a prefix (/home/agent2 beside /home/agent) is not under it.
#
# Read off the evaluated config's assertions; nothing boots.
{ pkgs, lib, modules }:

let
  eval = extra: (import "${pkgs.path}/nixos/lib/eval-config.nix" {
    inherit (pkgs.stdenv.hostPlatform) system;
    modules = modules ++ [
      {
        boot.loader.grub.enable = false;
        fileSystems."/" = { device = "none"; fsType = "tmpfs"; };
        system.stateVersion = lib.trivial.release;
      }
      extra
    ];
  }).config;

  # The messages of the policy layer's failing assertions.
  failing = config: map (a: a.message)
    (lib.filter (a: !a.assertion && lib.hasPrefix "microvmPolicy.stateFile" a.message) config.assertions);

  # And the one that keeps the proxy env file out of its directory.
  failingEnv = config: lib.filter (a: !a.assertion && lib.hasPrefix "microvmPolicy.proxyEnv.file" a.message) config.assertions;

  refused = name: stateFile: extra: {
    name = "refused: ${name} (${stateFile})";
    ok = failing (eval { imports = [ extra ]; microvmPolicy.stateFile = stateFile; }) != [ ];
  };
  accepted = name: stateFile: extra: {
    name = "accepted: ${name} (${stateFile})";
    ok = failing (eval { imports = [ extra ]; microvmPolicy.stateFile = stateFile; }) == [ ];
  };

  default = eval { };

  checks = [
    {
      name = "the default is outside every share";
      ok = default.microvmPolicy.stateFile == "/run/microvm-policy-state/state.env" && failing default == [ ];
    }
    {
      name = "the default stateAfter is the mount of the default's directory";
      ok = default.microvmPolicy.stateAfter == [ "run-microvm\\x2dpolicy\\x2dstate.mount" ];
    }
    {
      name = "the default's directory is the state file's alone";
      ok = failingEnv default == [ ];
    }
    {
      name = "refused: the proxy env file in the state file's directory (/run/microvm-policy/state.env)";
      ok = failingEnv (eval { microvmPolicy.stateFile = "/run/microvm-policy/state.env"; }) != [ ];
    }
    {
      name = "accepted: the proxy env file moved out of it";
      ok = failingEnv (eval { microvmPolicy.stateFile = "/run/microvm-policy/state.env"; microvmPolicy.proxyEnv.file = "/run/microvm-proxy/proxy.env"; }) == [ ];
    }
    (refused "the old default, in the agent home" "/home/agent/.microvm-env" { })
    (refused "in the workspace" "/work/.microvm-env" { })
    (refused "the workspace root itself" "/work" { })
    (refused "double slash" "//home//agent/.env" { })
    (refused "dot segments" "/run/../home/agent/./x/.env" { })
    (refused "trailing slash on agentHome" "/srv/home/x.env" { microvmPolicy.agentHome = "/srv/home/"; })
    (refused "a relative path" "state.env" { })
    (refused "a moved workspace" "/ws/team/.env" { microvmPolicy.workspaceDir = "/ws"; })
    (accepted "a sibling sharing a prefix" "/home/agent2/env" { })
    (accepted "a sibling of the workspace" "/workspace-state/env" { })
    (accepted "instance data under /etc" "/etc/microvm-policy/state.env" { })
    # agent-vm's: a read-only per-launch share outside the home.
    (accepted "a share under /run" "/run/microvm/env" { })
  ];
  failed = lib.filter (c: !c.ok) checks;
in
pkgs.runCommand "state-file" { } ''
  echo ${lib.escapeShellArg "${toString (lib.length checks)} checks"}
  ${lib.concatMapStrings (c: ''
    echo ${lib.escapeShellArg "FAIL: ${c.name}"} >&2
  '') failed}
  ${if failed == [ ] then "touch $out" else "exit 1"}
''
