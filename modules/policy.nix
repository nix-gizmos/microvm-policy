# Shared options for the policy layer (egress.nix, workspace.nix, and
# the host-side proxy in proxy/). These are the only couplings between the
# reusable policy layer and the VM it runs in: the state file that carries
# the session's policy (and the units that provide it), the workspace mount,
# and the home and user the guest workload runs as. The workspace, home and
# user defaults match agent-vm's conventions; another consumer overrides them
# to its own layout.
#
# The state file is a transport, not a launcher feature. A microvm.nix host
# writes it into a share before boot; a guest whose platform owns the
# hypervisor (KubeVirt, a cloud) receives the same KEY=value lines as
# instance data instead (e.g. cloud-init `write_files` into /etc) and names
# the unit that writes them in `stateAfter`. Either way the guest workload
# must not be able to write it: whoever can rewrite the file sets the policy
# (EGRESS_POLICY decides whether the seal self-test runs, WORKSPACE_GUARD
# whether the guard does). So its default lies outside every share, and an
# assertion refuses a stateFile under agentHome or workspaceDir, which the
# workload can write.
{ config, lib, utils, ... }:

let
  cfg = config.microvmPolicy;
  # A path as the list of its segments, "", "." and ".." resolved lexically:
  # "/home//agent/./x/.." and "/home/agent/" are the same path.
  segments = p: lib.foldl'
    (acc: s:
      if s == "" || s == "." then acc
      else if s == ".." then lib.take (lib.max 0 (lib.length acc - 1)) acc
      else acc ++ [ s ])
    [ ]
    (lib.splitString "/" p);
  # Whether path p is dir or lies below it, segment by segment (so
  # /home/agent2 is not under /home/agent).
  isUnder = dir: p:
    let d = segments dir; in lib.take (lib.length d) (segments p) == d;
  # The systemd mount unit for a path, e.g. /run/microvm-policy-state ->
  # run-microvm\x2dpolicy\x2dstate.mount (normalised first: escapeSystemdPath
  # refuses anything else, and the assertions below report such a path
  # better).
  mountUnit = p: "${utils.escapeSystemdPath ("/" + lib.concatStringsSep "/" (segments p))}.mount";
in
{
  options.microvmPolicy = {
    stateFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/microvm-policy-state/state.env";
      description = ''
        File carrying the session's policy knobs (EGRESS_POLICY,
        EGRESS_PROXY_ADDR, EGRESS_SEAL_PROBE, HOST_LOOPBACK_PROBE,
        WORKSPACE_MODE, WORKSPACE_GUARD), one KEY=value per line. A microvm.nix
        launcher writes it before boot; a guest on a platform that owns the
        hypervisor gets it from its instance data (see stateAfter). The guest
        services read it; it must not be writable from inside the guest by the
        workload. The default lies outside every share, and a stateFile under
        agentHome or workspaceDir is refused at evaluation: the workload can
        write both. Deliver it with a read-only share mounted at its
        directory, or with a unit that writes it (named in stateAfter). That
        directory holds nothing the guest writes: proxyEnv.file may not lie
        in it.
      '';
    };
    stateAfter = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ (mountUnit (dirOf cfg.stateFile)) ];
      defaultText = lib.literalExpression ''[ "<the mount unit of stateFile's directory>" ] # run-microvm\x2dpolicy\x2dstate.mount'';
      example = [ "cloud-init.service" ];
      description = ''
        systemd units that make stateFile available. The services that read
        it (egress-seal, host-loopback-probe, work-ephemeral, workspace-guard)
        are ordered after them. The default is the mount of stateFile's
        directory, where a microvm.nix launcher's read-only share puts the
        file (ordering after a mount that never happens is a no-op); a guest
        that receives its policy as instance data names the unit that writes
        it, e.g. cloud-init.service for cloud-init's write_files.
      '';
    };
    workspaceDir = lib.mkOption {
      type = lib.types.str;
      default = "/work";
      description = "Guest mount point of the project workspace.";
    };
    agentHome = lib.mkOption {
      type = lib.types.str;
      default = "/home/agent";
      description = "Guest home directory of the unprivileged workload user.";
    };
    agentUser = lib.mkOption {
      type = lib.types.str;
      default = "agent";
      description = "Unprivileged user the guest workload runs as (owns the ephemeral overlay upper).";
    };
  };

  config.assertions = [
    {
      assertion = lib.hasPrefix "/" cfg.stateFile;
      message = "microvmPolicy.stateFile must be an absolute path, got ${cfg.stateFile}.";
    }
    {
      assertion = !(isUnder cfg.agentHome cfg.stateFile || isUnder cfg.workspaceDir cfg.stateFile);
      message = "microvmPolicy.stateFile (${cfg.stateFile}) lies under agentHome (${cfg.agentHome}) or workspaceDir (${cfg.workspaceDir}), which the guest workload can write: it could rewrite its own policy (EGRESS_POLICY, WORKSPACE_GUARD, ...). Put it outside both: the default /run/microvm-policy-state/state.env on a read-only share, or under /etc from instance data.";
    }
    {
      # The state file's directory is a read-only share by default, and the
      # proxy env file is written at boot (egress.nix).
      assertion = !(cfg ? proxyEnv) || !(isUnder (dirOf cfg.stateFile) cfg.proxyEnv.file);
      message = "microvmPolicy.proxyEnv.file (${cfg.proxyEnv.file or ""}) lies in the directory of microvmPolicy.stateFile (${dirOf cfg.stateFile}), which is delivered read-only: the proxy env file could not be written there. Keep the state file's directory for the state file alone.";
    }
  ];
}
