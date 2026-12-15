# microvm-policy

Egress and filesystem containment for microVMs, as a reusable policy
layer. Any [microvm.nix](https://github.com/microvm-nix/microvm.nix) consumer
can run the same tied-down scheme: default-deny egress through a
credential-holding host proxy, and a workspace that the guest cannot write
through to the host.

It knows nothing about any particular VM or what runs in it: a JSON config
goes into the proxy, a JSONL audit log comes out, and the guest modules take
their layout from the `microvmPolicy.*` options. The host-side glue — how the
VM is launched, how the netdev is sealed, which endpoints a given workload
needs — stays in the consumer.

## What's here

- **`proxy/`** — the egress proxy (Go, standard library only). An opaque
  `CONNECT` forward proxy with a host\:port allowlist, a reverse-proxy leg for
  credentialed endpoints (a model API, a git forge, a registry) that strips
  client-supplied credentials and injects the key held on the host
  (rule-allowlisted by method and path, see below; no TLS interception) — from an
  environment variable, or from a file a refresher renews (`keyFile`, with an
  `expires_at`; a missing or expired file, or one that is not a regular file or
  is over 64 KiB, refuses the request), upstream-proxy
  chaining, and a one-line-per-decision JSONL audit log. Modes: `enforce`
  (deny off-allowlist) and `log` (allow but audit as `would_deny` — the
  "shadow" rung; an endpoint request outside the rules goes upstream without
  the host's credential); the host's own addresses are refused in both
  (`host_local`, see below). Per endpoint, an optional session budget (see
  below).
- **`egress-report.sh`** — host-side pcap summariser and live allowlist
  matcher, for observe-only monitoring, and a verdict over the proxy's audit
  log for sealed runs (`packages.egress-report`).
- **`modules/egress.nix`** — guest module for the sealed modes: static
  resolver emptied under seal, a boot-time seal self-test, ssh routed
  through the proxy, and the proxy env handed to system services that need
  the network (`microvmPolicy.proxyEnv.services`, default `nix-daemon`, so
  substitutes and fixed-output fetches work while sealed).
- **`modules/workspace.nix`** — the workspace write-guard (read-only binds
  over host-executing config paths) and ephemeral overlay mode, plus
  `vm-work-diff`.
- **`modules/policy.nix`** — the `microvmPolicy.*` options that decouple the
  modules from any one VM's layout.
- **`allowlists/common.txt`** — generic development-infrastructure allowlist
  (registries, caches, source hosting). Workload-specific host lists belong to
  the consumer.

## Using it

```nix
{
  # pin a release: github:nix-gizmos/microvm-policy/vX.Y.Z
  inputs.microvm-policy.url = "github:nix-gizmos/microvm-policy";
  # in a nixosSystem:
  imports = [ microvm-policy.nixosModules.default ];
  # launcher glue uses:
  #   microvm-policy.packages.${system}.egress-proxy
  #   microvm-policy.packages.${system}.egress-report
  #   ${microvm-policy}/allowlists/common.txt
}
```

Set `microvmPolicy.stateFile` / `workspaceDir` / `agentHome` / `agentUser` if
your layout differs from the defaults (`/run/microvm-policy-state/state.env`,
`/work`, `/home/agent`, `agent`).

Whoever can write the state file sets the session's policy — whether the seal
self-test runs (`EGRESS_POLICY`), whether the workspace guard does
(`WORKSPACE_GUARD`) — so the workload must not be able to. The default lies
outside every share: deliver it with a read-only share mounted at
`/run/microvm-policy-state` (`stateAfter` defaults to that mount) or from instance
data (below). That directory is the state file's alone: the egress module
writes its proxy env file (`proxyEnv.file`, `/run/microvm-policy/proxy.env`)
at boot, so it may not lie there. A `stateFile` under `agentHome` or `workspaceDir` fails the
evaluation; the comparison is on normalised paths (`//`, `.`, `..` and a
trailing `/` do not get past it). The default used to be
`/home/agent/.microvm-env`, in the guest-writable home: a consumer that kept
it must now deliver the file elsewhere.

### Without QEMU's user-mode netdev (KubeVirt and other platforms)

The defaults describe a microvm.nix guest: the launcher writes the state file
into a share, seals slirp with `restrict=on` + one `guestfwd`, and slirp's
resolver is `10.0.2.3`. Where the platform owns the hypervisor — a KubeVirt
VM on a pod network, say — the seal is a default-deny network policy for the
VM whose only egress is the proxy, and the guest is told so with:

```nix
microvmPolicy = {
  stateFile = "/etc/vdesk/policy.env";     # written by cloud-init write_files
  stateAfter = [ "cloud-init.service" ];   # order the readers after its writer
  egress = {
    nameservers = null;          # keep the platform's DHCP resolver (open modes)
    proxyAddress = "10.96.0.31:3128"; # fallback if the file has no EGRESS_PROXY_ADDR
    proxyEnvironment = true;     # export HTTP(S)_PROXY/NO_PROXY under seal
    # The seal self-test's negative control: reachable without the seal.
    sealProbes = [ "10.96.0.1:443" "10.96.0.10:53" ]; # API server, DNS
  };
};
```

The workspace guard has an opt-out shape for guests that are less trusted
than the machines their workspace reaches:

```nix
microvmPolicy.workspaceGuard = {
  defaultOn = true;                 # WORKSPACE_GUARD=0 opts out
  repoDepth = 3;                    # boot-time binds in every repo found
  apparmor = {                      # + a kernel rule for repos made later
    enable = true;
    units = [ "user@" "sshd" ];     # what the workload runs under
  };
};
```

`tests/workspace-guard.nix` runs it: existing and cloned-after-boot
repositories, submodules (their git dirs under `.git/modules`, and under
`.git/worktrees/<wt>/modules` for a linked worktree; their hooks also when
initialised after boot), per-worktree config,
a submodule named `objects`, a workspace root that is itself a linked worktree,
names with spaces and glob characters, what an existing config names (below),
guarded and opted out, and the documented limits.

A read-only `.git/config` can still point the host at workspace files the
guest edits. So at boot the guard reads every git config it binds (a
repository's, a submodule's, a linked worktree's `config.worktree`) and binds
what these keys name inside the workspace too:

- `core.hooksPath` — the hooks directory (never a checkout itself: a
  `hooksPath` of `.` is left alone);
- `filter.<x>.clean`, `.smudge`, `.process` and `diff.<x>.textconv` — the
  command's executable: the first word with a `/` in it (`./scripts/clean
  --flag`, `sh tools/smudge`, `/abs/conv`; a bare `git-lfs` is looked up on
  `PATH` and not the workspace's);
- `include.path` and `includeIf.<cond>.path` — the included file, whatever the
  condition, and what it names in turn.

Relative paths are resolved against the checkout the config belongs to
(`core.worktree`, the parent of `.git`, a linked worktree's `gitdir`) and the
one whose scan reached it; include paths against the file that names them.
The limits: a named path that does not exist at boot has nothing to bind,
so the guest can create it (and the host then runs it); a path reached through
a symlink is bound at its target, and the link itself can be re-pointed if its
directory is writable; only the first word with a `/` of a command is
guarded, not the scripts that one runs in turn; and the host's own git config
(`~/.gitconfig`, `/etc/gitconfig`) is the host's affair. The AppArmor layer
does not add rules for these paths: they are binds, at boot.

The state file's keys are the same either way. The boot-time seal self-test needs
two controls: the proxy must answer (positive), and every seal probe — an
address reachable only while the seal is absent, from `sealProbes` or
`EGRESS_SEAL_PROBE` in the state file — must be refused (negative). A failed
or inconclusive test fails `egress-seal.service` and leaves
`/run/egress-seal-failed`. `tests/guest-pod-network.nix`
runs this shape, with nftables standing in for the platform's policy.

A network that is not sealed may still have to keep the host's loopback out
of the guest's reach — a user-mode network that would otherwise map its
gateway there. For that, the platform puts a listener on the host's loopback
and names, in `HOST_LOOPBACK_PROBE` in the state file (comma-separated
`address:port`, IPv6 in brackets: `10.0.2.2:41234,[fec0::2]:41234`), the
addresses under which the guest would reach it. At boot, before any login,
`host-loopback-probe.service` waits until each target has a route, for up to
`egress.hostLoopbackProbeRouteWait` seconds (30): the network may be online
with one address family and not yet the other. Then it tries them all at once,
each for `egress.hostLoopbackProbeTimeout` seconds (2): a refusal or a timeout
passes; a target that answers, one still without a route, or one it cannot
read fails the unit and leaves `/run/host-loopback-probe-failed`, for the
consumer to refuse to start the workload on. Without `HOST_LOOPBACK_PROBE` it does nothing, in any mode.
The check is also `packages.host-loopback-probe`, on its own;
`tests/host-loopback-probe.nix` runs it.

For a complete consumer, see
[agent-vm](https://github.com/nix-gizmos/agent-vm): its
`flake.nix` imports the modules, builds the per-agent allowlists on top of
`common.txt`, and its launcher seals the VM's netdev and runs `egress-proxy`
and `egress-report` on the host.

### Who may connect: `listen`

The proxy does not authenticate its clients: whoever reaches its listener can
spend the session's credentials and budget. `listen` decides who that is.

- A TCP address (`"127.0.0.1:0"`, the default; the bound address is printed
  and written to `portFile`) accepts every local client — on a host with
  several users, any of them. A TCP listener assumes a single-user host.
- `"unix:<absolute path>"` listens on a Unix socket instead, created mode
  `0600` (only the proxy's own user can connect) and removed when the proxy
  exits on `SIGTERM`, `SIGINT` or `SIGHUP`. Put it in a directory only that
  user can enter. A stale socket left by a proxy that is gone (nothing
  answers on it) is replaced; a live one, or a path that is not a socket, is
  refused. On a shared host this is the way. The startup line and `portFile`
  then say `unix:<path>`; a QEMU guest reaches the socket through a
  `guestfwd` that runs `socat - UNIX-CONNECT:<path>`.

### Chaining through the host's proxy: `HTTPS_PROXY`

With `HTTPS_PROXY` (or `https_proxy`) in the proxy's environment, `CONNECT`
tunnels and the endpoints' upstreams go through that proxy; plain-HTTP
forwarding goes through `HTTP_PROXY`, and `NO_PROXY` exempts hosts, as in
any Go program. Credentials in the proxy URL
(`http://user:pass@proxy.corp:3128`, percent-encoded) are sent as
`Proxy-Authorization: Basic` on every leg, the tunnel's `CONNECT` included,
and an `https://` proxy is spoken to over TLS, its certificate checked
against the system roots. Only `http://` and `https://` proxies can carry a
`CONNECT` tunnel: a `socks5://` or `socks5h://` `HTTPS_PROXY` is refused at
startup, with an error naming the variable. A client's own
`Proxy-Authorization` (meant for this proxy) is never passed on.

### The audit log's size: `auditLogMaxBytes`

A guest that makes refused requests forever would grow the audit log
(`auditLog`, mode `0600`: an existing file is reset to it when the proxy opens
it) on the host's disk without limit. It is capped at
`auditLogMaxBytes` (default 64 MiB, counting what the file held when the
proxy opened it; it must be positive). Past the cap the proxy stops writing
decision lines and writes one line saying so,

```json
{"time":"…","level":"WARN","msg":"audit_log_capped","maxBytes":67108864}
```

then counts what it drops: the usage file (`usageFile`) gains an `audit`
object, `{"maxBytes": …, "capped": true, "dropped": N}`, refreshed on the
first dropped line, every 1000 after it and at exit, and on exit the proxy
says on stderr how many lines it did not write. Budgets and the usage counts
are unaffected: they never came from the log. Logging to stderr (no
`auditLog`) is not capped. `egress-report verdict` calls a capped log
NOT CLEAN.

### The host's own addresses: `host_local`

The proxy runs on the host, so whatever it connects to, it connects to from
the host. It never connects to the host's own addresses, in either mode — the
allowlist cannot grant them, and the shadow rung does not relax it:

- loopback `127.0.0.0/8` and `::1`; unspecified `0.0.0.0` (with the rest of
  `0.0.0.0/8`) and `::`; link-local `169.254.0.0/16` — the cloud metadata
  service at `169.254.169.254` among them — and `fe80::/10`; and the
  IPv4-mapped IPv6 forms of all of these.
- The address checked is the one actually dialed, at connect time, after
  resolution: an IP literal, a name that resolves there, and a name whose
  resolution changes after the allowlist check (DNS rebinding) are refused
  alike. That holds for `CONNECT` tunnels, plain-HTTP forwarding and the
  reverse-proxied endpoints' upstreams.
- `localhost`, names below it, and IP literals — the legacy IPv4 forms too
  (`127.1`, `2130706433`) — are refused before the allowlist is consulted.
- A `CONNECT` or forwarding target that is not plain ASCII is refused with
  **400** in both modes (audited `deny`): Go maps such a name to ASCII only
  after the checks, so fullwidth digits would reach an upstream proxy as
  `169.254.169.254`. Clients send internationalised names as punycode.
- With an upstream proxy in the host environment (`HTTPS_PROXY`), that proxy
  resolves and connects, and may itself listen on loopback (cntlm, px) — the
  leg to it is not refused. The target is checked before `CONNECT` goes
  upstream: literals and `localhost` as above, and a name that resolves to a
  host-local address on this host (best effort: the upstream may resolve
  differently, and a name this host cannot resolve is left to it).

A refusal answers **403** and is audited with its own decision, `host_local`,
not as an allowlist `deny`. Private ranges (`10/8`, `172.16/12`,
`192.168/16`, `fc00::/7`) are not host-local: intranet hosts are legitimate
allowlist entries.

### Endpoint rules: `allowedPaths`

An endpoint admits only the requests its rules grant; everything else is
denied (403). A rule is an optional method and a path:

```
rule = [ METHOD whitespace ] /path [ $ ]
```

- `/v1/messages` grants that path and everything below it; `/v1/messages$`
  only that exact path.
- `POST /v1/messages$` grants it for that method only (uppercase, compared
  exactly: `GET` does not grant `HEAD`). Without a method a rule grants every
  method, so rules written before methods existed are unchanged.
- `*` is one whole path segment, never empty, never two: `/team/*/info/refs`
  admits `/team/app.git/info/refs`, not `/team/info/refs` or
  `/team/a/b/info/refs`. `/*/*/…` scopes a forge rule to the host, `/team/*/…`
  to an owner.
- Matching is case-sensitive. Forgejo resolves owner and repository
  case-insensitively, so a variant in another case is denied, never admitted
  outside the grant.
- A rule must be a clean absolute path below the root (no trailing `/`, no
  `.` or `..` segments, no `//`, no `%`, `\` or whitespace in the path, `*` only
  as a whole segment), or the config is refused at load.

Git over smart HTTP, push to one repository (drop the last rule for read-only):

```json
"allowedPaths": [
  "GET /team/app.git/info/refs",
  "POST /team/app.git/git-upload-pack$",
  "POST /team/app.git/git-receive-pack$"
]
```

The request path is matched as the upstream will read it, so it must be
canonical: one containing `..` or `.` segments, `//`, a trailing `/`, a
percent-encoded `/`, `\`, `.` or `%`, a backslash or a control character is
refused with **400** in both modes (audited `deny`; shadow does not forward it
either) rather than cleaned and matched. Other percent-encodings are decoded,
matched, and sent upstream as what they decode to. Bodies stream in both
directions: no buffering and no size limit (a git pack passes), and
`Expect: 100-continue` works.

**Shadow (`log` mode) forwards everything, but adds the host's credential
only where the rules allow.** A request the rules do not grant is audited
`would_deny` and sent upstream with no credential at all: the client's are
stripped as on a granted request, and the host's is not added — with a
credential that can write, a shadow run would otherwise hand the agent its
full power. Such a request usually fails upstream (401): on a model-API
endpoint, an ungranted path such as the batches now does, where it used to
be sent with the host's key. It still counts against a `budget`
(`maxRequests`), and past the budget it is refused (`over_budget`) as in
`enforce`. With no key held (OAuth mode: no `keyEnv`, no `keyFile`) there is
nothing to withhold, and the client's own token passes as on a granted path.

### How the credential is sent: `header`, `authScheme`, `authUser`

The key held on the host (`keyEnv` or `keyFile`) replaces whatever
credential the client sent: `Authorization`, `X-Api-Key`, `Cookie` and
`Proxy-Authorization` are stripped before it is added. `header` names where
it goes: a lowercase field name of RFC 7230 token characters (`a-z`, `0-9`,
``!#$%&'*+-.^_`|~``), or the config is refused. Any header but `authorization`
carries the key as it is (`x-api-key`, `x-goog-api-key`, …). For `authorization`, `authScheme` picks
the form:

| `authScheme` | Sent | For |
|--------------|------|-----|
| `bearer` (default) | `Authorization: Bearer <key>` | OpenAI, most APIs |
| `basic` | `Authorization: Basic base64(<authUser>:<key>)` | git over HTTPS: GitHub (`authUser: "x-access-token"`), Forgejo (the account name) |
| `token` | `Authorization: token <key>` | the Gitea/Forgejo API |

`authUser` is required with `basic` and refused otherwise; `authScheme` and
`authUser` are refused on any header but `authorization`.

```json
{ "prefix": "/forge", "upstream": "https://forgejo.example",
  "keyEnv": "FORGE_TOKEN", "header": "authorization",
  "authScheme": "basic", "authUser": "agent-bot",
  "allowedPaths": ["GET /team/app.git/info/refs", "POST /team/app.git/git-upload-pack$"] }
```

### Bypassing an endpoint through a tunnel: `tunnel`

An endpoint whose upstream host is also allowlisted can be bypassed: a
`CONNECT` tunnel to the host, with a credential the guest holds itself,
reaches every path, outside the rules and the budget. `"tunnel": "closed"`
refuses `CONNECT` — and plain-HTTP forwarding — to the upstream's **exact
host, on every port** (22 included), whatever the allowlist says. Subdomains
are not affected: closing `github.com` leaves `api.github.com` alone, which a
host deny entry (it covers subdomains, as allowlist entries do) cannot do. In `log`
mode such a tunnel is forwarded and audited `would_deny`. `"open"` leaves the
host to the allowlist: the endpoint is then bypassable.

**Absent means `open`.** The proxy keeps configs written before the field
existed as they were, and leaves the default to whoever generates the config.
agent-vm sets `closed` for the endpoints a user defines and, since
microvm-policy#14, for Claude's built-in endpoint (`api.anthropic.com`); it
leaves Gemini's and Codex's built-in endpoints `open`.

### Session budget for a model-API endpoint

An endpoint can cap what one proxy process — one session — spends on it, and
report what it spent:

```json
{
  "usageFile": "/run/…/usage.json",
  "endpoints": [{
    "prefix": "/anthropic", "upstream": "https://api.anthropic.com",
    "keyEnv": "ANTHROPIC_API_KEY", "header": "x-api-key",
    "allowedPaths": ["/v1/messages"],
    "usage": "anthropic",
    "budget": {"maxRequests": 5000, "maxTokens": 20000000}
  }]
}
```

- `usage` names how to read token usage out of responses: `"anthropic"` (the
  Messages API, streamed or not). It meters `/v1/messages`; token counting
  (`/v1/messages/count_tokens`) is free. The proxy drops the client's
  `Accept-Encoding` (and `Range`) on a metered path so the body it reads is
  plain text; the transport still negotiates gzip upstream. Without `usage`,
  tokens are not counted.
- `budget.maxRequests` counts requests sent upstream; `budget.maxTokens`
  counts input, cache creation, cache reads and output, summed, and needs
  `usage`. Either may be 0 (no limit on that axis), not both.
- Once either limit is reached, further requests on the endpoint are refused
  with **403** — not 429, which API clients retry — and audited as
  `over_budget`, in both modes: a budget is a spending limit, not an egress
  rule the shadow rung relaxes. A denied path, a request refused for want of a
  credential, and one whose connection to the upstream was never made spend
  nothing.
- **Under `maxTokens` the meter fails closed.** A successful response on a
  metered path whose usage cannot be read — none in it, a body past 32 MiB, an
  encoding the transport did not undo, a stream cut before its first event —
  counts as `unknownUsage`, and with a token limit the endpoint is spent from
  then on: what the session spent is no longer known. A path the proxy cannot
  meter at all — under a `/v1/messages` grant, the batches, billed later — is
  refused (`over_budget`) while a token limit is set. Without one, both pass
  and are only counted.
- The check is made before a request goes upstream, so a request already in
  flight finishes: a session can overshoot `maxTokens` by what its concurrent
  requests return. A stream cut short is charged what it reported by then —
  its input in full, its output only as of the last count the API sent.
- `usageFile`, when set, is written as the config loads — the proxy does not
  start without it — and replaced (whole, atomically) after each response and
  refusal: per endpoint `requests`, `refused`, `tokens` (`input`,
  `cacheCreation`, `cacheRead`, `output`; null when not metered),
  `unknownUsage`, `budget`, and `exhausted`.

### Summarising a capture: `egress-report summarize`

```sh
egress-report summarize <pcap> [--allowlist FILE]
```

reads the pcap QEMU's `filter-dump` writes in the observe-only modes and
prints, each counted: the domains queried over DNS, the TLS connections by
SNI, then the TCP and the UDP destinations with no observed hostname (DNS,
DHCP and mDNS excluded), as `addr:port` (`[addr]:port` for IPv6). With
`--allowlist` it appends the observed hostnames that match no entry and
exits 2 when there are any.

A packet to the guest — `10.0.2.15`, or an address in `fec0::/64` other
than the gateway `fec0::2` and the resolver `fec0::3` — is inbound: the
TCP and UDP sections leave it out. A flow to the gateway, `10.0.2.2` or
`[fec0::2]`, is the one a reader most needs to see: slirp hands it to the
host's loopback, so it reaches whatever listens there (passt only when told
to map the gateway to the host). Such a flow is always listed in the TCP or
UDP section, whether or not a name was seen for it, and marked:

```
       1  [fec0::2]:8080  — the gateway (host loopback under slirp)
```

IPv6 addresses are compared in a normalised form, so `fec0::2`,
`fec0:0:0:0:0:0:0:2` and `fec0::0002` are the same address.
Link-local and multicast destinations (`fe80::/10`, `ff00::/8`, `224.0.0.0/4`)
never leave the link, and DHCPv6 is local too: the TCP and UDP sections leave
them out. `169.254.0.0/16` is listed: the cloud metadata service lives there.
These address rules apply to the TCP and UDP sections only. DNS queries and
TLS server names are read from every packet, whatever its address, so an mDNS
query to `ff02::fb`, for one, can still appear among the domains.

### Judging a run: `egress-report verdict`

```sh
egress-report verdict <audit.jsonl>
```

reads the proxy's audit log from a sealed run and answers one question: did
anything other than the model API leave the VM, or try to? A run is clean
when every decision in the log is an allowed request to a reverse-proxied
endpoint (`kind: api`, `decision: allow`). An allowed tunnel counts against
it as much as a denied one — the point is that nothing else was reached —
and so do a denied API path, a shadow-mode `would_deny`, and a request
refused past its budget (`over_budget`): the run did not finish within what it
was given. So does a refused host-local destination (`host_local`). So does
a log that reached its size cap (`audit_log_capped`): what came after it is
missing, and the report says so.

| Exit | Meaning | Output |
|------|---------|--------|
| 0 | clean (an empty log too: the proxy saw nothing) | one line: `egress verdict: clean — N model-API request(s), no other egress` |
| 2 | not clean | `egress verdict: NOT CLEAN — …`, then each other decision, counted: `decision kind host:port` (`host/path` for an API one) |
| 65 | a line is not a proxy decision — truncated, blank, foreign | `egress verdict: INVALID — …` with the first such line's number |
| 66 | no log at the path | error on stderr |

A log that cannot be read is never clean: an audit run should treat 65 and
66 the way it treats 2.

## Checks

`nix flake check` runs the proxy's Go unit tests, the `egress-report`
summariser against a synthesised capture and its verdict against synthesised
audit logs, a multi-node `nixosTest` (`egress-integration`) that drives the
real proxy — reverse-proxy strip/inject, path allowlist, method and `*`
rules with Basic auth on a forge endpoint, `CONNECT` allow/deny with port
grants and a closed tunnel, host-local refusal in both modes, upstream-proxy
chaining, a session budget, and `verdict` on
its real log —
across four VMs, and one (`guest-pod-network`) that
runs the guest module without slirp: policy as instance data, the proxy
environment exported by the guest, direct egress refused.

## Development

```sh
nix develop          # pinned Go (go-overlay), golangci-lint, gofumpt, release tooling
make hooks           # once per clone: lint on commit
make lint test build # the Go gates CI runs; `make test` enforces 80% coverage
make check           # nix flake check, including the nixosTests (needs KVM)
make diff-closures   # what a flake.lock bump actually changes
```

Commits follow [Conventional Commits](https://www.conventionalcommits.org/):
the type decides the next version and the release-notes section.

## Releasing

```sh
make release-tag-preview   # the version gsemver would cut
make release-tag           # write VERSION, commit, signed tag, push
```

The tag push runs CI's `release` job: `make release` renders the notes with
git-cliff (`cliff.toml`) and publishes the GitHub release. `make
release-notes` previews them. `VERSION` is the single source of truth; the
flake reads it for the package version and stamps it into `egress-proxy
-version`.

## Design

The rationale for each mechanism is in the header comment of the file that
implements it (`modules/*.nix`, `proxy/*.go`).
