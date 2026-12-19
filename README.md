# WG Uplink

A LuCI page and local controller for preferred/fallback WireGuard uplinks on OpenWrt.

**Network → WG Uplink**

The page lists every saved WireGuard interface and any runtime-only WG devices. Only enabled peers with a **configured endpoint** can be managed. A learned endpoint on an inbound-only peer does not make it an outbound peer.

The counterpart is assumed to have one uplink, or to already implement sticky return-path routing. This application controls the local router only. The optional, independently installed receiver service covers a counterpart with multiple uplinks.

## Version 1.4.2

The optional standalone receiver is updated to 1.2.1. It avoids replacing
unchanged routes each polling cycle while continuing to repair kernel drift
and preserve fail-closed return paths. See [receiver documentation](receiver/README.md).

## Features

- Per-peer preferred logical uplink and optional second uplink, with IPv4/IPv6 preference.
- Optional other-family fallback on the same provider, followed by active restoration of the preferred family.
- Per-peer pings per target per check: **5** by default, independently configurable from1–20 under Failover and Recovery.
- Separate configurable failover and recovery checks: ping loss thresholds/targets, generic TCP acceptance or iperf3 response, and DNS resolution.
- Observed failure and recovery windows: **300 seconds** by default.
- Corroborated local Internet/uplink failure fast track: **10 seconds** by default.
- Active recovery even while the fallback works.
- Shared remote-failure guard: retain the current path when all candidates fail.
- Sticky routing, ingress/egress device guards, and endpoint-family enforcement.
- Live candidate results, endpoint, handshake time, observation progress and errors.
- Optional inner-tunnel verification and rollback of a failed trial.
- Bounded RAM status/history; no periodic flash writes.

New policies default to ping only: fail at 100% loss and recover below 100% loss. TCP and DNS can be enabled independently. Generic TCP defaults to port443; iperf3 commonly uses5201. Migrated settings are preserved.

Outbound selection works on IPv4-only uplinks with private RFC1918 or CGNAT addresses; it does not require public IPv4, IPv6, inbound port forwards, UPnP, or the proposed coordinator. An absent IP family is unavailable independently of the usable family. The remote endpoint must still be reachable through the selected path. WG virtual-client addresses and mwan3/PBR remain independent features.

## Usage

1. Open Network → WG Uplink, then Configure on a peer with a saved endpoint.
2. Enable management and select the preferred uplink. Set Fallback uplink to None for one dual-stack link, or select a different uplink.
3. Choose each configured uplink's preferred IP family. For single-link IPv6/IPv4 failover, enable Allow the other IP family on this uplink.
4. Set failover/recovery checks and windows.
5. Save & Apply.

With one dual-stack link, the candidates are the preferred family and (when allowed) the other family on that same uplink. IPv6 preference therefore gives IPv6 → IPv4 failover and IPv4 → IPv6 recovery; IPv4 preference reverses the order. Existing two-uplink policies retain their candidate order. Leaving the other-family option off keeps that family unavailable for selection.

Source-pinned probe tables retain directly connected routes on their selected device and direct private LAN/WireGuard routes. This keeps local management replies off the upstream gateway. Default routes, gateway-routed prefixes and another provider's public connected prefixes are not copied. Only cached, application-owned direct routes are removed when they disappear.

A reachable preferred family is not replaced by a lower-priority family merely because that family meets a stricter recovery policy sooner. Loss is evaluated against the configured threshold.

If the peer uses separate A/AAAA hostnames, enter IPv4/IPv6 aliases under Advanced. Network endpoint definitions and private keys are not rewritten.

Static uplinks without a gateway need a gateway override. Devices, native addresses and gateways are derived from netifd, including DHCPv6 siblings and MBIM child interfaces. No fixed USB/device indices are required.

Select the parent uplink (for example wan3). The controller resolves netifd's wan3_4/wan3_6 children and configured device=@parent aliases separately for each IP family, even when the child has a different L3 device. PPPoE's dynamically created _6 is handled the same way. Gateway-free PPP defaults are supported. The dropdown names detected children, and live checks show the resolved logical interface plus device. Down children are not treated as usable through stale kernel addresses.

IPv6 probes require a usable native global source address on the resolved path; a delegated prefix alone is not a WAN source address.

Candidate checks are outside WireGuard and source-pinned. Optional verification addresses are checked inside WG after selection; at least one must reply.

### LAN roles and unmanaged peers

A clean installation contains **no peer policies**. Every discovered peer starts unmanaged, and the optional receiver is disabled. Installing or starting the app does not automatically select uplinks. Existing administrator policies survive upgrades. Disabling the last policy on a WG interface restores the original socket mark and removes app-owned selection routes, probes and policy hooks.

LAN role detection uses firewall zones and enabled forwarding to a separate NAT/masqueraded physical upstream. Network names alone do not determine the role. Aliases sharing the LAN bridge inherit the same role. A WG tunnel masquerade alone does not identify an edge router.

- **Edge router downstream LAN:** IPv4 delegates to the existing LAN/mwan3 policies; IPv6 uses Core's ordinary default routing. Neither family gets a static uplink selector or br-lan egress guard. This does not invoke per-client IPv6 prefix selection. If Core has only source-specific IPv6 defaults and no ordinary unbound default, this candidate reports unavailable until a usable normal IPv6 default exists.
- **Side router LAN:** use the normal direct-uplink resolver, native address and gateway, just like another conventional uplink.
- **No enabled policy for a peer:** leave it to normal OpenWrt routing. An explicitly enabled receiver remains an independent function.

For edge LAN IPv4, the app evaluates the selected LAN interface's source address/input device against the active native `mwan3_rules`, retains destination/IPset/protocol/port matches and order, and calls the existing mwan3 policy chains. It reuses their current health, weights and conntrack mark field; it does not maintain another ISP database or load-balancing algorithm. Only the configured WG endpoint/port and socket identity enter these hooks. Native connected-network handling is retained. Hooks are reconciled after mwan3 changes and removed when no longer needed. Health probes use the LAN address so they follow native LAN policies too.

If mwan3 is absent, ordinary OpenWrt output routing applies. Arbitrary third-party source/MAC-specific client policies are not translated. This is a router-hosted WG connection, represented by the selected LAN interface address, rather than any particular LAN client. Detection relies on configured forwarding/NAT; unusual custom firewall scripts may require explicit direct uplinks instead.

### Timing

Probe interval defaults to10seconds and is configurable from5–60seconds. Timers use monotonic elapsed time. Monitoring gaps restart observation; extra hotplug/check requests cannot shorten it. Actual switch time includes probe/scheduler latency.

### Ping sample size

In a peer's Failover and Recovery tabs, set **Pings per check** independently. Both default to5, including existing configurations without an explicit count. Each setting applies per target and candidate path. Identical target/count samples are shared between failure and recovery; different counts use independent samples.

One target with5 probes gives20-percentage-point steps. Multiple targets combine actual sent/received counts for that check. This is not a rolling average over the observation window. Targets run in parallel; larger samples may lengthen a monitoring cycle, so the probe interval is a minimum scheduling interval.

### TCP and DNS

Generic TCP requires a connection to be accepted. The iperf3 check sends a37-byte cookie, reads one protocol-state byte and closes before parameters/streams. It never runs a bandwidth test. A busy response proves service reachability.

DNS checks bind the candidate source address, query A/AAAA according to family, and try TCP if UDP does not answer. Defaults are Cloudflare and Google in that family; custom servers are supported.

### Configurable socket marks

Under Monitoring, Generated socket mark base and Socket mark match mask define the namespace for app-generated interface marks. Defaults are 0x80000000 and 0x800000ff. The mask must include the base and at least six free bits for peer allocation. Slot IDs are deposited into those free bits, allowing another field layout when required.

The configured mwan3 mmx_mask is detected automatically. Overlap and collisions with existing external RPDB mark rules are rejected before saving. Changing the namespace updates marks owned by the app and their routing matches; existing nonzero WG interface marks are preserved. UCI options are globals/main socket_mark_base and socket_mark_mask in /etc/config/wg_uplink.

### Sticky paths

Destination/address-family/UDP-port rules and the WG interface mark select each peer's uplink. Different peers on one WG interface can use different uplinks.

Provider tables have unreachable defaults to prevent fall-through to another WAN. Input/output guards constrain known endpoint traffic to the selected device/family. Endpoint updates and route-cache invalidation prevent an old cached underlay from surviving a switch.

Generated marks use a high-bit identity and masked route matching, so mwan3 can update its own mark field without overriding the WG selection. Existing nonzero WG marks are retained; their mwan3-owned bits are excluded from matching, and a mark with no remaining identity is rejected. A newly assigned mark is restored when the last policy on the interface is disabled. Private/preshared keys are never returned by RPC.

Two devices sharing the same source IP are rejected rather than reporting incorrectly attributed health results.

## Receiver tab and independent installation

The **Receiver** tab shows every running WG interface, its listener and each peer's status: **Actively pinned**, **Enabled; waiting for inbound traffic**, **Excluded: locally initiated**, or **Disabled**. Active pins include the learned remote endpoint, return uplink/device and IP family.

The receiver learns incoming WG UDP flows in the kernel and routes replies through the same uplink. Its separate configuration, daemon and package work without this LuCI app. The selector can remain entirely disabled while receiver learning runs.

- Initiating router: install this app; enable only the intended outbound peer policies.
- Receiving router: install only [receiver/](receiver/README.md), with no LuCI dependency.
- Router doing both: install both and manage the independent receiver through the Receiver tab.

The Receiver configuration also exposes **Receiver mark mask**, independently of the outbound socket mark settings. New installations reserve `0x00fc0000`; existing configurations without an explicit mask retain the legacy `0x3f000000`. The field is checked against existing IPv4/IPv6 rules and known mwan3/socket allocations. Disable learning and drain old pins before changing it; active namespace changes are rejected. See [receiver migration and allocation details](receiver/README.md).

## Installation

### OpenWrt package build

Place this directory in a LuCI feed's applications/luci-app-wg-uplink directory, then build with the normal SDK/buildroot. The Makefile declares dependencies and the UCI conffile.

This repository contains source; no SDK-built APK/IPK is claimed.

### Manual source installation

Requires root, WG tools, ip-full, nftables, ucode/UCI, rpcd ucode support and Python3.

    python3 install.py --install --activate

To include the independently running receiver addon:

    python3 install.py --install --with-receiver --activate

Existing /etc/config/wg_uplink is preserved. The installer adds installed files to sysupgrade preservation. With --activate, it restarts rpcd and enables/starts the service.

The launcher also supports Kwrt's existing private Python runtime at /opt/wgclients-python. It does not replace system libraries or install that runtime.

No outbound policy or receiver learning is enabled by the generic installer. Configure actual interfaces in LuCI and refresh LuCI after installation.

## Operations

    /etc/init.d/wg-uplink status
    /etc/init.d/wg-uplink restart
    /usr/sbin/wg-uplink status
    /usr/sbin/wg-uplink kick

- Configuration: /etc/config/wg_uplink
- RAM state: /var/run/wg-uplink/
- History: /var/run/wg-uplink/history/
- Service: wg-uplink

An old controller's entry point can delegate to "wg-uplink kick". Retire its independent cron/route writer before managing the same peer here.

Owned resources for peer slots1–32: selection priorities301–332, source priorities504–631, and tables starting48008. Initial collisions are rejected. The owned nftables table is "inet wg_uplink". Other network/firewall UCI, management policies and per-client IPv6 controls are not rewritten.

Disabling a policy removes its owned rules/tables and restores its original endpoint. The original interface mark is restored when no managed peers remain. Disable policies and stop the service before package removal.

After an OS/ABI upgrade, reinstall matching runtime dependencies if needed. RAM history/timers reset on reboot.

## Persistent action log

Click **Show log** at the far right of the WG Uplink title. The popup matches the WG Uplink page width, is capped to the viewport on small screens, and combines uplink and receiver entries newest first, with Refresh and expandable action/data fields. The read-only logs RPC uses the same LuCI read ACL as status.

Each JSONL entry contains timestamp, date, time, timezone and UTC offset; scope (uplink/receiver); trigger; action; and data. Data includes check results and observation timing for a switch, before/after values for settings and interface resources, or attempted/restored paths for a rollback.

Persistent journals:

- /etc/wg-uplink/actions.jsonl
- /etc/wg-sticky-receiver/actions.jsonl

Each scope keeps the active file plus .1 and .2 rotations, up to approximately 1 MiB per file. Entries larger than 128 KiB retain a marked preview. Files are root-only and synced after append. Both installers and package keep.d lists preserve the journal directories during system upgrades.

Only changes are recorded: applied path changes, rollback, source/device/gateway/availability refreshes, nftables repair/reconciliation, owned-resource cleanup, and actual settings writes through the app. Identical saves and routine healthy/unhealthy probes without an applied change are silent. Packet counters and peer enumeration order do not cause a firewall rewrite or log entry.

Service startup is the trigger when it actually applies/repairs resources. Existing service-stop behavior retains installed networking, so stopping an already configured monitor alone does not create a network-action entry. Disable policies/receiver to perform and log cleanup before removal. Kernel per-packet receiver learning is not a traffic journal.

CLI:

    wg-uplink logs
    wg-sticky-receiver logs

Logging failures are reported on stderr without making a working tunnel fail. Historical minute-by-minute probe samples remain separately in RAM.

## Tests

Backend tests without real network changes:

    python3 tests/test_backend.py root/usr/libexec/wg-uplink.py

Additional routing and receiver tests:

    python3 tests/test_receiver.py
    python3 tests/test_receiver_marks.py
    python3 tests/test_probe_routes.py
    python3 tests/test_family.py
    python3 tests/test_mwan3.py
    python3 tests/test_actions.py

Render and form serialization fixture (Node.js on a development machine):

    node tests/test_render.js htdocs/luci-static/resources/view/network/wg_uplink.js status.json

Use a sanitized status response for status.json; it is not checked into Git.

Optional root-only installed-instance checks: tests/test_live_rpc.py and tests/test_http_ui.py.
The RPC test expects one enabled IPv6-preferred peer, saves the same policy, and makes bounded DNS/TCP probes without bandwidth tests. HTTP checks use short-lived test sessions, not a user's password.

JavaScript syntax/render fixtures and authenticated HTTP route/RPC tests were used during deployment. Browser visual acceptance is separate.

## Upstream components

Uses LuCI/rpcd/ucode, netifd, Linux policy routing, nftables and WireGuard tools; no new tunnel protocol.

- [OpenWrt PPP IPv6 dynamic-child implementation](https://git.openwrt.org/openwrt/openwrt/tree/?path=package%2Fnetwork%2Fservices%2Fppp%2Ffiles%2Flib%2Fnetifd%2Fppp6-up)
- [OpenWrt MBIM setup](https://openwrt.org/docs/guide-user/network/wan/wwan/ltedongle)
- [LuCI](https://github.com/openwrt/luci)
- [WireGuard tools](https://git.zx2c4.com/wireguard-tools/)
- [iperf3 protocol](https://github.com/esnet/iperf/blob/master/src/iperf_api.h)

See [design and ownership](docs/DESIGN.md) for the routing model, policy semantics and migration notes.

MIT licensed; see LICENSE.
