# WG Sticky Receiver

Independent receiver-side service for OpenWrt. **No LuCI, no WG Uplink selector, and no outbound uplink policy is required.**

It automatically discovers local WG listen ports and upstream netifd interfaces with native addresses/gateways. A configured local-outbound peer's current endpoint is excluded. Other incoming WG UDP flows are marked by ingress uplink; local replies restore that mark and use the same uplink.

Learning is in nftables/conntrack, not one tcpdump process per listener. It learns only original inbound flows and restores reply-direction marks. Receiver-only listeners reject fresh locally initiated flows, which otherwise could advertise an unintended source address and cause the remote WG peer to roam. Configured outbound listeners are exempt; known inbound peers on mixed listeners receive tuple-specific guards. Existing incorrectly learned outbound flows must be cleared when migrating.

## Version 1.2.1: quiet route reconciliation

Every cycle checks actual kernel state. Unchanged guard, gateway and default
routes are left alone; missing or incorrect routes are repaired. Source/gateway
changes converge before obsolete unicast routes are removed. Unavailable and
retired uplinks retain their unreachable default, without flushing the table.
This removes periodic IPv6 route notifications without disabling drift repair or
changing connection marks, routing tables, or return-path policy.

Regression tests include real IPv4/IPv6 route reconciliation in an isolated
namespace, source/gateway changes, deleted routes and guards, unavailable paths,
and gateway-free point-to-point paths. Existing namespace tests verify incoming
flow marking and same-ingress replies. This release does not add syslog handling.

## Install on the receiving router

    python3 install.py --install --activate
    wg-sticky-receiver enable

Defaults are disabled until explicitly enabled. A normal WAN setup requires no per-peer configuration.

Optional restrictions/overrides:

    wg-sticky-receiver configure '{"enabled":"1","uplinks":["wan1","wan2"],"gateways":[],"interval":10}'

Static upstreams without default gateways need entries such as "wan2=192.0.2.1". Do not guess downstream LANs as uplinks; autodetection deliberately requires an upstream gateway.

Dependencies: Python3, WireGuard tools, ip-full, firewall4/nftables, ucode/UCI, ubus, and conntrack (or the kernel conntrack proc file). There is no LuCI/rpcd dependency.

The Makefile can build a separate wg-sticky-receiver package. The manual installer preserves configuration and adds installed files to sysupgrade preservation.

## Optional LuCI management

If the full WG Uplink app is also installed, its **Receiver** tab configures this independent service and shows live per-interface/per-peer pin status. Outbound policies can all remain disabled.

The receiver still runs without the app. It does not use or require that app's state files.

## Status and controls

    wg-sticky-receiver status
    wg-sticky-receiver plan
    wg-sticky-receiver disable
    /etc/init.d/wg-sticky-receiver status

- Configuration: /etc/config/wg_sticky
- RAM state: /var/run/wg-sticky-receiver/
- Owned nft table: inet wg_uplink_receiver
- Receiver mark field: configurable through `receiver/main mark_mask` in `/etc/config/wg_sticky` (LuCI: **Receiver mark mask**). New installations declare `0x00fc0000`; old configurations without this option retain `0x3f000000`.
- Routing priorities: 201–232
- Routing tables: starting49002

Other mark bits are preserved. The mask must be a nonzero 32-bit integer with at least six bits; uplink slot IDs are deposited into those bits, including sparse/non-contiguous fields. The same encoding is used by nftables, IPv4/IPv6 policy rules and live pin status. Uplink status resolves the device separately for each address family.

Read-only preflight rejects overlaps with configured mwan3/socket-mark fields, existing WG socket marks, and external IPv4/IPv6 RPDB mark masks. Only an exactly matching, recorded receiver-owned rule is excluded. Validation also runs during enabled reconciliation, so SSH edits do not bypass it. A default mask is not universally free: for example `0x40000` conflicts with the new-install field and will be rejected.

To change an existing namespace, first disable the receiver and wait for cleanup. Then let old receiver-marked UDP sessions expire, or remove only the identified sessions during maintenance. Changing a mask with active/partially installed receiver resources or stale pins is rejected; no broad conntrack flush is performed. Then save the mask and re-enable:

    wg-sticky-receiver configure '{"enabled":"0"}'
    # Wait until status reports inactive and old pinned sessions have expired.
    wg-sticky-receiver configure '{"mark_mask":"0x00fc0000"}'
    wg-sticky-receiver enable

The installer preserves existing UCI configuration. The legacy default is retained for existing configurations so an upgrade does not silently reinterpret active connection marks. On routers with DNAT field `0x30000000`, the old receiver field overlaps; choose a free field before enabling the receiver. Routing priorities and table IDs are unchanged by this release.

Each ingress uplink has IPv4/IPv6 return tables with unreachable defaults. Removed uplink slots retain fail-closed handling while enabled and are not reused in the same boot. Conntrack expiry removes old per-flow learning naturally.

The status associates marked UDP flows with WireGuard's authenticated learned endpoints. It reports:
- actively pinned, including uplink/device/family;
- enabled but waiting for inbound traffic;
- excluded because a local endpoint is configured.

The module does not accept firewall traffic, open WAN ports, change NAT, or configure remote peers. Existing firewall/port-forwarding rules must already allow the intended WG listener.

## Persistent action log

The standalone service writes /etc/wg-sticky-receiver/actions.jsonl, with two rotations and a 1 MiB limit per file. Journals are persistent and preserved during system upgrades. Read them using wg-sticky-receiver logs, or the full app's Show log popup. No LuCI dependency is introduced.

Only actual settings writes, route/firewall reconciliation, repair and cleanup are recorded, with before/after values. Unchanged discovery and kernel per-packet learning are silent.

## Migration and removal

Retire any older sticky route watcher only after verifying the new live pins and return paths. Do not leave independent writers managing the same receiver.

Before removing this service, disable it and allow cleanup to finish, then stop/disable its init service. It owns only its own routes/rules/nft table; ordinary defaults and WG peer configuration are unchanged.

## Tests

From the repository root:

    python3 tests/test_receiver.py
    python3 tests/test_receiver_marks.py

The optional namespace test requires root, network namespaces and kmod-veth:

    python3 tests/test_receiver_netns.py

A smaller root-only test needs only disposable network namespaces and loopback, without veth:

    python3 tests/test_receiver_mark_netns.py

Nft syntax and actual live WG peer pins were checked during deployment. The namespace test cannot run on kernels without veth support.
