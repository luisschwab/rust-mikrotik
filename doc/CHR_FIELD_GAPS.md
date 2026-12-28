# CHR field follow-up

The [2026-12-24 audit](CHR_COVERAGE_PROGRESS.md) left 353 fields unseen across 91 models. The groups
suggest where to test next. For current gaps, see `field_gaps` in
`mikrotik-qemu-runner/.chr-cache/resume/progress.json` after
[planning](ROUTEROS_API_DISCOVERY.md#resume-from-local-evidence).

| Next test     | Fields |
| :------------ | -----: |
| Hardware      |    200 |
| Runtime       |     52 |
| Configuration |     40 |
| Peer          |     32 |
| Sensitive     |     15 |
| Version       |     14 |
| **Total**     |    353 |

## Reading the evidence

Count a field only when it appears in a native response. The audit confirmed six of the original 359
gaps, covering four package fields, firewall `hw-offload` and VRF `comment`. The nine streaming
sniffer fields rely on saved captures.

Of 200 hardware candidates, 84 had no successful read, 75 returned no rows and 41 returned rows
without the field. Confirm these cases on a physical device.

| Device or condition | Evidence needed |
| :------------------ | :-------------- |
| Switch chip and bridge | VLAN membership and port statistics with active hardware offload |
| Wireless and WiFi radios | A registered station on each supported driver family |
| RouterBOARD | Model, firmware, sensors, LEDs and peripheral capabilities on applicable boards |
| Serial interface | A configured remote access port with an active local peer |
| Offloaded routes | Forwarding state on hardware supporting L3 offload |

For physical captures, record the release, board family and exact command. Request the smallest
useful projection. Exclude serial numbers, credentials, executable scripts and payloads. Keep
hardware results separate from the CHR software command totals.

## Hardware

Use a device with the relevant switch chip, board, sensor, radio or peripheral.

- `WirelessRegistration` on `/interface/wireless/registration-table/print`
  `.id` `802.1x-port-enabled` `ap` `authentication-type` `bridge` `bytes` `compression` `distance`
  `encryption` `frame-bytes` `frames` `framing-limit` `framing-mode` `group-encryption`
  `hw-frame-bytes` `hw-frames` `interface` `last-activity` `last-ip` `mac-address`
  `management-protection` `nstreme` `nstreme-plus` `p-throughput` `packets` `radio-name`
  `routeros-version` `rx-ccq` `rx-rate` `signal-strength` `signal-strength-ch0`
  `signal-strength-ch1` `signal-to-noise` `strength-at-rates` `tdma-retx` `tdma-rx-size`
  `tdma-timing-offset` `tdma-tx-size` `tdma-winfull` `tx-ccq` `tx-frames-timed-out` `tx-rate`
  `tx-rate-set` `tx-signal-strength` `tx-signal-strength-ch0` `tx-signal-strength-ch1` `uptime`
  `wds` `wmm-enabled`
- `EthernetSwitchPort` on `/interface/ethernet/switch/port/print`
  `.id` `default-vlan-id` `driver-rx-byte` `driver-rx-packet` `driver-tx-byte` `driver-tx-packet`
  `invalid` `name` `running` `rx-align-error` `rx-broadcast` `rx-bytes` `rx-fcs-error`
  `rx-multicast` `rx-overflow` `switch` `tx-broadcast` `tx-bytes` `tx-collision`
  `tx-excessive-collision` `tx-late-collision` `tx-multicast` `tx-underrun` `vlan-header`
  `vlan-mode`
- `EthernetSwitch` on `/interface/ethernet/switch/print`
  `.id` `cpu-flow-control` `driver-rx-byte` `driver-rx-packet` `driver-tx-byte` `driver-tx-packet`
  `invalid` `mirror-source` `mirror-target` `name` `rx-align-error` `rx-broadcast` `rx-bytes`
  `rx-fcs-error` `rx-multicast` `rx-overflow` `tx-broadcast` `tx-bytes` `tx-collision`
  `tx-excessive-collision` `tx-late-collision` `tx-multicast` `tx-underrun` `type`
- `Health` on `/system/health/print`
  `.id` `active-fan` `cpu-overtemp-check` `cpu-overtemp-startup-delay` `cpu-overtemp-threshold`
  `cpu-temperature` `current` `fan-mode` `fan-on-threshold` `fan-switch` `fan1-speed` `fan2-speed`
  `name` `power-consumption` `psu1-state` `psu2-state` `temperature` `type` `use-fan` `value`
  `voltage`
- `RouterboardSettings` on `/system/routerboard/settings/print`
  `.about` `auto-upgrade` `baud-rate` `boot-delay` `boot-device` `boot-os` `boot-protocol`
  `cpu-frequency` `disable-pci` `enable-jumper-reset` `enter-setup-on` `force-backup-booter`
  `init-delay` `memory-frequency` `preboot-etherboot` `preboot-etherboot-server`
  `protected-routerboot` `reformat-hold-button` `reformat-hold-button-max` `regulatory-domain-ce`
  `silent-boot`
- `EthernetSwitchPortIsolation` on `/interface/ethernet/switch/port-isolation/print`
  `.id` `.nextid` `disabled` `dynamic` `forwarding-type` `invalid` `name` `port-profile` `ports`
  `protocol-type` `registration-status` `switch` `traffic-type` `type`
- `WifiRegistration` on `/interface/wifi/registration-table/print`
  `.id` `auth-type` `authorized` `interface` `last-activity` `mac-address` `rx-bits-per-second`
  `rx-rate` `signal` `tx-bits-per-second` `tx-rate` `uptime`
- `Routerboard` on `/system/routerboard/print`
  `.about` `board-name` `current-firmware` `factory-firmware` `firmware-type` `minimum-firmware`
  `model` `revision` `upgrade-firmware`
- `SerialRemoteAccess` on `/port/remote-access/print`
  `active` `active-peer` `active-peer-port` `busy` `local-address` `logging-active` `remote-address`
- `Led` on `/system/leds/print`
  `.id` `default` `disabled` `interface` `leds` `type`
- `ResourceHardware` on `/system/resource/hardware/print`
  `device` `driver` `ports` `usb-version`
- `EthernetInterface` on `/interface/ethernet/print`
  `l2mtu` `switch`
- `BridgePort` on `/interface/bridge/port/print`
  `hw-offload-group`
- `Interface` on `/interface/listen`, `/interface/print`
  `max-l2mtu`
- `Ipv6Route` on `/ipv6/route/print`
  `hw-offloaded`
- `Route` on `/ip/route/print`
  `hw-offloaded`
- `RoutingRoute` on `/routing/route/print`
  `hw-offloaded`
- `Resource` on `/system/resource/print`
  `bad-blocks`

## Runtime

Capture during the indicated event, traffic, state transition or timed operation.

- `EthernetInterface` on `/interface/ethernet/print`
  `driver-rx-byte` `driver-rx-packet` `driver-tx-byte` `driver-tx-packet` `rx-align-error`
  `rx-broadcast` `rx-bytes` `rx-fcs-error` `rx-flow-control` `rx-multicast` `rx-overflow`
  `tx-broadcast` `tx-bytes` `tx-collision` `tx-excessive-collision` `tx-flow-control`
  `tx-late-collision` `tx-multicast` `tx-underrun`
- `SnifferQuickPacket` on `/tool/sniffer/quick`
  `data` `dscp` `ecn` `fragment-offset` `identification` `ip-header-size` `ip-packet-size`
  `tcp-flags` `ttl`
- `IpCloud` on `/ip/cloud/print`
  `dns-name` `public-address` `status` `warning`
- `CertificateCrl` on `/certificate/crl/print`
  `expired` `last-update` `next-update` `num`
- `RoutingStatsOrigin` on `/routing/stats/origin/print`
  `owner` `owner-dead`
- `RoutingStatsStep` on `/routing/stats/step/print`
  `procid` `sched`
- `ArpEntry` on `/ip/arp/print`
  `host-name`
- `DnsCacheEntry` on `/ip/dns/cache/all/print`, `/ip/dns/cache/print`
  `static-entry`
- `HotspotIpBinding` on `/ip/hotspot/ip-binding/print`
  `invalid`
- `ProxyConnection` on `/ip/proxy/connections/print`
  `protocol`
- `RoutingStatsProcess` on `/routing/stats/process/print`
  `retired`
- `BgpEvpn` on `/routing/bgp/evpn/print`
  `inactive`
- `RoutingBgpAggregateV6` on `/routing/bgp/aggregate/print`
  `invalid`
- `RoutingBgpNetworkV6` on `/routing/bgp/network/print`
  `invalid`
- `RoutingRipNetworkV6` on `/routing/rip/network/print`
  `invalid`
- `Certificate` on `/certificate/print`
  `expired`
- `Disk` on `/disk/print`
  `file-system`
- `ActiveUser` on `/user/active/print`
  `by-romon`

## Configuration

Create a disposable row with the named options and compare full and projected reads.

- `OvpnClientInterface` on `/interface/ovpn-client/print`
  `default-route-distance` `dial-on-demand` `disconnect-notify` `keepalive-timeout` `max-mru` `mrru`
- `IpsecIdentity` on `/ip/ipsec/identity/print`
  `match-by` `notrack-chain` `policy-template-group` `remote-certificate`
- `RoutingRipInstance` on `/routing/rip/instance/print`
  `route-gc-timeout` `route-timeout` `update-interval`
- `NeighborDiscoverySettings` on `/ip/neighbor/discovery-settings/print`
  `lldp-dcbx` `lldp-poe-power`
- `BgpPeer` on `/routing/bgp/peer/print`
  `remote.address` `remote.as`
- `BgpTemplate` on `/routing/bgp/template/print`
  `input.ignore-as-path-len` `router-id`
- `WireGuardPeer` on `/interface/wireguard/peers/print`
  `last-handshake`
- `BondingInterface` on `/interface/bonding/print`
  `lacp-system-id`
- `SerialPppClientInterface` on `/interface/ppp-client/print`
  `modem-init`
- `WifiInterface` on `/interface/wifi/print`
  `configuration`
- `IpsecPolicy` on `/ip/ipsec/policy/print`
  `ph2-state`
- `ProxyAccess` on `/ip/proxy/access/print`
  `action-data`
- `DnsForwarder` on `/ip/dns/forwarders/print`
  `verify-doh-cert`
- `KidControlDevice` on `/ip/kid-control/device/print`
  `comment`
- `IpRouteVrfV6` on `/ip/route/vrf/print`
  `bgp-nexthop`
- `Socksify` on `/ip/socksify/print`
  `comment`
- `QueueType` on `/queue/type/print`
  `pcq-dst-address6-mask-values`
- `RoutingBgpInstanceVrfV6` on `/routing/bgp/instance/vrf/print`
  `comment`
- `PimsmBsrCandidate` on `/routing/pimsm/bsr/candidate/print`
  `scope6`
- `Certificate` on `/certificate/print`
  `ca-crl-host`
- `CapsManDatapath` on `/caps-man/datapath/print`
  `openflow-switch`
- `CapsManInterface` on `/caps-man/actual-interface-configuration/print`,
  `/caps-man/interface/print`
  `comment`
- `MplsMangleRule` on `/mpls/mangle/print`
  `set-mark`
- `Watchdog` on `/system/watchdog/print`
  `no-ping-delay`
- `NtpKey` on `/system/ntp/key/print`
  `comment`
- `ToolGraphingResource` on `/tool/graphing/resource/print`
  `comment`
- `TrafficPacketTemplate` on `/tool/traffic-generator/packet-template/print`
  `assumed-ip-dst`

## Peer

Connect compatible peers and capture the negotiated session or learned routes.

- `NtpClient` on `/system/ntp/client/print`
  `last-adjustment` `last-bad-packet-before` `last-bad-packet-from` `last-bad-packet-reason`
  `last-update-before` `last-update-from`
- `Route` on `/ip/route/print`
  `bgp-med` `ospf-metric` `ospf-type` `vpn`
- `BgpSession` on `/routing/bgp/session/print`
  `remote.gr-afi` `remote.gr-time` `remote.port` `state`
- `RoutingNexthop` on `/routing/nexthop/print`
  `immediate-gw-address` `immediate-gw-interface-idx` `immediate-gw-weight`
- `MplsLdpNeighbor` on `/mpls/ldp/neighbor/print`
  `active-connect` `passive-wait` `throttled`
- `Ipv6Route` on `/ipv6/route/print`
  `ospf-metric` `ospf-type`
- `IpsecActivePeer` on `/ip/ipsec/active-peers/print`
  `comment` `dynamic-address`
- `RoutingRoute` on `/routing/route/print`
  `ospf.tag` `vpn`
- `BridgeHost` on `/interface/bridge/host/print`
  `mlag`
- `PppIpServerInterface` on `/interface/l2tp-server/print`, `/interface/ovpn-server/print`,
  `/interface/pptp-server/print`, `/interface/sstp-server/print`
  `remote-address`
- `DhcpLease` on `/ip/dhcp-server/lease/print`
  `src-mac-address`
- `Neighbor` on `/ip/neighbor/print`
  `running`
- `IpsecInstalledSa` on `/ip/ipsec/installed-sa/print`
  `AH`
- `MplsLocalMapping` on `/mpls/ldp/local-mapping/print`, `/mpls/local-bindings/print`
  `active`

## Sensitive

Review the field name and redaction policy without exporting secret values.

- `IpsecIdentity` on `/ip/ipsec/identity/print`
  `key` `password` `remote-key`
- `SerialPppClientInterface` on `/interface/ppp-client/print`
  `password`
- `WifiSecurityProfile` on `/interface/wifi/security/print`
  `passphrase`
- `DhcpServerAlert` on `/ip/dhcp-server/alert/print`
  `on-alert`
- `Ipv6DhcpClient` on `/ipv6/dhcp-client/print`
  `reconfigure-key`
- `Ipv6DhcpServerBinding` on `/ipv6/dhcp-server/binding/print`
  `reconfigure-key`
- `RoutingOspfInterfaceTemplate` on `/routing/ospf/interface-template/print`
  `auth-key`
- `CapsManAccessList` on `/caps-man/access-list/print`
  `private-passphrase`
- `License` on `/system/license/print`
  `software-id`
- `ResourceHardware` on `/system/resource/hardware/print`
  `serial-number`
- `Routerboard` on `/system/routerboard/print`
  `serial-number`
- `ScriptJob` on `/system/script/job/print`
  `script`
- `Netwatch` on `/tool/netwatch/print`
  `test-script`

## Version

Compare release-specific names, projections and metadata against the native menu.

- `BgpConnection` on `/routing/bgp/connection/print`
  `remote-address` `remote-as`
- `BgpSession` on `/routing/bgp/session/print`
  `remote-address` `remote-as`
- `BridgeVlan` on `/interface/bridge/vlan/print`
  `.about`
- `DhcpClient` on `/ip/dhcp-client/print`
  `.about`
- `DhcpServer` on `/ip/dhcp-server/print`
  `.about`
- `FirewallRule` on `/ip/firewall/filter/print`, `/ip/firewall/mangle/print`,
  `/ip/firewall/nat/print`, `/ip/firewall/raw/print`, `/ipv6/firewall/filter/print`,
  `/ipv6/firewall/mangle/print`, `/ipv6/firewall/raw/print`
  `.about`
- `Ipv6NeighborDiscovery` on `/ipv6/nd/print`
  `.about`
- `BgpVpn` on `/routing/bgp/vpn/print`
  `.nextid`
- `MplsTrafficEngInterface` on `/mpls/traffic-eng/interface/print`
  `.about`
- `License` on `/system/license/print`
  `nlevel`
- `PackageUpdate` on `/system/package/update/print`
  `latest-version`
- `RomonPort` on `/tool/romon/port/print`
  `.about`
