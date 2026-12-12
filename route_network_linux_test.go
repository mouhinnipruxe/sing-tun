//go:build linux

package tun

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func addCiliumTestGateway(t *testing.T) {
	t.Helper()
	runTestIP(t, "link", "add", "cilium_host", "type", "veth", "peer", "name", "cilium_net")
	runTestIP(t, "addr", "add", "172.28.0.1/30", "dev", "cilium_host")
	runTestIP(t, "link", "set", "cilium_host", "up")
	runTestIP(t, "link", "set", "cilium_net", "up")
	runTestIP(t, "route", "add", "10.86.0.0/24", "via", "172.28.0.2", "dev", "cilium_host")
}

func TestMixedServiceBackendOwnership(t *testing.T) {
	for _, backend := range []string{"nftables", "legacy"} {
		t.Run(backend, func(t *testing.T) {
			runCalicoIntegration(t, func() {
				setupForwardingPeers(t, "cali-backend")
				runTestIP(t, "link", "add", "bpfin.cali", "type", "veth", "peer", "name", "bpfout.cali")
				addCiliumTestGateway(t)
				runTestIP(t, "route", "add", "default", "via", "192.0.2.2", "dev", "edge0")
				pod := netip.MustParsePrefix("10.85.1.27/32")
				remote := netip.MustParsePrefix("10.86.0.0/24")
				runTestIP(t, "route", "add", pod.String(), "dev", "cali-backend")
				n := startTestAutoRoute(t, 0)
				n.routeAccess.Lock()
				defer n.routeAccess.Unlock()
				b := n.dnatBypass
				require.NotNil(t, b)
				if backend == "legacy" {
					useLegacyServiceFirewall(t, b)
				} else {
					require.True(t, b.useNFTables)
				}
				require.NoError(t, n.refreshServiceRoutes())
				ready := func(prefix netip.Prefix, action serviceForwardAction) bool {
					return b.serviceClassifierReady(0, serviceRoute{prefix: prefix, forward: action})
				}
				require.True(t, ready(pod, calicoWorkloadProbe))
				require.True(t, ready(remote, ciliumReply))
				require.False(t, ready(pod, ciliumReply), "the Calico pod has no Cilium gateway route")
				require.False(t, ready(remote, calicoWorkloadProbe), "the Cilium subnet has no Calico workload device")
				require.True(t, b.calicoQueue.scopes[0].hasBackend(pod.Addr()))
				require.False(t, b.calicoQueue.scopes[0].hasBackend(netip.MustParseAddr("10.86.0.42")))

				runTestIP(t, "route", "del", pod.String())
				require.NoError(t, n.refreshServiceRoutes())
				require.Nil(t, b.calicoQueue)
				require.True(t, ready(remote, ciliumReply))
				runTestIP(t, "route", "add", pod.String(), "dev", "cali-backend")
				require.NoError(t, n.refreshServiceRoutes())
				runTestIP(t, "route", "del", remote.String())
				require.NoError(t, n.refreshServiceRoutes())
				require.True(t, ready(pod, calicoWorkloadProbe))
				require.False(t, ready(remote, ciliumReply))
				runTestIP(t, "route", "del", pod.String())
				require.NoError(t, n.refreshServiceRoutes())
				require.Nil(t, b.calicoQueue)
			})
		})
	}
}

func TestNetworkInterfaceRoles(t *testing.T) {
	runCalicoIntegration(t, func() {
		for _, bridge := range []string{"docker0", "br-custom", "cni0"} {
			runTestIP(t, "link", "add", bridge, "type", "bridge")
			runTestIP(t, "link", "add", "v-"+bridge, "type", "veth", "peer", "name", "p-"+bridge)
			runTestIP(t, "link", "set", "v-"+bridge, "master", bridge)
		}
		for _, name := range []string{"cali123", "lxc123", "cilium_host", "bpfin.cali", "lan0"} {
			runTestIP(t, "link", "add", name, "type", "veth", "peer", "name", "p-"+name)
		}
		// The IPIP driver can create tunl0 in every new network namespace.
		if _, err := net.InterfaceByName("tunl0"); err != nil {
			runTestIP(t, "link", "add", "tunl0", "type", "dummy")
		}
		for _, name := range []string{"flannel.1", "flannel-v6.1", "vxlan.calico", "wireguard.cali"} {
			runTestIP(t, "link", "add", name, "type", "dummy")
		}
		for prefix, name := range map[string]string{
			"192.0.2.0/24": "docker0", "198.51.100.0/24": "flannel.1", "203.0.113.0/24": "lan0",
		} {
			runTestIP(t, "link", "set", name, "up")
			runTestIP(t, "route", "add", prefix, "dev", name)
		}
		n := &NativeTun{options: Options{AutoRoute: true, AutoRouteLocalOnly: true,
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}}}
		plans, err := n.discoverServiceRoutes()
		require.NoError(t, err)
		var local []string
		var dns []netip.Prefix
		for path := range plans[0].routes {
			if path.localIngress {
				local = append(local, path.iif)
			} else if path.lookupBits > 0 {
				dns = append(dns, path.prefix)
			}
		}
		require.ElementsMatch(t, []string{"docker0", "br-custom", "cni0", "cali123", "lxc123"}, local)
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, dns)
		redirect := autoRedirect{tunOptions: &n.options}
		names, err := redirect.workloadIngress()
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"docker0", "br-custom", "cni0", "cali123", "lxc123",
			"flannel.1", "flannel-v6.1", "vxlan.calico", "tunl0", "wireguard.cali", "cilium_host", "bpfin.cali"}, names)
	})
}
