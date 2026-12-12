//go:build linux

package tun

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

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
