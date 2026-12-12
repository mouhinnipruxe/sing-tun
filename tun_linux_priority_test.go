//go:build linux

package tun

import (
	"net/netip"
	"testing"

	"github.com/metacubex/sing/common/logger"
	"github.com/metacubex/sing/common/ranges"
	"github.com/stretchr/testify/require"
)

func TestAutoRouteIncludedInterfaceLookup(t *testing.T) {
	runCalicoIntegration(t, func() {
		setupForwardingPeers(t, "cali-pod")
		runTestIP(t, "-4", "route", "add", "default", "via", "192.0.2.2", "dev", "edge0")
		runTestIP(t, "-6", "route", "add", "default", "via", "fd51:1::2", "dev", "edge0")
		dev, err := New(Options{Name: "test-tun", MTU: 1500, AutoRoute: true, IncludeInterface: []string{"cali-pod"},
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
			Inet6Address: []netip.Prefix{netip.MustParsePrefix("fd42::1/126")}, DNSMode: DNSModeDisabled,
			IPRoute2RuleIndex: 19000, IPRoute2TableIndex: 19001, Logger: logger.NOP()})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, dev.Close()) })
		for _, family := range []struct{ flag, destination, workload, outside string }{
			{"-4", "203.0.113.8", "10.85.1.27", "192.0.2.2"},
			{"-6", "2001:db8::8", "fd52:1::27", "fd51:1::2"},
		} {
			for _, ingress := range []struct{ name, source, want string }{
				{"cali-pod", family.workload, "dev test-tun"}, {"edge0", family.outside, "dev edge0"},
			} {
				route := runTestIP(t, family.flag, "route", "get", family.destination, "from", ingress.source,
					"iif", ingress.name, "ipproto", "tcp", "dport", "443")
				require.Contains(t, route, ingress.want)
			}
		}
	})
}

func TestAutoRoutePolicyPriorityBudget(t *testing.T) {
	for _, family := range []string{"ipv4", "ipv6", "dual"} {
		t.Run(family, func(t *testing.T) {
			n := &NativeTun{options: Options{
				Name: "dns-tun", AutoRoute: true, IPRoute2TableIndex: 19001, IPRoute2RuleIndex: 19000,
				IncludeInterface: []string{"lo"}, ExcludeUID: []ranges.Range[uint32]{{Start: 42, End: 42}},
			}, dnatBypass: &autoRouteDNATBypass{}, ipvsDNSBypass: &autoRouteIPVSDNSBypass{}}
			if family != "ipv6" {
				n.options.Inet4Address = []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}
			}
			if family != "ipv4" {
				n.options.Inet6Address = []netip.Prefix{netip.MustParsePrefix("fd00::1/126")}
			}
			for _, localOnly := range []bool{false, true} {
				n.options.AutoRouteLocalOnly = localOnly
				for _, rule := range n.rules() {
					if rule.Goto >= 0 {
						require.Greater(t, rule.Goto, rule.Priority, "policy jump must move forward: %v", rule)
					}
					if rule.Table == 19001 {
						require.Less(t, rule.Priority, 19010, "bypass target must follow every TUN lookup")
					}
				}
			}
		})
	}
}
