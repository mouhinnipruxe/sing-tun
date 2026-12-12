//go:build linux

package tun

import (
	"net/netip"
	"strings"

	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

const calicoWorkloadPrefix = "cali"

type calicoNetwork struct {
	workloads   map[int]string
	vxlanParent [2]int
	bpf         bool
}

func inspectCalico(t *networkTopology, link netlink.Link, _ []netlink.Link) linkRole {
	a := link.Attrs()
	switch a.Name {
	case "vxlan.calico", "vxlan-v6.calico":
		if vxlan, ok := link.(*netlink.Vxlan); ok {
			i := 0
			if a.Name == "vxlan-v6.calico" {
				i = 1
			}
			t.calico.vxlanParent[i] = vxlan.VtepDevIndex
		}
		return nativeDNS | redirectWorkload
	case "tunl0", "wireguard.cali", "wg-v6.cali":
		return nativeDNS | redirectWorkload
	case "bpfin.cali":
		if link.Type() == "veth" {
			t.gateways[a.Index] = noServiceForwardAction
			t.calico.bpf = true
		}
		return redirectWorkload
	}
	if link.Type() == "veth" && strings.HasPrefix(a.Name, calicoWorkloadPrefix) {
		if t.calico.workloads == nil {
			t.calico.workloads = make(map[int]string)
		}
		t.calico.workloads[a.Index] = a.Name
		return localWorkload | redirectWorkload
	}
	return 0
}

func (c *calicoNetwork) probeTopology(monitor *routeMonitor, generation uint64) *calicoTopology {
	if !c.bpf || monitor == nil {
		return nil
	}
	return &calicoTopology{
		generation: generation,
		version:    &monitor.topologyVersion,
		workloads:  c.workloads,
		uplinks:    make(map[int][]netip.Addr),
	}
}

func (c *calicoNetwork) localPod(route netlink.Route, dst netip.Prefix) string {
	if !dst.IsSingleIP() {
		return ""
	}
	// IPv6 on-link routes are reported with universe scope.
	if route.Family == unix.AF_INET6 {
		if len(route.Gw) != 0 || route.Via != nil || len(route.MultiPath) != 0 {
			return ""
		}
	} else if route.Scope != netlink.SCOPE_LINK {
		return ""
	}
	return c.workloads[route.LinkIndex]
}

// CrossSubnet also uses the VXLAN parent for unrelated LAN and Internet routes.
func (c *calicoNetwork) directRoute(i int, route netlink.Route) bool {
	return route.LinkIndex != 0 && route.LinkIndex == c.vxlanParent[i] &&
		route.Gw != nil && route.Flags&unix.RTNH_F_ONLINK != 0
}

func addCrossSubnetDNSRoutes(next [2]serviceRoutePlan, routes map[netip.Prefix]serviceDNSRoute, backends []DNSHijackRule) {
	// Only the discovered DNS socket on a direct route belongs to the service.
	// Stop at the longest match, even if a more specific route is not Calico's.
	for _, backend := range backends {
		addr := backend.Address.Addr()
		if backend.Address.Port() != 53 {
			continue
		}
		for bits := addr.BitLen(); bits > 0; bits-- {
			prefix, _ := addr.Prefix(bits)
			route, found := routes[prefix]
			if !found {
				continue
			}
			if route.direct && !route.service {
				path := serviceRoute{prefix: netip.PrefixFrom(addr, addr.BitLen()), lookupBits: bits, dnsProtocol: unix.IPPROTO_UDP}
				if backend.Network == "tcp" {
					path.dnsProtocol = unix.IPPROTO_TCP
				}
				next[path.family()].routes[path] = true
			}
			break
		}
	}
}
