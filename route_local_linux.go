//go:build linux

package tun

import (
	"net/netip"

	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

// A link can have several roles. An overlay that carries Pod DNS does not
// by itself establish that traffic entered from a local container.
type linkRole uint8

const (
	localWorkload linkRole = 1 << iota
	redirectWorkload
	nativeDNS
)

type networkTopology struct {
	roles    map[int]linkRole
	gateways map[int]serviceForwardAction
	calico   calicoNetwork
}

// Adapters describe kernel links. Only the common planner installs rules.
type networkAdapter func(*networkTopology, netlink.Link, []netlink.Link) linkRole

var networkAdapters = [...]networkAdapter{
	inspectBridge,
	inspectFlannel,
	inspectCalico,
	inspectCilium,
}

func inspectNetwork(links []netlink.Link) networkTopology {
	t := networkTopology{
		roles:    make(map[int]linkRole),
		gateways: make(map[int]serviceForwardAction),
	}
	for _, link := range links {
		for _, adapter := range networkAdapters {
			if role := adapter(&t, link, links); role != 0 {
				t.roles[link.Attrs().Index] |= role
			}
		}
	}
	return t
}

// Docker bridges and CNI bridges share the same local ingress semantics.
// Never treat a physical LAN bridged with containers as local-only traffic.
func inspectBridge(_ *networkTopology, link netlink.Link, links []netlink.Link) linkRole {
	var roles linkRole
	switch link.Attrs().Name {
	case "cni0", "cbr0":
		roles |= nativeDNS | redirectWorkload
	}
	if link.Type() != "bridge" {
		return roles
	}
	var hasWorkload bool
	for _, member := range links {
		if member.Attrs().MasterIndex != link.Attrs().Index {
			continue
		}
		if member.Type() != "veth" {
			return roles
		}
		hasWorkload = true
	}
	if hasWorkload {
		roles |= localWorkload | redirectWorkload
	}
	return roles
}

func (t *networkTopology) needsServiceRoutes() bool {
	if len(t.gateways) != 0 || len(t.calico.workloads) != 0 {
		return true
	}
	for _, role := range t.roles {
		if role&nativeDNS != 0 {
			return true
		}
	}
	return false
}

// A DNS lookup can use the native route without needing a reply classifier.
func (t *networkTopology) classifyRoute(i int, route netlink.Route, dst netip.Prefix) (serviceDNSRoute, serviceRoute) {
	dns := serviceDNSRoute{metric: route.Priority}
	path := serviceRoute{prefix: dst}
	if route.Type != unix.RTN_UNICAST {
		return dns, path
	}
	dns.direct = t.calico.directRoute(i, route)
	dns.service = t.roles[route.LinkIndex]&nativeDNS != 0
	if action, gateway := t.gateways[route.LinkIndex]; gateway && route.Gw != nil {
		dns.service = true
		path.forward = action
	}
	if workload := t.calico.localPod(route, dst); workload != "" {
		dns.service = true
		if t.calico.bpf {
			path.iif, path.forward = workload, calicoWorkloadProbe
		}
	}
	return dns, path
}
