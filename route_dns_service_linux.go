//go:build linux

package tun

import (
	"net/netip"
	"sort"
)

// Service bypass can operate without a local DNS listener, e.g. a /32 TUN
// with DNS disabled. DNS setup itself validates its required addresses.
func (o *Options) serviceDNSListeners() []netip.Addr {
	addresses, _ := o.DNSServerAddress()
	return addresses
}

// ServiceDNSAddresses reports discovered backends, independently of installed rules.
func (t *NativeTun) ServiceDNSAddresses() []netip.Addr {
	if t.routeMonitor == nil {
		return nil
	}
	t.routeMonitor.access.RLock()
	defer t.routeMonitor.access.RUnlock()
	return backendAddresses(t.routeMonitor.observed)
}

func backendAddresses(backends []serviceDNSBackend) []netip.Addr {
	addresses := make(map[netip.Addr]bool)
	for _, backend := range backends {
		addresses[backend.endpoint.Addr()] = true
	}
	result := make([]netip.Addr, 0, len(addresses))
	for address := range addresses {
		result = append(result, address)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Less(result[j]) })
	return result
}

// ServiceDNSDestinations includes virtual services and their current backends.
func (t *NativeTun) ServiceDNSDestinations() []netip.Addr {
	if t.routeMonitor == nil {
		return nil
	}
	t.routeMonitor.access.RLock()
	defer t.routeMonitor.access.RUnlock()
	return append(backendAddresses(t.routeMonitor.observed), t.routeMonitor.observedServices...)
}

func (o *Options) serviceDNSPorts() []uint16 {
	ports := map[uint16]bool{53: true}
	for _, rule := range o.DNSHijack {
		if rule.Address.Port() != 0 {
			ports[rule.Address.Port()] = true
		}
	}
	result := make([]uint16, 0, len(ports))
	for port := range ports {
		result = append(result, port)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}

// ServiceDNSBackends retains listener protocols and ports for reply protection.
func (t *NativeTun) ServiceDNSBackends() []DNSHijackRule {
	if t.routeMonitor == nil {
		return nil
	}
	t.routeMonitor.access.RLock()
	defer t.routeMonitor.access.RUnlock()
	result := make([]DNSHijackRule, 0, len(t.routeMonitor.observed))
	for _, backend := range t.routeMonitor.observed {
		network := "udp"
		if backend.protocol == 6 {
			network = "tcp"
		}
		result = append(result, DNSHijackRule{Network: network, Address: backend.endpoint})
	}
	return result
}
