//go:build linux

package tun

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"sort"

	"github.com/metacubex/nftables"
)

type dnsSourceSnapshot struct {
	services     []netip.Addr
	destinations []serviceDNSBackend
	hasServices  [2]bool // IPVS also tracks non-DNS services for reply routing.
}

type serviceDNSBackend struct {
	protocol int
	endpoint netip.AddrPort
}

// Only IPVS destinations need IPVS route and firewall rules. All sources
// contribute to the DNS topology shared with the redirector.
type serviceDNSSnapshot struct {
	services     []netip.Addr
	destinations []serviceDNSBackend
	ipvs         dnsSourceSnapshot
}

func (b *routeMonitor) LoadSnapshot() (serviceDNSSnapshot, error) {
	b.snapshotAccess.Lock()
	defer b.snapshotAccess.Unlock()
	type source struct {
		name string
		load func() (dnsSourceSnapshot, error)
	}
	sources := []source{{"ipvs", func() (dnsSourceSnapshot, error) {
		snapshot, err := readIPVSSnapshot(b.path)
		if os.IsNotExist(err) {
			err = nil
		}
		return snapshot, err
	}}}
	if b.path == ipvsTablePath {
		sources = append(sources,
			source{"iptables", func() (dnsSourceSnapshot, error) { return readIPTablesServiceDNSFamily("iptables-save") }},
			source{"ip6tables", func() (dnsSourceSnapshot, error) { return readIPTablesServiceDNSFamily("ip6tables-save") }},
			source{"nftables-ip", func() (dnsSourceSnapshot, error) { return readNFTablesServiceDNS(nftables.TableFamilyIPv4) }},
			source{"nftables-ip6", func() (dnsSourceSnapshot, error) { return readNFTablesServiceDNS(nftables.TableFamilyIPv6) }})
	}
	if b.snapshots == nil {
		b.snapshots = make(map[string]dnsSourceSnapshot)
	}
	var snapshot serviceDNSSnapshot
	var readErr error
	services := make(map[netip.Addr]bool)
	backends := make(map[serviceDNSBackend]struct{})
	for _, source := range sources {
		next, err := source.load()
		if errors.Is(err, exec.ErrNotFound) {
			if _, observed := b.snapshots[source.name]; !observed {
				continue
			}
		}
		if err == nil {
			// A successful empty read removes stale entries; an error retains
			// only this source's last complete snapshot.
			b.snapshots[source.name] = next
		} else {
			readErr = errors.Join(readErr, err)
		}
		current := b.snapshots[source.name]
		if source.name == "ipvs" {
			snapshot.ipvs = current
		}
		for _, address := range current.services {
			services[address] = true
		}
		for _, backend := range current.destinations {
			backends[backend] = struct{}{}
		}
	}
	for address := range services {
		snapshot.services = append(snapshot.services, address)
	}
	sort.Slice(snapshot.services, func(i, j int) bool { return snapshot.services[i].Less(snapshot.services[j]) })
	snapshot.destinations = sortedServiceDNSBackends(backends)
	return snapshot, readErr
}

func sortedServiceDNSBackends(destinationSet map[serviceDNSBackend]struct{}) []serviceDNSBackend {
	destinations := make([]serviceDNSBackend, 0, len(destinationSet))
	for destination := range destinationSet {
		destinations = append(destinations, destination)
	}
	sort.Slice(destinations, func(i, j int) bool {
		addressCompare := destinations[i].endpoint.Addr().Compare(destinations[j].endpoint.Addr())
		if addressCompare != 0 {
			return addressCompare < 0
		}
		if destinations[i].protocol != destinations[j].protocol {
			return destinations[i].protocol < destinations[j].protocol
		}
		return destinations[i].endpoint.Port() < destinations[j].endpoint.Port()
	})
	return destinations
}
