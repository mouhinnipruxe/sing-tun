//go:build linux

package tun

import (
	"bufio"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"

	E "github.com/metacubex/sing/common/exceptions"
	"github.com/sagernet/netlink"
	"golang.org/x/exp/slices"
	"golang.org/x/sys/unix"
)

const ipvsTablePath = "/proc/net/ip_vs"

type ipvsRuleState struct {
	destinations []serviceDNSBackend
	hasServices  [2]bool
}

func (b *routeMonitor) loadIPVSDestinations() ([]serviceDNSBackend, error) {
	snapshot, err := b.LoadSnapshot()
	return snapshot.ipvs.destinations, err
}

func (b *routeMonitor) ipvsDestinations() []serviceDNSBackend {
	b.access.RLock()
	defer b.access.RUnlock()
	return append([]serviceDNSBackend(nil), b.ipvs.destinations...)
}

func (b *routeMonitor) replaceIPVSDestinations(destinations []serviceDNSBackend) {
	b.access.Lock()
	b.ipvs.destinations = append([]serviceDNSBackend(nil), destinations...)
	b.access.Unlock()
}

func (b *routeMonitor) setIPVSActive(hasServices [2]bool) {
	b.access.Lock()
	b.ipvs.hasServices = hasServices
	b.access.Unlock()
}

func (b *routeMonitor) ipvsActive(family int) bool {
	if b == nil {
		return false
	}
	b.access.RLock()
	active := b.ipvs.hasServices[family]
	b.access.RUnlock()
	return active
}

func (t *NativeTun) syncIPVSRoutes(snapshot dnsSourceSnapshot) {
	t.routeMonitor.setIPVSActive(snapshot.hasServices)
	oldDestinations := t.routeMonitor.ipvsDestinations()
	installed, err := t.updateIPVSDNSRules(oldDestinations, snapshot.destinations, addIPVSDNSRule, deleteIPVSDNSRule)
	t.routeMonitor.replaceIPVSDestinations(installed)
	if err != nil && t.options.Logger != nil {
		t.options.Logger.Error(E.Cause(err, "update auto-route IPVS DNS bypass"))
	}
}

type ipvsDNSRuleOperation func(*netlink.Rule) error

func ipvsDNSDestinationsByFamily(destinations []serviceDNSBackend) [2][]serviceDNSBackend {
	var families [2][]serviceDNSBackend
	for _, destination := range destinations {
		family := 0
		if destination.endpoint.Addr().Is6() {
			family = 1
		}
		families[family] = append(families[family], destination)
	}
	return families
}

func (t *NativeTun) updateIPVSDNSRules(
	oldDestinations, newDestinations []serviceDNSBackend,
	addRule, deleteRule ipvsDNSRuleOperation,
) ([]serviceDNSBackend, error) {
	oldFamilies := ipvsDNSDestinationsByFamily(oldDestinations)
	newFamilies := ipvsDNSDestinationsByFamily(newDestinations)
	var installed []serviceDNSBackend
	var err error
	for family, next := range newFamilies {
		current, familyErr := t.updateIPVSDNSFamily(family, oldFamilies[family], next, addRule, deleteRule)
		installed = append(installed, current...)
		err = errors.Join(err, familyErr)
	}
	return installed, err
}

func (t *NativeTun) updateIPVSDNSFamily(
	family int,
	oldDestinations, newDestinations []serviceDNSBackend,
	addRule, deleteRule ipvsDNSRuleOperation,
) ([]serviceDNSBackend, error) {
	active := t.routeMonitor.ipvsActive(family)
	if len(t.ipvsDNSPending) == 0 && slices.Equal(oldDestinations, newDestinations) {
		// Retry the firewall even when all policy rules are already installed.
		if t.dnatBypass != nil {
			return oldDestinations, t.dnatBypass.updateIPVSDNSOutput(family, newDestinations, active)
		}
		return oldDestinations, nil
	}
	currentDestinations := make(map[serviceDNSBackend]struct{}, len(oldDestinations))
	for _, destination := range oldDestinations {
		currentDestinations[destination] = struct{}{}
	}
	for _, destination := range newDestinations {
		if _, installed := currentDestinations[destination]; installed && !t.ipvsDNSPending[destination] {
			continue
		}
		for i, rule := range t.ipvsDNSRules(destination) {
			if err := addRule(rule); err != nil {
				if i != 0 {
					currentDestinations[destination] = struct{}{}
					t.markIPVSDNSPending(destination)
				}
				return sortedServiceDNSBackends(currentDestinations), E.Cause(err, "add IPVS DNS bypass rule for ", destination.endpoint)
			}
		}
		currentDestinations[destination] = struct{}{}
		delete(t.ipvsDNSPending, destination)
	}
	// Only re-route packets after their lookup rules exist. Keep the old rules
	// until the firewall has stopped selecting those endpoints.
	if t.dnatBypass != nil {
		if err := t.dnatBypass.updateIPVSDNSOutput(family, newDestinations, active); err != nil {
			return sortedServiceDNSBackends(currentDestinations), E.Cause(err, "replace IPVS DNS output rules")
		}
	}
	for _, destination := range ipvsDNSDestinationDifference(oldDestinations, newDestinations) {
		rules := t.ipvsDNSRules(destination)
		for i := len(rules) - 1; i >= 0; i-- {
			if err := deleteRule(rules[i]); err != nil {
				t.markIPVSDNSPending(destination)
				return sortedServiceDNSBackends(currentDestinations), E.Cause(err, "delete IPVS DNS bypass rule for ", destination.endpoint)
			}
		}
		delete(t.ipvsDNSPending, destination)
		delete(currentDestinations, destination)
	}
	return sortedServiceDNSBackends(currentDestinations), nil
}

// A partially applied pair remains in ipvsDestinations so refresh can finish
// installing it, or remove it if the backend disappears before the retry.
func (t *NativeTun) markIPVSDNSPending(destination serviceDNSBackend) {
	if t.ipvsDNSPending == nil {
		t.ipvsDNSPending = make(map[serviceDNSBackend]bool)
	}
	t.ipvsDNSPending[destination] = true
}

func (t *NativeTun) ipvsDNSRules(destination serviceDNSBackend) []*netlink.Rule {
	rule := netlink.NewRule()
	if destination.endpoint.Addr().Is4() {
		if len(t.options.Inet4Address) == 0 {
			return nil
		}
		rule.Family = unix.AF_INET
	} else {
		if len(t.options.Inet6Address) == 0 {
			return nil
		}
		rule.Family = unix.AF_INET6
	}
	rule.Priority = t.options.autoRoutePolicyStart()
	if t.dnatBypass != nil {
		rule.Priority++
	}
	rule.Dst = netip.PrefixFrom(destination.endpoint.Addr(), destination.endpoint.Addr().BitLen())
	rule.IPProto = destination.protocol
	rule.Dport = netlink.NewRulePortRange(destination.endpoint.Port(), destination.endpoint.Port())
	mark, mask := t.options.translatedDNSRoutingMark()
	rule.IifName = "lo"
	rule.Mark, rule.Mask, rule.MarkSet = mark, int(mask), true
	rule.Table = unix.RT_TABLE_MAIN
	rule.SuppressPrefixlen = 0
	fallback := *rule
	fallback.Table = t.options.IPRoute2TableIndex
	fallback.SuppressPrefixlen = -1
	return []*netlink.Rule{rule, &fallback}
}

func (o *Options) translatedDNSRoutingMark() (uint32, uint32) {
	mark, mask := o.autoRouteDNATBypassMark(), o.autoRouteDNATBypassMask()
	free := ^mask
	bit := free & -free
	return (mark ^ (mark & -mark)) | bit, mask | bit
}

func addIPVSDNSRule(rule *netlink.Rule) error {
	err := addAutoRouteRule(rule)
	if errors.Is(err, unix.EEXIST) {
		return nil
	}
	return err
}

func deleteIPVSDNSRule(rule *netlink.Rule) error {
	err := deleteAutoRouteRule(rule)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
		return nil
	}
	return err
}

func readIPVSSnapshot(path string) (dnsSourceSnapshot, error) {
	file, err := os.Open(path)
	if err != nil {
		return dnsSourceSnapshot{}, err
	}
	defer file.Close()
	return parseIPVSSnapshot(file)
}

func parseIPVSDNSDestinations(reader io.Reader) ([]serviceDNSBackend, error) {
	snapshot, err := parseIPVSSnapshot(reader)
	return snapshot.destinations, err
}

func parseIPVSSnapshot(reader io.Reader) (dnsSourceSnapshot, error) {
	var snapshot dnsSourceSnapshot
	destinationSet := make(map[serviceDNSBackend]struct{})
	var dnsProtocol int
	serviceFamily := -1
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "TCP", "UDP":
			dnsProtocol = 0
			serviceFamily = -1
			if len(fields) < 2 {
				continue
			}
			addr, port, parseErr := parseIPVSAddressPort(fields[1])
			if parseErr == nil {
				if addr.Is6() {
					serviceFamily = 1
				} else {
					serviceFamily = 0
				}
				if port == 53 {
					snapshot.services = append(snapshot.services, addr)
					if fields[0] == "TCP" {
						dnsProtocol = unix.IPPROTO_TCP
					} else {
						dnsProtocol = unix.IPPROTO_UDP
					}
				}
			}
		case "->":
			if serviceFamily < 0 || len(fields) < 2 {
				continue
			}
			address, port, parseErr := parseIPVSAddressPort(fields[1])
			if parseErr == nil {
				snapshot.hasServices[serviceFamily] = true
				if dnsProtocol != 0 {
					if port == 0 {
						port = 53
					} // IPVS retains the virtual port when no backend port is set.
					destinationSet[serviceDNSBackend{protocol: dnsProtocol, endpoint: netip.AddrPortFrom(address, port)}] = struct{}{}
				}
			}
		default:
			dnsProtocol = 0
			serviceFamily = -1
		}
	}
	if err := scanner.Err(); err != nil {
		return dnsSourceSnapshot{}, err
	}
	snapshot.destinations = sortedServiceDNSBackends(destinationSet)
	return snapshot, nil
}

func parseIPVSAddressPort(value string) (netip.Addr, uint16, error) {
	separator := strings.LastIndexByte(value, ':')
	if separator == -1 {
		return netip.Addr{}, 0, strconv.ErrSyntax
	}
	portValue, err := strconv.ParseUint(value[separator+1:], 16, 16)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	addressValue := strings.Trim(value[:separator], "[]")
	if len(addressValue) == 8 && !strings.ContainsRune(addressValue, ':') {
		addressBytes, decodeErr := hex.DecodeString(addressValue)
		if decodeErr != nil {
			return netip.Addr{}, 0, decodeErr
		}
		return netip.AddrFrom4([4]byte(addressBytes)), uint16(portValue), nil
	}
	address, err := netip.ParseAddr(addressValue)
	return address, uint16(portValue), err
}

func ipvsDNSDestinationDifference(destinations, excluded []serviceDNSBackend) []serviceDNSBackend {
	excludedSet := make(map[serviceDNSBackend]struct{}, len(excluded))
	for _, destination := range excluded {
		excludedSet[destination] = struct{}{}
	}
	difference := make([]serviceDNSBackend, 0, len(destinations))
	for _, destination := range destinations {
		if _, exists := excludedSet[destination]; !exists {
			difference = append(difference, destination)
		}
	}
	return difference
}
