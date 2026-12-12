//go:build linux

package tun

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	E "github.com/metacubex/sing/common/exceptions"
	"github.com/sagernet/netlink/nl"
	"golang.org/x/sys/unix"
)

const topologyRefreshInterval = 5 * time.Second

// One event loop reconciles published ports, service endpoints and workload
// routes, including on hosts without IPVS. Each DNS source retains its last
// complete observation independently of the routes installed in the kernel.
type routeMonitor struct {
	path string

	snapshotAccess sync.Mutex
	snapshots      map[string]dnsSourceSnapshot

	topologyVersion  atomic.Uint64
	access           sync.RWMutex
	observed         []serviceDNSBackend
	observedServices []netip.Addr
	ipvs             ipvsRuleState
	started          bool
	closeOnce        sync.Once
	events           chan struct{}
	stop             chan struct{}
	done             chan struct{}
}

func newRouteMonitor(path string) (*routeMonitor, error) {
	monitor := &routeMonitor{
		path:   path,
		events: make(chan struct{}, 1),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	snapshot, err := monitor.LoadSnapshot()
	monitor.ipvs.destinations = snapshot.ipvs.destinations
	monitor.observed = snapshot.destinations
	monitor.observedServices = snapshot.services
	monitor.ipvs.hasServices = snapshot.ipvs.hasServices
	return monitor, err
}

func subscribeAutoRouteNetlink(protocol int, groups ...uint) (*nl.NetlinkSocket, error) {
	// The pinned Subscribe implementation does not set SOCK_CLOEXEC.
	// Prevent an iptables child from keeping a closed queue or watcher alive.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	socket, err := nl.Subscribe(protocol, groups...)
	if err == nil {
		unix.CloseOnExec(socket.GetFd())
	}
	return socket, err
}

func (b *routeMonitor) Start(update func()) error {
	b.access.Lock()
	defer b.access.Unlock()
	if b.started {
		return nil
	}
	routes, err := subscribeAutoRouteNetlink(unix.NETLINK_ROUTE, unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE,
		unix.RTNLGRP_LINK, unix.RTNLGRP_IPV4_IFADDR, unix.RTNLGRP_IPV6_IFADDR)
	if err != nil {
		return err
	}
	var listeners sync.WaitGroup
	listeners.Add(1)
	go func() {
		defer listeners.Done()
		notify := func() {
			select {
			case b.events <- struct{}{}:
			default:
			}
		}
		for {
			messages, from, err := routes.Receive()
			if errors.Is(err, unix.ENOBUFS) {
				// Rebuild from a complete snapshot after lost route events.
				b.topologyVersion.Add(1)
				notify()
				continue
			}
			if err != nil {
				b.topologyVersion.Add(1)
				return
			}
			if from.Pid != nl.PidKernel {
				continue
			}
			var routeChanged, topologyChanged bool
			for _, message := range messages {
				switch message.Header.Type {
				case unix.RTM_NEWLINK, unix.RTM_DELLINK, unix.RTM_NEWADDR, unix.RTM_DELADDR:
					topologyChanged = true
				case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
					routeChanged = true
				}
			}
			if topologyChanged {
				b.topologyVersion.Add(1)
			}
			if topologyChanged || routeChanged {
				notify()
			}
		}
	}()
	b.started = true
	go func() {
		defer close(b.done)
		defer func() { routes.Close(); listeners.Wait() }()
		ticker := time.NewTicker(topologyRefreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-b.stop:
				return
			default:
			}
			select {
			case <-b.events:
				update()
			case <-ticker.C:
				update()
			case <-b.stop:
				return
			}
		}
	}()
	return nil
}

func (b *routeMonitor) Close() {
	b.access.RLock()
	started := b.started
	b.access.RUnlock()
	if !started {
		return
	}
	b.closeOnce.Do(func() { close(b.stop) })
	<-b.done
}

func (t *NativeTun) initRouteMonitor(path string) {
	monitor, err := newRouteMonitor(path)
	t.routeMonitor = monitor
	if t.dnatBypass != nil {
		t.dnatBypass.serviceEvents = monitor.events
	}
	if err != nil && t.options.Logger != nil {
		t.options.Logger.Warn(E.Cause(err, "read initial DNS service topology; retrying on refresh"))
	}
}

func (t *NativeTun) refreshNetworkTopology() {
	t.routeAccess.Lock()
	defer t.routeAccess.Unlock()

	if b := t.dnatBypass; b != nil && b.useNFTables {
		if err := b.refreshLocalDNATDestinations(); err != nil && t.options.Logger != nil {
			t.options.Logger.Warn(E.Cause(err, "refresh published port destinations"))
		}
	}
	snapshot, err := t.routeMonitor.LoadSnapshot()
	if err != nil && t.options.Logger != nil {
		t.options.Logger.Warn(E.Cause(err, "refresh DNS service topology"))
	}
	t.routeMonitor.access.Lock()
	t.routeMonitor.observed = append([]serviceDNSBackend(nil), snapshot.destinations...)
	t.routeMonitor.observedServices = append([]netip.Addr(nil), snapshot.services...)
	t.routeMonitor.access.Unlock()
	if t.options.ServiceDNSChanged != nil {
		defer t.options.ServiceDNSChanged()
	}
	if t.options.AutoRedirectMarkMode {
		var plans [2]serviceRoutePlan
		for i := range plans {
			plans[i].routes = make(map[serviceRoute]bool)
		}
		t.addServiceDNSPolicies(&plans)
		policyErr := t.syncServicePlans(plans)
		if policyErr != nil && t.options.Logger != nil {
			t.options.Logger.Warn(E.Cause(policyErr, "refresh marked DNS service policies"))
		}
		if b := t.dnatBypass; b != nil && len(b.options.Inet4Address) > 0 {
			if err := b.srcValidMarks.syncForRPF(ipv4ConfPath, nil); err != nil && t.options.Logger != nil {
				t.options.Logger.Warn(E.Cause(err, "refresh src_valid_mark"))
			}
		}
		return
	}
	if err := t.refreshServiceRoutes(); err != nil && t.options.Logger != nil {
		t.options.Logger.Warn(E.Cause(err, "refresh workload and service routes"))
	}
	t.syncIPVSRoutes(snapshot.ipvs)
}
