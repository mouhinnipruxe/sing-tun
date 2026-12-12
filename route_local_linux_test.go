//go:build linux

package tun

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/sing/common/logger"
	"github.com/sagernet/netlink"
	"github.com/sagernet/netlink/nl"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestAutoRouteProtocolWireFormat(t *testing.T) {
	runCalicoIntegration(t, func() {
		runTestIP(t, "link", "add", "protocolmon", "type", "nlmon")
		runTestIP(t, "link", "set", "protocolmon", "up")
		monitor, err := net.InterfaceByName("protocolmon")
		require.NoError(t, err)
		var etherType [2]byte
		binary.BigEndian.PutUint16(etherType[:], unix.ETH_P_ALL)
		protocol := nl.NativeEndian().Uint16(etherType[:])
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(protocol))
		require.NoError(t, err)
		t.Cleanup(func() { unix.Close(fd) })
		require.NoError(t, unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: monitor.Index}))

		rule := netlink.NewRule()
		rule.Family, rule.Priority, rule.Table, rule.IPProto = unix.AF_INET, 19000, 2022, unix.IPPROTO_UDP
		require.NoError(t, addAutoRouteRule(rule))
		t.Cleanup(func() { require.NoError(t, deleteAutoRouteRule(rule)) })
		buf := make([]byte, 8192)
		require.NoError(t, unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}))
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			require.NoError(t, err)
			messages, err := syscall.ParseNetlinkMessage(buf[:n])
			require.NoError(t, err)
			for _, msg := range messages {
				if msg.Header.Type != unix.RTM_NEWRULE || msg.Header.Flags&unix.NLM_F_REQUEST == 0 {
					continue
				}
				attrs, err := nl.ParseRouteAttr(msg.Data[unix.SizeofRtMsg:])
				require.NoError(t, err)
				for _, attr := range attrs {
					if attr.Attr.Type == nl.FRA_IP_PROTO {
						require.Equal(t, []byte{unix.IPPROTO_UDP}, attr.Value, "FRA_IP_PROTO is a one-byte Linux attribute")
						return
					}
				}
			}
		}
		t.Fatal("nlmon did not observe a protocol rule request")
	})
}

func TestAutoRoutePreservesDefaultGatewayLookup(t *testing.T) {
	runCalicoIntegration(t, func() {
		setupForwardingPeers(t, "cali-pod")
		runTestIP(t, "route", "add", "default", "via", "192.0.2.2", "dev", "edge0")
		runTestIP(t, "-n", "client", "addr", "add", "203.0.113.7/32", "dev", "lo")
		server := exec.Command("ip", "netns", "exec", "client", "python3", "-c", `import selectors,socket
events=selectors.DefaultSelector()
for port in [53,65535]:
    s=socket.socket(type=socket.SOCK_DGRAM)
    s.bind(('203.0.113.7',port))
    events.register(s,selectors.EVENT_READ)
while True:
    for event,_ in events.select():
        s=event.fileobj
        data,peer=s.recvfrom(1024)
        assert peer[0]=='192.0.2.1',peer
        s.sendto(b'physical:'+data,peer)
`)
		require.NoError(t, server.Start())
		t.Cleanup(func() { _ = server.Process.Kill(); _ = server.Wait() })
		require.Eventually(t, func() bool {
			out, _ := exec.Command("ip", "netns", "exec", "client", "ss", "-lun").Output()
			return strings.Contains(string(out), "203.0.113.7:53 ") && strings.Contains(string(out), "203.0.113.7:65535 ")
		}, 2*time.Second, 20*time.Millisecond, "physical UDP receivers must be listening")
		dev, err := New(Options{
			Name: "test-tun", MTU: 1500, AutoRoute: true, AutoRouteLocalOnly: true, DNSMode: DNSModeDisabled,
			Inet4Address:      []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
			IPRoute2RuleIndex: 19000, IPRoute2TableIndex: 19001, Logger: logger.NOP(),
		})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, dev.Close()) })

		// The stock Cube entrypoint uses a destination-only query for its uplink.
		route := runTestIP(t, "-4", "route", "get", "1.1.1.1")
		require.Contains(t, route, "via 192.0.2.2 dev edge0", "default gateway discovery")
		for _, protocol := range [][]string{{"ipproto", "tcp", "dport", "443"}, {"ipproto", "icmp"}} {
			route = runTestIP(t, append([]string{"-4", "route", "get", "203.0.113.7"}, protocol...)...)
			require.Contains(t, route, "dev test-tun", protocol)
		}

		for _, port := range []int{53, 65535} {
			destination := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: port}
			connected, err := net.DialUDP("udp4", nil, destination)
			require.NoError(t, err)
			t.Cleanup(func() { connected.Close() })
			require.Equal(t, "198.18.0.1", connected.LocalAddr().(*net.UDPAddr).IP.String())
			_, err = connected.Write([]byte("connected-udp"))
			require.NoError(t, err)
			readCalicoTestTUN(t, dev.(*NativeTun), "connected-udp")

			unconnected, err := net.ListenUDP("udp4", nil)
			require.NoError(t, err)
			t.Cleanup(func() { unconnected.Close() })
			_, err = unconnected.WriteToUDP([]byte("unconnected-udp"), destination)
			require.NoError(t, err)
			readCalicoTestTUN(t, dev.(*NativeTun), "unconnected-udp")

			bound, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP("192.0.2.1")}, destination)
			require.NoError(t, err)
			t.Cleanup(func() { bound.Close() })
			require.Equal(t, "192.0.2.1", bound.LocalAddr().(*net.UDPAddr).IP.String())
			payload := fmt.Sprintf("bound-udp-%d", port)
			require.NoError(t, bound.SetDeadline(time.Now().Add(2*time.Second)))
			_, err = bound.Write([]byte(payload))
			require.NoError(t, err)
			response := make([]byte, 256)
			size, err := bound.Read(response)
			require.NoError(t, err, "a physically bound UDP socket must complete its native exchange")
			require.Equal(t, "physical:"+payload, string(response[:size]))
			route = runTestIP(t, "-4", "route", "get", "203.0.113.7", "from", "192.0.2.1", "ipproto", "udp", "dport", "53")
			require.Contains(t, route, "via 192.0.2.2 dev edge0", "existing physical source binding")
		}
	})
}

func TestLocalWorkloadIngress(t *testing.T) {
	local := func(link netlink.Link, members ...netlink.Link) bool {
		network := inspectNetwork(append([]netlink.Link{link}, members...))
		return network.roles[link.Attrs().Index]&localWorkload != 0
	}
	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-test", Index: 10}}
	member := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "veth-test", Index: 11, MasterIndex: 10}}
	physical := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth0", Index: 12, MasterIndex: 10}}
	require.False(t, local(bridge))
	require.True(t, local(bridge, member))
	require.False(t, local(bridge, member, physical))
	for _, name := range []string{"cali123", "lxc123"} {
		require.True(t, local(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}}))
	}
	for _, name := range []string{"eth0", "tunl0", "vxlan.calico", "cilium_host"} {
		require.False(t, local(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}}))
	}
}

func TestAutoRouteLocalScope(t *testing.T) {
	for _, localOnly := range []bool{true, false} {
		for _, bridge := range []bool{false, true} {
			name := "gateway"
			if localOnly {
				name = "node"
			}
			if bridge {
				name += "-bridge"
			}
			t.Run(name, func(t *testing.T) {
				runCalicoIntegration(t, func() {
					setupForwardingPeers(t, "cali-pod")
					ingress := "cali-pod"
					if bridge {
						runTestIP(t, "link", "add", "br-test", "type", "bridge")
						runTestIP(t, "addr", "flush", "dev", "cali-pod")
						runTestIP(t, "-6", "addr", "flush", "dev", "cali-pod")
						runTestIP(t, "addr", "add", "10.85.1.1/24", "dev", "br-test")
						runTestIP(t, "-6", "addr", "add", "fd52:1::1/64", "dev", "br-test", "nodad")
						runTestIP(t, "link", "set", "br-test", "up")
						runTestIP(t, "link", "set", "cali-pod", "master", "br-test")
						ingress = "br-test"
					}
					runTestIP(t, "route", "add", "default", "via", "192.0.2.2", "dev", "edge0")
					runTestIP(t, "-6", "route", "add", "default", "via", "fd51:1::2", "dev", "edge0")
					dev, err := New(Options{Name: "test-tun", MTU: 1500, AutoRoute: true, AutoRouteLocalOnly: localOnly, DNSMode: DNSModeDisabled,
						Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}, Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
						IPRoute2RuleIndex: 19000, IPRoute2TableIndex: 19001, Logger: logger.NOP()})
					require.NoError(t, err)
					n := dev.(*NativeTun)
					t.Cleanup(func() { require.NoError(t, n.Close()) })
					for _, tc := range []struct{ flag, transit, pod, destination string }{
						{"-4", "192.0.2.2", "10.85.1.27", "203.0.113.7"}, {"-6", "fd51:1::2", "fd52:1::27", "2001:db8::7"},
					} {
						for _, proto := range []string{"udp", "tcp"} {
							for _, ingress := range []struct{ source, device string }{{tc.transit, "edge0"}, {tc.pod, ingress}} {
								got := runTestIP(t, tc.flag, "route", "get", tc.destination, "from", ingress.source, "iif", ingress.device, "ipproto", proto, "dport", "53")
								want := "test-tun"
								if localOnly && ingress.device == "edge0" {
									want = "edge0"
								}
								require.Contains(t, got, "dev "+want+" ")
							}
						}
						token := "local-scope-pod-" + tc.flag
						out, err := exec.Command("ip", "netns", "exec", "backend", "python3", "-c", `import socket,sys
family=socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
with socket.socket(family,socket.SOCK_DGRAM) as s:
    s.bind((sys.argv[1],0))
    s.sendto(sys.argv[3].encode(),(sys.argv[2],53))
`, tc.pod, tc.destination, token).CombinedOutput()
						require.NoError(t, err, string(out))
						readCalicoTestTUN(t, n, token)
					}
					if localOnly && !bridge {
						runTestIP(t, "link", "set", "cali-pod", "down")
						runTestIP(t, "link", "set", "cali-pod", "name", "veth-pod")
						runTestIP(t, "link", "set", "veth-pod", "up")
						require.Eventually(t, func() bool {
							got := runTestIP(t, "route", "get", "203.0.113.7", "from", "10.85.1.27", "iif", "veth-pod", "ipproto", "udp", "dport", "53")
							return strings.Contains(got, "dev edge0 ")
						}, 8*time.Second, 50*time.Millisecond, "removed workload ingress must not retain a TUN rule")
					}
				})
			})
		}
	}
}
