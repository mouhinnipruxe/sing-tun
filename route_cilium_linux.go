//go:build linux

package tun

import (
	"strings"

	"github.com/sagernet/netlink"
)

// With Cilium's MARK_MAGIC_IDENTITY the upper 16 and lower 8 bits hold
// the security identity. Its key index is zero. Borrow one key-index bit
// only for route lookup, then restore it before forward or input filtering.
const (
	ciliumMarkMask       = 0xff00
	ciliumIdentity       = 0x0f00
	ciliumRouteBit       = 0x1000
	ciliumIdentityMask   = ciliumMarkMask &^ ciliumRouteBit
	ciliumRoutedIdentity = ciliumIdentity | ciliumRouteBit
)

func inspectCilium(t *networkTopology, link netlink.Link, _ []netlink.Link) linkRole {
	a := link.Attrs()
	if a.Name == "cilium_host" {
		if link.Type() == "veth" {
			t.gateways[a.Index] = ciliumReply
		}
		return redirectWorkload
	}
	if link.Type() == "veth" && strings.HasPrefix(a.Name, "lxc") {
		return localWorkload | redirectWorkload
	}
	return 0
}
