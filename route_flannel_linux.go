//go:build linux

package tun

import (
	"strings"

	"github.com/sagernet/netlink"
)

func inspectFlannel(_ *networkTopology, link netlink.Link, _ []netlink.Link) linkRole {
	name := link.Attrs().Name
	if strings.HasPrefix(name, "flannel.") || strings.HasPrefix(name, "flannel-") {
		return nativeDNS | redirectWorkload
	}
	return 0
}
