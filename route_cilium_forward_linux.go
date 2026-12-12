//go:build linux

package tun

import (
	"bytes"
	"fmt"
	"net/netip"
	"strconv"

	"github.com/metacubex/nftables"
	"github.com/metacubex/nftables/expr"
	"golang.org/x/exp/slices"
)

func (r nftServiceRules) writeIdentityRestore(nativeConnmarkMatch []expr.Any, existed, active bool) {
	conn, table := r.conn, r.chain.Table
	for _, hook := range []struct {
		name string
		hook *nftables.ChainHook
	}{{"input", nftables.ChainHookInput}, {"forward", nftables.ChainHookForward}} {
		restore := &nftables.Chain{Name: "service_restore_" + hook.name + r.suffix, Table: table, Type: nftables.ChainTypeFilter, Hooknum: hook.hook, Priority: nftables.ChainPriorityFirst}
		if existed {
			conn.FlushChain(restore)
		} else {
			conn.AddChain(restore)
		}
		if !active {
			conn.DelChain(restore)
			continue
		}
		match := []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(r.family)}},
			&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}},
		}
		match = append(match, nativeConnmarkMatch...)
		match = appendServiceMarkMatch(match, ciliumMarkMask, ciliumRoutedIdentity)
		conn.AddRule(&nftables.Rule{Table: table, Chain: restore, Exprs: appendRouteMark(match, ciliumRouteBit, 0)})
	}
}

func (r nftServiceRules) writeIdentityReply(native []expr.Any) {
	match := appendServiceMarkMatch(slices.Clone(native), ciliumMarkMask, ciliumIdentity)
	marked := appendRouteMark(match, ciliumRouteBit, ciliumRouteBit)
	r.conn.AddRule(&nftables.Rule{Table: r.chain.Table, Chain: r.chain, Exprs: append(marked, &expr.Verdict{Kind: expr.VerdictReturn})})
}

func (b *autoRouteDNATBypass) writeIPTablesIdentityRestore(buf *bytes.Buffer, ctmark string, existed, active bool) {
	for _, hook := range []string{"INPUT", "FORWARD"} {
		restore := b.chainName + "-" + hook
		if active {
			fmt.Fprintf(buf, ":%s - [0:0]\n-F %s\n", restore, restore)
			if !existed {
				fmt.Fprintf(buf, "-I %s -j %s\n", hook, restore)
			}
			fmt.Fprintf(buf, "-A %s -m conntrack --ctdir REPLY -m connmark --mark %s -m mark --mark %#x/%#x -j MARK --set-xmark 0/%#x\n", restore, ctmark, ciliumRoutedIdentity, ciliumMarkMask, ciliumRouteBit)
			fmt.Fprintf(buf, "-A %s -m conntrack --ctstate DNAT --ctdir REPLY -m mark --mark %#x/%#x -j MARK --set-xmark 0/%#x\n", restore, ciliumRoutedIdentity, ciliumMarkMask, ciliumRouteBit)
		} else {
			fmt.Fprintf(buf, "-D %s -j %s\n-F %s\n-X %s\n", hook, restore, restore, restore)
		}
	}
}

func (b *autoRouteDNATBypass) writeIPTablesIdentityReply(buf *bytes.Buffer, chain string, addr netip.Prefix, proto, ctmark string) {
	// Legacy PREROUTING cannot see the translated destination on
	// the original packet of a host DNAT connection.
	fmt.Fprintf(buf, "-A %s -s %s -p %s -m conntrack --ctstate DNAT --ctdir REPLY -m mark --mark %#x/%#x -j MARK --set-xmark %#x/%#x\n", chain, addr, proto, ciliumIdentity, ciliumMarkMask, ciliumRouteBit, ciliumRouteBit)
	fmt.Fprintf(buf, "-A %s ! -i %s -s %s -p %s -m conntrack --ctdir REPLY -m connmark --mark %s -m mark --mark %#x/%#x -j MARK --set-xmark %#x/%#x\n", chain, strconv.Quote(b.options.Name), addr, proto, ctmark, ciliumIdentity, ciliumMarkMask, ciliumRouteBit, ciliumRouteBit)
	fmt.Fprintf(buf, "-A %s ! -i %s -s %s -p %s -m conntrack --ctdir REPLY -m connmark --mark %s -m mark --mark %#x/%#x -j RETURN\n", chain, strconv.Quote(b.options.Name), addr, proto, ctmark, ciliumRoutedIdentity, ciliumMarkMask)
}
