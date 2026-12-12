//go:build linux

package tun

import (
	"bytes"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strconv"

	"github.com/metacubex/nftables"
	"github.com/metacubex/nftables/binaryutil"
	"github.com/metacubex/nftables/expr"
	"go4.org/netipx"
	"golang.org/x/exp/slices"
	"golang.org/x/sys/unix"
)

// Each policy owns its backend prefixes. Both are committed together for
// one address family, so a failed update keeps the previous classifiers.
type serviceForwardPolicy uint8

const (
	probeForward serviceForwardPolicy = iota
	identityForward
	forwardPolicyCount
)

type serviceForwardPlan [forwardPolicyCount]serviceForwardScope

func (p *serviceForwardPlan) empty() bool {
	for i := range p {
		if len(p[i].backends) != 0 {
			return false
		}
	}
	return true
}

type serviceForwardScope struct {
	backends     []netip.Prefix
	backendIndex *serviceBackendIndex
	uplinks      []string
	queueNumber  uint16
	calico       *calicoTopology
}

type serviceBackendIndex struct {
	hosts    map[netip.Addr]struct{}
	prefixes []netip.Prefix
}

func buildServiceBackendIndex(backends []netip.Prefix) *serviceBackendIndex {
	if len(backends) == 0 {
		return nil
	}
	index := &serviceBackendIndex{}
	for _, prefix := range backends {
		if prefix.IsSingleIP() {
			if index.hosts == nil {
				index.hosts = make(map[netip.Addr]struct{}, len(backends))
			}
			index.hosts[prefix.Addr()] = struct{}{}
		} else {
			index.prefixes = append(index.prefixes, prefix)
		}
	}
	return index
}

func (s serviceForwardScope) hasBackend(addr netip.Addr) bool {
	if s.backendIndex != nil {
		if _, ok := s.backendIndex.hosts[addr]; ok {
			return true
		}
		for _, prefix := range s.backendIndex.prefixes {
			if prefix.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, prefix := range s.backends {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (b *autoRouteDNATBypass) serviceClassifierReady(i int, path serviceRoute) bool {
	if path.forward == ciliumReply {
		return slices.Contains(b.forwardPlans[i][identityForward].backends, path.prefix)
	}
	scope := b.forwardPlans[i][probeForward]
	return b.calicoClassifierReady(i) && slices.Contains(scope.backends, path.prefix) &&
		(path.forward != calicoUplinkProbe || slices.Contains(scope.uplinks, path.iif))
}

func (b *autoRouteDNATBypass) syncServiceForward(i int, plan serviceForwardPlan) error {
	changed := false
	for policy := probeForward; policy < forwardPolicyCount; policy++ {
		scope := &plan[policy]
		old := &b.forwardPlans[i][policy]
		sort.Slice(scope.backends, func(i, j int) bool {
			a, b := scope.backends[i], scope.backends[j]
			if a.Addr() == b.Addr() {
				return a.Bits() < b.Bits()
			}
			return a.Addr().Less(b.Addr())
		})
		scope.backends = slices.Compact(scope.backends)
		backendsEqual := slices.Equal(old.backends, scope.backends)
		if policy == probeForward {
			if backendsEqual {
				scope.backendIndex = old.backendIndex
			} else {
				scope.backendIndex = buildServiceBackendIndex(scope.backends)
			}
		}
		changed = changed || !backendsEqual || old.queueNumber != scope.queueNumber || !slices.Equal(old.uplinks, scope.uplinks)
	}
	if changed {
		var err error
		if b.useNFTables {
			err = b.replaceNFTServiceForward(i, plan)
		} else {
			err = b.replaceIPTablesServiceForward(i, plan)
		}
		if err != nil {
			return err
		}
	}
	// Keep serving the previous scope while an xtables lock delays commit.
	// Publish the replacement only after the kernel accepted the rules.
	if queue := b.calicoQueue; queue != nil {
		queue.access.Lock()
		queue.scopes[i] = plan[probeForward]
		queue.access.Unlock()
	}
	b.forwardPlans[i] = plan
	return nil
}

// A FIB probe runs before netfilter. Distinguish a real, as yet unmarked
// workload packet from that probe without granting it a native-route or
// translated-DNS mark.
func (b *autoRouteDNATBypass) forwardedInputMark() uint32 {
	bypassMark, bypassMask := b.options.autoRouteDNATBypassMark(), b.options.autoRouteDNATBypassMask()
	dnsMark, dnsMask := b.options.translatedDNSRoutingMark()
	base := uint32(DefaultAutoRedirectInputMark & autoRouteDNATBypassMarkFieldMask)
	for _, candidate := range []uint32{
		base,
		base ^ 1,
		base ^ 2,
		base ^ 3,
		base ^ (bypassMask & -bypassMask),
	} {
		if candidate != 0 && candidate&bypassMask != bypassMark && candidate&dnsMask != dnsMark {
			return candidate
		}
	}
	for candidate := uint32(1); candidate <= autoRouteDNATBypassMarkFieldMask; candidate++ {
		if candidate&bypassMask != bypassMark && candidate&dnsMask != dnsMark {
			return candidate
		}
	}
	return base
}

func (b *autoRouteDNATBypass) serviceConnmarkMask(mark uint32) uint32 {
	return b.options.autoRouteOutputMark() | b.options.autoRouteDNATBypassMask() | mark
}

// Only tag flows which arrived at the uplink and were already translated
// to a local workload. A new connection initiated by that workload is not
// a service reply, even when the socket is bound to a service port.
func (b *autoRouteDNATBypass) replaceNFTServiceForward(i int, plan serviceForwardPlan) error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}
	defer conn.CloseLasting()
	table := &nftables.Table{Name: b.tableName, Family: nftables.TableFamilyINet}
	suffix := []string{"4", "6"}[i]
	chain := &nftables.Chain{Name: "service_forward" + suffix, Table: table, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityNATDest + 3)}
	old := &b.forwardPlans[i]
	if old.empty() {
		conn.AddChain(chain)
	} else {
		conn.FlushChain(chain)
	}
	if !plan.empty() {
		family := []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6}[i]
		conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{byte(family)}},
			&expr.Verdict{Kind: expr.VerdictReturn},
		}})
	}
	for policy := probeForward; policy < forwardPolicyCount; policy++ {
		existed := len(old[policy].backends) != 0
		if existed || len(plan[policy].backends) != 0 {
			if err := b.writeNFTServicePolicy(conn, chain, i, policy, plan[policy], existed); err != nil {
				return err
			}
		}
	}
	if plan.empty() {
		conn.DelChain(chain)
	}
	return conn.Flush()
}

// One transaction and chain are shared by all policies in an address
// family. Each writer matches only the addresses in its own set.
type nftServiceRules struct {
	conn           *nftables.Conn
	chain          *nftables.Chain
	set            *nftables.Set
	family         nftables.TableFamily
	suffix         string
	offset, length uint32
}

func (b *autoRouteDNATBypass) writeNFTServicePolicy(conn *nftables.Conn, chain *nftables.Chain, i int, policy serviceForwardPolicy, scope serviceForwardScope, existed bool) error {
	table := chain.Table
	suffix := []string{"4", "6"}[i]
	name := [...]string{probeForward: "service_probe", identityForward: "service_identity"}[policy]
	set := &nftables.Set{Name: name + suffix, Table: table, KeyType: nftables.TypeIPAddr, Interval: true}
	active := len(scope.backends) != 0
	family := nftables.TableFamilyIPv4
	offset, length := uint32(16), uint32(4)
	if i == 1 {
		set.KeyType = nftables.TypeIP6Addr
		family = nftables.TableFamilyIPv6
		offset, length = 24, 16
	}
	var builder netipx.IPSetBuilder
	for _, prefix := range scope.backends {
		builder.AddPrefix(prefix)
	}
	backends, err := builder.IPSet()
	if err != nil {
		return err
	}
	elems := nftablesIntervalElements(backends, family)
	nativeMark := b.options.autoRouteOutputMark()
	ctmark := binaryutil.NativeEndian.PutUint32(nativeMark)
	ctmask := b.serviceConnmarkMask(nativeMark)
	nativeConnmarkMatch := []expr.Any{
		&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(ctmask), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ctmark},
	}
	rules := nftServiceRules{conn: conn, chain: chain, set: set, family: family, suffix: suffix, offset: offset, length: length}
	switch policy {
	case identityForward:
		rules.writeIdentityRestore(nativeConnmarkMatch, existed, active)
	case probeForward:
		b.writeNFTProbeHooks(rules, scope, existed)
	}
	if !active {
		conn.DelSet(set)
		return nil
	}
	if existed {
		conn.FlushSet(set)
	} else if err = conn.AddSet(set, nil); err != nil {
		return err
	}
	for len(elems) > 0 {
		count := len(elems)
		if count > 1000 {
			count = 1000
		}
		if err = conn.SetAddElements(set, elems[:count]); err != nil {
			return err
		}
		elems = elems[count:]
	}
	if i == 0 && policy == probeForward {
		b.writeNFTProbeReply(rules)
	}
	mask := b.options.autoRouteDNATBypassMask()
	for _, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		transport := []expr.Any{&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}}}
		if policy == probeForward {
			rules.writeProbeMatch(transport, proto, mask)
		}
		for _, up := range scope.uplinks {
			last := append(slices.Clone(transport),
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nftablesIfname(up)},
				&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0}},
				&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
				&expr.Lookup{SourceRegister: 1, SetID: set.ID, SetName: set.Name},
				&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(ctmask), Xor: make([]byte, 4)},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)})
			conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: append(last,
				&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(^ctmask), Xor: ctmark},
				&expr.Ct{Key: expr.CtKeyMARK, Register: 1, SourceRegister: true},
			)})
		}
		for direction := byte(0); direction <= 1; direction++ {
			backendOffset := offset
			iifOp, iif := expr.CmpOpNeq, nftablesIfname(b.options.Name)
			if direction == 1 {
				backendOffset -= length
				if policy == probeForward {
					iifOp, iif = expr.CmpOpEq, []byte(calicoWorkloadPrefix)
				}
			}
			// Direct BPF delivery can make conntrack see the workload's reply
			// first. Use the packet addresses after validating the uplink.
			native := append(transport,
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, &expr.Cmp{Op: iifOp, Register: 1, Data: iif},
				&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: backendOffset, Len: length},
				&expr.Lookup{SourceRegister: 1, SetID: set.ID, SetName: set.Name},
			)
			native = append(native, nativeConnmarkMatch...)
			if policy == identityForward {
				native = append(native, &expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{direction}})
			}
			if direction == 1 && policy == identityForward {
				rules.writeIdentityReply(native)
			}
			conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: appendRouteMark(appendServiceMarkMatch(native, mask, 0), mask, b.options.autoRouteDNATBypassMark())})
		}
	}
	if policy == probeForward {
		rules.markProbeInputs(scope.uplinks, b.forwardedInputMark())
	}
	return nil
}

func appendServiceMarkMatch(expressions []expr.Any, mask, mark uint32) []expr.Any {
	return append(expressions,
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(mask), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(mark)},
	)
}

func (b *autoRouteDNATBypass) replaceIPTablesServiceForward(i int, plan serviceForwardPlan) error {
	path := []string{b.iptablesPath, b.ip6tablesPath}[i]
	chain := b.chainName + "-FWD"
	var buf bytes.Buffer
	buf.WriteString("*mangle\n")
	if plan.empty() {
		fmt.Fprintf(&buf, "-D PREROUTING -j %s\n-F %s\n-X %s\n", chain, chain, chain)
	} else {
		fmt.Fprintf(&buf, ":%s - [0:0]\n-F %s\n", chain, chain)
		if b.forwardPlans[i].empty() {
			fmt.Fprintf(&buf, "-I PREROUTING -j %s\n", chain)
		}
	}
	for policy := probeForward; policy < forwardPolicyCount; policy++ {
		existed := len(b.forwardPlans[i][policy].backends) != 0
		if existed || len(plan[policy].backends) != 0 {
			b.writeIPTablesServicePolicy(&buf, i, policy, plan[policy], existed)
		}
	}
	buf.WriteString("COMMIT\n")
	cmd := exec.Command(path+"-restore", "-w", "5", "--noflush")
	cmd.Stdin = &buf
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("install %s: %w: %s", chain, err, output)
	}
	return nil
}

func (b *autoRouteDNATBypass) writeIPTablesServicePolicy(buf *bytes.Buffer, i int, policy serviceForwardPolicy, scope serviceForwardScope, existed bool) {
	chain := b.chainName + "-FWD"
	active := len(scope.backends) != 0
	nativeMark := b.options.autoRouteOutputMark()
	ctmask := b.serviceConnmarkMask(nativeMark)
	ctmark := fmt.Sprintf("%#x/%#x", nativeMark, ctmask)
	switch policy {
	case probeForward:
		b.writeIPTablesProbeHooks(buf, scope, existed)
	case identityForward:
		b.writeIPTablesIdentityRestore(buf, ctmark, existed, active)
	}
	for _, addr := range scope.backends {
		for _, proto := range []string{"tcp", "udp"} {
			if policy == probeForward {
				b.writeIPTablesProbeMatch(buf, chain, addr, proto)
			}
			for _, up := range scope.uplinks {
				fmt.Fprintf(buf, "-A %s -i %s -d %s -p %s -m conntrack --ctdir ORIGINAL -m connmark --mark 0/%#x -j CONNMARK --set-xmark %s\n", chain, strconv.Quote(up), addr, proto, ctmask, ctmark)
			}
			if policy == identityForward {
				b.writeIPTablesIdentityReply(buf, chain, addr, proto, ctmark)
			}
			nonTun := "! -i " + strconv.Quote(b.options.Name)
			workload := nonTun
			if policy == probeForward {
				workload = "-i " + calicoWorkloadPrefix + "+"
			}
			matches := []string{nonTun + " -d " + addr.String(), workload + " -s " + addr.String()}
			if policy == identityForward {
				matches[0] += " -m conntrack --ctdir ORIGINAL"
				matches[1] += " -m conntrack --ctdir REPLY"
			}
			for _, match := range matches {
				fmt.Fprintf(buf, "-A %s -p %s %s -m connmark --mark %s -m mark --mark 0/%#x -j MARK --set-xmark %#x/%#x\n", chain, proto, match, ctmark, b.options.autoRouteDNATBypassMask(), b.options.autoRouteDNATBypassMark(), b.options.autoRouteDNATBypassMask())
			}
		}
		if policy == probeForward {
			b.writeIPTablesProbeMarks(buf, chain, i, addr, scope.uplinks)
		}
	}
}
