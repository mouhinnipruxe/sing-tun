//go:build linux

package tun

import (
	"bytes"
	"fmt"
	"net/netip"
	"strconv"

	"github.com/metacubex/nftables"
	"github.com/metacubex/nftables/binaryutil"
	"github.com/metacubex/nftables/expr"
	"golang.org/x/exp/slices"
	"golang.org/x/sys/unix"
)

func (b *autoRouteDNATBypass) prepareCalicoQueue(needed bool) error {
	if b.calicoQueue.running() {
		return nil
	}
	if b.calicoQueue != nil {
		b.calicoQueue.Close()
		b.calicoQueue = nil
	}
	if !needed {
		return nil
	}
	var err error
	b.calicoQueue, err = newCalicoServiceQueue(b)
	return err
}

func (b *autoRouteDNATBypass) calicoClassifierReady(i int) bool {
	scope := b.forwardPlans[i][probeForward]
	return len(scope.backends) != 0 && b.calicoQueue.running() && scope.queueNumber == b.calicoQueue.number
}

func (b *autoRouteDNATBypass) closeUnusedCalicoQueue() {
	if b.calicoQueue != nil && !b.calicoClassifierReady(0) && !b.calicoClassifierReady(1) {
		b.calicoQueue.Close()
		b.calicoQueue = nil
	}
}

func (b *autoRouteDNATBypass) writeNFTProbeHooks(r nftServiceRules, scope serviceForwardScope, existed bool) {
	conn, table := r.conn, r.chain.Table
	queue := &nftables.Chain{Name: r.probeQueueName(), Table: table}
	// Release the policy routing discriminator before Calico's egress program
	// performs reverse NAT. Keep the rest of the skb mark untouched.
	if bit := b.options.autoRouteDNATDiscriminator(); bit != 0 {
		restore := &nftables.Chain{Name: "service_restore_post" + r.suffix, Table: table, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityMangle}
		if existed {
			conn.FlushChain(restore)
		} else {
			conn.AddChain(restore)
		}
		if len(scope.backends) == 0 {
			conn.DelChain(restore)
		}
		for _, uplink := range scope.uplinks {
			match := []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(r.family)}},
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte(calicoWorkloadPrefix)},
				&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nftablesIfname(uplink)},
			}
			match = appendServiceMarkMatch(match, b.options.autoRouteDNATBypassMask(), b.options.autoRouteDNATBypassMark())
			conn.AddRule(&nftables.Rule{Table: table, Chain: restore, Exprs: appendRouteMark(match, bit, 0)})
		}
	}

	if len(scope.backends) == 0 {
		conn.FlushChain(queue)
		conn.DelChain(queue)
		return
	}
	if existed {
		conn.FlushChain(queue)
	} else {
		conn.AddChain(queue)
	}
	// A queued packet resumes at the next netfilter hook on accept or
	// bypass. Distinguish unmarked packets from FIB probes before queueing.
	conn.AddRule(&nftables.Rule{Table: table, Chain: queue, Exprs: appendRouteMark(
		appendServiceMarkMatch(nil, ^uint32(0), 0), ^uint32(0), b.forwardedInputMark())})
	conn.AddRule(&nftables.Rule{Table: table, Chain: queue, Exprs: []expr.Any{
		&expr.Queue{Num: scope.queueNumber, Total: 1, Flag: expr.QueueFlagBypass},
	}})
}

func (r nftServiceRules) probeQueueName() string {
	return "service_queue" + r.suffix
}

func (r nftServiceRules) writeProbeMatch(transport []expr.Any, proto byte, mask uint32) {
	conn, chain, set := r.conn, r.chain, r.set
	match := append(slices.Clone(transport),
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte(calicoWorkloadPrefix)},
		&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: r.offset - r.length, Len: r.length},
		&expr.Lookup{SourceRegister: 1, SetID: set.ID, SetName: set.Name})
	if proto == unix.IPPROTO_TCP {
		invalid := append(slices.Clone(match),
			&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitINVALID | expr.CtStateBitUNTRACKED), Xor: make([]byte, 4)},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)})
		invalid = appendServiceMarkMatch(invalid, mask, 0)
		conn.AddRule(&nftables.Rule{Table: chain.Table, Chain: chain, Exprs: append(invalid, &expr.Verdict{Kind: expr.VerdictJump, Chain: r.probeQueueName()})})
	}
	match = append(match,
		&expr.Ct{Key: expr.CtKeyMARK, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)})
	match = appendServiceMarkMatch(match, mask, 0)
	conn.AddRule(&nftables.Rule{Table: chain.Table, Chain: chain, Exprs: append(match, &expr.Verdict{Kind: expr.VerdictJump, Chain: r.probeQueueName()})})
}

func (b *autoRouteDNATBypass) writeNFTProbeReply(r nftServiceRules) {
	// Reverse-path validation of a TUN reply can look up the original
	// flow on the workload interface, where a mark of zero denotes a BPF probe.
	mark := b.forwardedInputMark()
	reply := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nftablesIfname(b.options.Name)},
		&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}},
		&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: r.offset, Len: r.length},
		&expr.Lookup{SourceRegister: 1, SetID: r.set.ID, SetName: r.set.Name},
		&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(b.serviceConnmarkMask(mark)), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(mark)},
	}
	reply = appendServiceMarkMatch(reply, ^uint32(0), 0)
	r.conn.AddRule(&nftables.Rule{Table: r.chain.Table, Chain: r.chain, Exprs: appendRouteMark(reply, ^uint32(0), mark)})
}

func (r nftServiceRules) markProbeInputs(uplinks []string, mark uint32) {
	markUnmarkedInput := func(iface []byte, addrOffset uint32) {
		r.conn.AddRule(&nftables.Rule{Table: r.chain.Table, Chain: r.chain, Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: iface},
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
			&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: addrOffset, Len: r.length},
			&expr.Lookup{SourceRegister: 1, SetID: r.set.ID, SetName: r.set.Name},
			&expr.Immediate{Register: 1, Data: binaryutil.NativeEndian.PutUint32(mark)},
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1, SourceRegister: true},
		}})
	}
	for _, up := range uplinks {
		markUnmarkedInput(nftablesIfname(up), r.offset)
	}
	markUnmarkedInput([]byte(calicoWorkloadPrefix), r.offset-r.length)
}

func (b *autoRouteDNATBypass) writeIPTablesProbeHooks(buf *bytes.Buffer, scope serviceForwardScope, existed bool) {
	active := len(scope.backends) != 0
	queue := b.chainName + "-QUEUE"
	if active {
		fmt.Fprintf(buf, ":%s - [0:0]\n-F %s\n", queue, queue)
		fmt.Fprintf(buf, "-A %s -m mark --mark 0 -j MARK --set-mark %#x\n", queue, b.forwardedInputMark())
		fmt.Fprintf(buf, "-A %s -j NFQUEUE --queue-num %d --queue-bypass\n", queue, scope.queueNumber)
	} else {
		fmt.Fprintf(buf, "-F %s\n-X %s\n", queue, queue)
	}
	if bit := b.options.autoRouteDNATDiscriminator(); bit != 0 {
		restore := b.chainName + "-POST"
		if active {
			fmt.Fprintf(buf, ":%s - [0:0]\n-F %s\n", restore, restore)
			if !existed {
				fmt.Fprintf(buf, "-I POSTROUTING -j %s\n", restore)
			}
			for _, uplink := range scope.uplinks {
				fmt.Fprintf(buf, "-A %s -i "+calicoWorkloadPrefix+"+ -o %s -m mark --mark %#x/%#x -j MARK --set-xmark 0/%#x\n",
					restore, strconv.Quote(uplink), b.options.autoRouteDNATBypassMark(), b.options.autoRouteDNATBypassMask(), bit)
			}
		} else {
			fmt.Fprintf(buf, "-D POSTROUTING -j %s\n-F %s\n-X %s\n", restore, restore, restore)
		}
	}
}

func (b *autoRouteDNATBypass) writeIPTablesProbeMarks(buf *bytes.Buffer, chain string, i int, addr netip.Prefix, uplinks []string) {
	if i == 0 {
		mark := b.forwardedInputMark()
		fmt.Fprintf(buf, "-A %s -i %s -m conntrack --ctdir REPLY --ctorigsrc %s -m connmark --mark %#x/%#x -m mark --mark 0 -j MARK --set-mark %#x\n",
			chain, strconv.Quote(b.options.Name), addr, mark, b.serviceConnmarkMask(mark), mark)
	}
	for _, up := range uplinks {
		fmt.Fprintf(buf, "-A %s -i %s -d %s -m mark --mark 0 -j MARK --set-mark %#x\n", chain, strconv.Quote(up), addr, b.forwardedInputMark())
	}
	fmt.Fprintf(buf, "-A %s -i "+calicoWorkloadPrefix+"+ -s %s -m mark --mark 0 -j MARK --set-mark %#x\n", chain, addr, b.forwardedInputMark())
}

func (b *autoRouteDNATBypass) writeIPTablesProbeMatch(buf *bytes.Buffer, chain string, addr netip.Prefix, proto string) {
	queue := b.chainName + "-QUEUE"
	if proto == "tcp" {
		fmt.Fprintf(buf, "-A %s -i "+calicoWorkloadPrefix+"+ -s %s -p tcp -m conntrack --ctstate INVALID,UNTRACKED -m mark --mark 0/%#x -j %s\n", chain, addr, b.options.autoRouteDNATBypassMask(), queue)
	}
	fmt.Fprintf(buf, "-A %s -i "+calicoWorkloadPrefix+"+ -s %s -p %s -m connmark --mark 0 -m mark --mark 0/%#x -j %s\n", chain, addr, proto, b.options.autoRouteDNATBypassMask(), queue)
}
