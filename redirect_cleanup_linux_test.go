//go:build linux && !android

package tun

import (
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/nftables"
	"github.com/metacubex/nftables/binaryutil"
	"github.com/metacubex/nftables/expr"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestCleanupAutoRedirectRequiresOwner(t *testing.T) {
	require.Error(t, CleanupAutoRedirect(""))
}

func TestCleanupAutoRedirectRecovery(t *testing.T) {
	for _, backend := range []string{"nftables", "iptables-legacy", "iptables-nft"} {
		t.Run(backend, func(t *testing.T) {
			runCalicoIntegration(t, func() {
				runTestIP(t, "link", "set", "lo", "up")
				server, err := net.Listen("tcp4", "127.0.0.1:0")
				require.NoError(t, err)
				t.Cleanup(func() { _ = server.Close() })
				go func() {
					for {
						c, acceptErr := server.Accept()
						if acceptErr != nil {
							return
						}
						_, _ = c.Write([]byte("native-after-stale-redirect"))
						_ = c.Close()
					}
				}()
				dead, err := net.Listen("tcp4", "127.0.0.1:0")
				require.NoError(t, err)
				deadPort := dead.Addr().(*net.TCPAddr).Port
				require.NoError(t, dead.Close())
				port := server.Addr().(*net.TCPAddr).Port
				const owner = "cleanup"
				const foreign = "cleanup-other"
				if backend == "nftables" {
					nft, nftErr := nftables.New()
					require.NoError(t, nftErr)
					t.Cleanup(func() { _ = nft.CloseLasting() })
					table := nft.AddTable(&nftables.Table{Name: owner, Family: nftables.TableFamilyINet})
					nft.AddTable(&nftables.Table{Name: foreign, Family: nftables.TableFamilyINet})
					native := nft.AddTable(&nftables.Table{Name: "filter", Family: nftables.TableFamilyIPv4})
					nft.AddChain(&nftables.Chain{Name: "native_input", Table: native, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityRef(-10)})
					chain := nft.AddChain(&nftables.Chain{Name: "output", Table: table, Type: nftables.ChainTypeNAT, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityNATDest})
					nft.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
						&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
						&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(uint16(port))},
						&expr.Immediate{Register: 1, Data: binaryutil.BigEndian.PutUint16(uint16(deadPort))},
						&expr.Redir{RegisterProtoMin: 1, Flags: unix.NF_NAT_RANGE_PROTO_SPECIFIED},
					}})
					require.NoError(t, nft.Flush())
				} else {
					path, lookupErr := exec.LookPath(backend)
					require.NoError(t, lookupErr)
					for _, familyPath := range []string{path, strings.Replace(path, "iptables", "ip6tables", 1)} {
						for _, name := range []string{owner, foreign} {
							for _, chain := range []string{"-output", "-dns-output", "-service-dns", "-prerouting", "-local-dns"} {
								require.NoError(t, runIPTables(familyPath, "-t", "nat", "-N", name+chain))
							}
							require.NoError(t, runIPTables(familyPath, "-t", "nat", "-A", "OUTPUT", "-j", name+"-output"))
							require.NoError(t, runIPTables(familyPath, "-t", "nat", "-A", name+"-service-dns", "-j", name+"-prerouting"))
							for _, chain := range []string{"-input", "-forward"} {
								require.NoError(t, runIPTables(familyPath, "-N", name+chain))
							}
						}
					}
					require.NoError(t, runIPTables(path, "-t", "nat", "-A", owner+"-output", "-p", "tcp", "--dport", fmt.Sprint(port), "-j", "REDIRECT", "--to-ports", fmt.Sprint(deadPort)))
				}
				c, err := net.DialTimeout("tcp4", server.Addr().String(), time.Second)
				if c != nil {
					_ = c.Close()
				}
				require.ErrorIs(t, err, unix.ECONNREFUSED, "the stale redirect must intercept the working endpoint")
				require.NoError(t, CleanupAutoRedirect(owner))
				c, err = net.DialTimeout("tcp4", server.Addr().String(), time.Second)
				require.NoError(t, err)
				defer c.Close()
				require.NoError(t, c.SetReadDeadline(time.Now().Add(time.Second)))
				body, err := io.ReadAll(c)
				require.NoError(t, err)
				require.Equal(t, "native-after-stale-redirect", string(body))
				if backend == "nftables" {
					nft, nftErr := nftables.New()
					require.NoError(t, nftErr)
					defer nft.CloseLasting()
					tables, listErr := nft.ListTables()
					require.NoError(t, listErr)
					var names []string
					for _, table := range tables {
						names = append(names, table.Name)
					}
					require.NotContains(t, names, owner)
					require.Contains(t, names, foreign)
					require.Contains(t, names, "filter")
					chains, chainErr := nft.ListChains()
					require.NoError(t, chainErr)
					var nativeChains []string
					for _, chain := range chains {
						if chain.Table.Family == nftables.TableFamilyIPv4 && chain.Table.Name == "filter" {
							nativeChains = append(nativeChains, chain.Name)
						}
					}
					require.Equal(t, []string{"native_input"}, nativeChains)
				} else {
					for _, familyPath := range []string{backend, strings.Replace(backend, "iptables", "ip6tables", 1)} {
						for _, table := range []string{"nat", "filter"} {
							output, listErr := exec.Command(familyPath, "-t", table, "-S").CombinedOutput()
							require.NoError(t, listErr, string(output))
							for _, chain := range []string{"-output", "-dns-output", "-service-dns", "-prerouting", "-local-dns", "-input", "-forward"} {
								require.NotContains(t, string(output), owner+chain)
							}
							require.Contains(t, string(output), foreign+"-")
						}
					}
				}
				require.NoError(t, CleanupAutoRedirect(owner), "cleaning an already absent owner is idempotent")
			})
		})
	}
}
