//go:build linux

package tun

import (
	"errors"
	"os/exec"
	"runtime"
	"strings"

	"github.com/metacubex/nftables"
	"golang.org/x/sys/unix"
)

// CleanupAutoRedirect removes the Linux redirect rules owned by tableName.
// The caller must acquire its TUN interface before cleaning a previous instance.
func CleanupAutoRedirect(tableName string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if tableName == "" {
		return errors.New("auto redirect cleanup requires a table name")
	}
	nft, err := nftables.New()
	if err != nil && !errors.Is(err, unix.EAFNOSUPPORT) && !errors.Is(err, unix.EPROTONOSUPPORT) && !errors.Is(err, unix.EOPNOTSUPP) {
		return err
	}
	var tables []*nftables.Table
	var chains []*nftables.Chain
	if err == nil {
		defer nft.CloseLasting()
		tables, err = nft.ListTables()
		if err != nil && !errors.Is(err, unix.EAFNOSUPPORT) && !errors.Is(err, unix.EPROTONOSUPPORT) && !errors.Is(err, unix.EOPNOTSUPP) {
			return err
		}
		if err == nil {
			chains, err = nft.ListChains()
			if err != nil {
				return err
			}
		}
		for _, table := range tables {
			if table.Family == nftables.TableFamilyINet && table.Name == tableName {
				nft.DelTable(table)
				if err = nft.Flush(); err != nil {
					return err
				}
			}
		}
	}
	for family, tool := range []string{"iptables", "ip6tables"} {
		seen := make(map[string]bool)
		for _, suffix := range []string{"-legacy", "-nft", ""} {
			path, lookupErr := exec.LookPath(tool + suffix)
			if lookupErr != nil {
				continue
			}
			kind := suffix
			if kind == "" {
				version, versionErr := exec.Command(path, "-V").CombinedOutput()
				if versionErr != nil {
					return versionErr
				}
				kind = "-legacy"
				if strings.Contains(string(version), "nf_tables") {
					kind = "-nft"
				}
			}
			if seen[kind] {
				continue
			}
			seen[kind] = true
			for _, table := range []string{"nat", "filter"} {
				exists := legacyIPTablesHasTable(family == 1, table)
				if kind == "-nft" {
					exists = false
					for _, existing := range chains {
						if existing.Table.Name != table || !((family == 0 && existing.Table.Family == nftables.TableFamilyIPv4) || (family == 1 && existing.Table.Family == nftables.TableFamilyIPv6)) {
							continue
						}
						for _, target := range autoRedirectIPTablesChains(table, tableName) {
							if existing.Name == target.chain {
								exists = true
							}
						}
					}
				}
				if exists {
					if err = cleanupIPTablesTable(path, table, autoRedirectIPTablesChains(table, tableName)); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func autoRedirectIPTablesChains(table, name string) []iptablesChainRef {
	targets := []iptablesChainRef{{hook: "INPUT", chain: name + "-input"}, {hook: "FORWARD", chain: name + "-forward"}}
	if table == "nat" {
		targets = []iptablesChainRef{
			{hook: "OUTPUT", chain: name + "-dns-output"},
			{hook: "OUTPUT", chain: name + "-output"},
			{hook: "PREROUTING", chain: name + "-service-dns"},
			{hook: "PREROUTING", chain: name + "-prerouting"},
			{chain: name + "-local-dns"},
		}
	}
	return targets
}
