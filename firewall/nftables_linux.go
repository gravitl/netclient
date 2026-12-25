package firewall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/exp/slog"
	"golang.org/x/sys/unix"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/local"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/sshserver"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
)

type nftablesManager struct {
	conn         *nftables.Conn
	ingRules     serverrulestable
	engressRules serverrulestable
	aclRules     serverrulestable
	mux          sync.Mutex
	dirtyACLs    map[nftACLKey]struct{}
}

func init() {
	nfJumpRules = append(nfJumpRules, nfFilterJumpRules...)
	nfJumpRules = append(nfJumpRules, nfNatJumpRules...)
}

var (
	filterTable   = &nftables.Table{Name: defaultIpTable, Family: nftables.TableFamilyINet}
	natTable      = &nftables.Table{Name: defaultNatTable, Family: nftables.TableFamilyINet}
	ipFilterTable = &nftables.Table{Name: defaultIpTable, Family: nftables.TableFamilyIPv4}

	nfJumpRules []ruleInfo
	// filter table netmaker jump rules
	nfDropRules = []ruleInfo{
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclInputRulesChain},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{Kind: expr.VerdictDrop},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-j", "DROP")),
			},
			rule:  []string{"-i", ncutils.GetInterfaceName(), "-j", "DROP"},
			table: defaultIpTable,
			chain: aclInputRulesChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclFwdRulesChain, Table: filterTable},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{Kind: expr.VerdictDrop},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-j", targetDrop)),
			},
			rule:  []string{"-i", ncutils.GetInterfaceName(), "-j", targetDrop},
			table: defaultIpTable,
			chain: aclFwdRulesChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclFwdRulesChain, Table: filterTable},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{Kind: expr.VerdictDrop},
				},
				UserData: []byte(genRuleKey("-o", ncutils.GetInterfaceName(), "-j", targetDrop)),
			},
			rule:  []string{"-o", ncutils.GetInterfaceName(), "-j", targetDrop},
			table: defaultIpTable,
			chain: aclFwdRulesChain,
		},
	}
	nfFilterJumpRules = []ruleInfo{
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableINChain},
				Exprs: []expr.Any{
					// Match on input interface (-i netmaker)
					&expr.Meta{
						Key:      expr.MetaKeyIIFNAME, // Input interface name
						Register: 1,                   // Store in register 1
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,                                     // Equals operation
						Register: 1,                                                // Compare register 1
						Data:     nullTerminatedString(ncutils.GetInterfaceName()), // Interface name "netmaker" (null-terminated string)
					},
					// Match on conntrack state (-m conntrack --ctstate RELATED,ESTABLISHED)
					&expr.Ct{
						Key:      expr.CtKeySTATE,
						Register: 1,
					},
					&expr.Bitwise{
						SourceRegister: 1,                              // Use register 1 from Ct expression
						DestRegister:   1,                              // Output to same register
						Len:            4,                              // State length
						Mask:           []byte{0x06, 0x00, 0x00, 0x00}, // Mask for RELATED (2) and ESTABLISHED (4)
						Xor:            []byte{0x00, 0x00, 0x00, 0x00}, // No XOR
					},
					&expr.Cmp{
						Op:       expr.CmpOpNeq, // Check if the bitwise result is not zero
						Register: 1,
						Data:     []byte{0x00, 0x00, 0x00, 0x00},
					},
					&expr.Verdict{
						Kind: expr.VerdictAccept,
					},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-m", "conntrack",
					"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
					"--comment", netmakerSignature, "-j", "ACCEPT")), // Add comment
			},
			rule: []string{"-i", ncutils.GetInterfaceName(), "-m", "conntrack",
				"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
				"--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: iptableINChain,
		},
		{

			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableINChain},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{
						Kind:  expr.VerdictJump,
						Chain: aclInputRulesChain,
					},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-j", aclInputRulesChain)),
			},
			rule:  []string{"-i", ncutils.GetInterfaceName(), "-j", aclInputRulesChain},
			table: defaultIpTable,
			chain: iptableINChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableFWDChain},
				Exprs: []expr.Any{
					// Match input interface "netmaker"
					&expr.Meta{
						Key:      expr.MetaKeyIIFNAME,
						Register: 1,
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},

					// Match NOT output interface "netmaker"
					&expr.Meta{
						Key:      expr.MetaKeyOIFNAME,
						Register: 1,
					},
					&expr.Cmp{
						Op:       expr.CmpOpNeq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					// Accept the packet
					&expr.Verdict{
						Kind:  expr.VerdictJump,
						Chain: aclFwdRulesChain,
					},
				},
			},
			rule:  []string{"-i", ncutils.GetInterfaceName(), "!", "-o", ncutils.GetInterfaceName(), "-j", aclFwdRulesChain},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableFWDChain},
				Exprs: []expr.Any{
					// Match input interface "netmaker"
					&expr.Meta{
						Key:      expr.MetaKeyIIFNAME,
						Register: 1,
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},

					// Match output interface "netmaker"
					&expr.Meta{
						Key:      expr.MetaKeyOIFNAME,
						Register: 1,
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},

					// Jump to NETMAKER-ACL-IN chain
					&expr.Verdict{
						Kind:  expr.VerdictJump,
						Chain: aclInputRulesChain,
					},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-o", ncutils.GetInterfaceName(), "-j", aclInputRulesChain,
					"-m", "comment", "--comment", netmakerSignature)),
			},
			rule: []string{"-i", ncutils.GetInterfaceName(), "-o", ncutils.GetInterfaceName(), "-j", aclInputRulesChain,
				"-m", "comment", "--comment", netmakerSignature},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableFWDChain},
				Exprs: []expr.Any{
					// Match on input interface (-i netmaker)
					&expr.Meta{
						Key:      expr.MetaKeyIIFNAME, // Input interface name
						Register: 1,                   // Store in register 1
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,                                     // Equals operation
						Register: 1,                                                // Compare register 1
						Data:     nullTerminatedString(ncutils.GetInterfaceName()), // Interface name "netmaker" (null-terminated string)
					},
					// Match on conntrack state (-m conntrack --ctstate RELATED,ESTABLISHED)
					&expr.Ct{
						Key:      expr.CtKeySTATE,
						Register: 1,
					},
					&expr.Bitwise{
						SourceRegister: 1,                              // Use register 1 from Ct expression
						DestRegister:   1,                              // Output to same register
						Len:            4,                              // State length
						Mask:           []byte{0x06, 0x00, 0x00, 0x00}, // Mask for RELATED (2) and ESTABLISHED (4)
						Xor:            []byte{0x00, 0x00, 0x00, 0x00}, // No XOR
					},
					&expr.Cmp{
						Op:       expr.CmpOpNeq, // Check if the bitwise result is not zero
						Register: 1,
						Data:     []byte{0x00, 0x00, 0x00, 0x00},
					},
					&expr.Verdict{
						Kind: expr.VerdictAccept,
					},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-m", "conntrack",
					"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
					"--comment", netmakerSignature, "-j", "ACCEPT")), // Add comment
			},
			rule: []string{"-i", ncutils.GetInterfaceName(), "-m", "conntrack",
				"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
				"--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableFWDChain},
				Exprs: []expr.Any{
					// Match on input interface (-i netmaker)
					&expr.Meta{
						Key:      expr.MetaKeyOIFNAME, // Input interface name
						Register: 1,                   // Store in register 1
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,                                     // Equals operation
						Register: 1,                                                // Compare register 1
						Data:     nullTerminatedString(ncutils.GetInterfaceName()), // Interface name "netmaker" (null-terminated string)
					},
					// Match on conntrack state (-m conntrack --ctstate RELATED,ESTABLISHED)
					&expr.Ct{
						Key:      expr.CtKeySTATE,
						Register: 1,
					},
					&expr.Bitwise{
						SourceRegister: 1,                              // Use register 1 from Ct expression
						DestRegister:   1,                              // Output to same register
						Len:            4,                              // State length
						Mask:           []byte{0x06, 0x00, 0x00, 0x00}, // Mask for RELATED (2) and ESTABLISHED (4)
						Xor:            []byte{0x00, 0x00, 0x00, 0x00}, // No XOR
					},
					&expr.Cmp{
						Op:       expr.CmpOpNeq, // Check if the bitwise result is not zero
						Register: 1,
						Data:     []byte{0x00, 0x00, 0x00, 0x00},
					},
					&expr.Verdict{
						Kind: expr.VerdictAccept,
					},
				},
				UserData: []byte(genRuleKey("-o", ncutils.GetInterfaceName(), "-m", "conntrack",
					"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
					"--comment", netmakerSignature, "-j", "ACCEPT")), // Add comment
			},
			rule: []string{"-o", ncutils.GetInterfaceName(), "-m", "conntrack",
				"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
				"--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclOutputRulesChain},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{
						Kind: expr.VerdictAccept,
					},
				},
				UserData: []byte(genRuleKey("-o", ncutils.GetInterfaceName(), "-j", targetAccept)),
			},
			rule:  []string{"-o", ncutils.GetInterfaceName(), "-j", targetAccept},
			table: defaultIpTable,
			chain: aclOutputRulesChain,
		},
	}
	// nat table nm jump rules
	nfNatJumpRules = []ruleInfo{
		{
			nfRule: &nftables.Rule{
				Table: natTable,
				Chain: &nftables.Chain{Name: nattablePRTChain},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{Kind: expr.VerdictJump, Chain: netmakerNatChain},
				},
				UserData: []byte(genRuleKey("-o", ncutils.GetInterfaceName(), "-j", netmakerNatChain)),
			},
			rule:  []string{"-o", ncutils.GetInterfaceName(), "-j", netmakerNatChain},
			table: defaultNatTable,
			chain: nattablePRTChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: natTable,
				Chain: &nftables.Chain{Name: netmakerNatChain},
				Exprs: []expr.Any{
					&expr.Counter{},
					&expr.Verdict{Kind: expr.VerdictReturn},
				},
				UserData: []byte(genRuleKey("-j", "RETURN")),
			},
			rule:  []string{"-j", "RETURN"},
			table: defaultNatTable,
			chain: netmakerNatChain,
		},
	}
)

func (n *nftablesManager) AddDropRules(dropRules []ruleInfo) {

	// Add a rule that matches packets on the 'netmaker' interface and drops them
	for _, dropRule := range dropRules {
		n.conn.AddRule(dropRule.nfRule.(*nftables.Rule))
	}
	// Apply the changes
	if err := n.conn.Flush(); err != nil {
		slog.Error("Failed to apply changes: %v", err)
	}
}

// nftables.CreateChains - creates default chains and rules
func (n *nftablesManager) CreateChains() error {
	n.mux.Lock()
	defer n.mux.Unlock()
	n.conn.AddTable(filterTable)
	n.conn.AddTable(natTable)

	if err := n.conn.Flush(); err != nil {
		return err
	}

	//defaultDropPolicy := nftables.ChainPolicyDrop
	defaultAcceptPolicy := new(nftables.ChainPolicy)
	*defaultAcceptPolicy = nftables.ChainPolicyAccept
	defaultForwardPolicy := new(nftables.ChainPolicy)
	*defaultForwardPolicy = nftables.ChainPolicyAccept
	n.conn.AddChain(&nftables.Chain{
		Name:     iptableINChain,
		Table:    filterTable,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   defaultAcceptPolicy,
	})
	forwardChain := &nftables.Chain{
		Name:     iptableFWDChain,
		Table:    filterTable,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
		Policy:   defaultForwardPolicy,
	}
	n.conn.AddChain(forwardChain)

	n.conn.AddChain(&nftables.Chain{
		Name:     "OUTPUT",
		Table:    filterTable,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
	})

	postroutingChain := &nftables.Chain{
		Name:     nattablePRTChain,
		Table:    natTable,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
	}
	n.conn.AddChain(postroutingChain)

	n.conn.AddChain(&nftables.Chain{
		Name:     "PREROUTING",
		Table:    natTable,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityNATDest,
	})
	n.conn.AddChain(&nftables.Chain{
		Name:     "INPUT",
		Table:    natTable,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityNATSource,
	})
	n.conn.AddChain(&nftables.Chain{
		Name:     "OUTPUT",
		Table:    natTable,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityNATDest,
	})

	aclInChain := &nftables.Chain{
		Name:  aclInputRulesChain,
		Table: filterTable,
	}
	n.conn.AddChain(aclInChain)

	aclFwdChain := &nftables.Chain{
		Name:  aclFwdRulesChain,
		Table: filterTable,
	}
	n.conn.AddChain(aclFwdChain)
	n.conn.AddChain(&nftables.Chain{
		Name:  aclOutputRulesChain,
		Table: filterTable,
	})
	natChain := &nftables.Chain{
		Name:  netmakerNatChain,
		Table: natTable,
	}
	n.conn.AddChain(natChain)

	if err := n.conn.Flush(); err != nil {
		return err
	}
	// add jump rules
	n.addJumpRules()
	return nil
}

// nftables.ForwardRule - forward netmaker traffic (not implemented)
func (n *nftablesManager) ForwardRule() error {

	return nil
}

// nftables.CleanRoutingRules cleans existing nftable resources that we created by the agent
func (n *nftablesManager) CleanRoutingRules(server, ruleTableName string) {
	ruleTable := n.FetchRuleTable(server, ruleTableName)
	defer n.DeleteRuleTable(server, ruleTableName)
	n.mux.Lock()
	defer n.mux.Unlock()
	for _, rulesCfg := range ruleTable {
		for _, rules := range rulesCfg.rulesMap {
			for _, rule := range rules {
				var err error
				if rule.isDockerRule {
					// Docker rules are in 'ip' family table
					err = n.deleteDockerRule(rule.chain, genRuleKey(rule.rule...))
				} else {
					// Regular rules are in 'inet' family table
					err = n.deleteRule(rule.table, rule.chain, genRuleKey(rule.rule...))
				}
				if err != nil {
					logger.Log(0, "Error cleaning up rule: ", err.Error())
				}
			}
		}
	}
}

// nftables.DeleteRuleTable - deletes all rules from a table
func (n *nftablesManager) DeleteRuleTable(server, ruleTableName string) {
	n.mux.Lock()
	defer n.mux.Unlock()
	logger.Log(1, "Deleting rules table: ", server, ruleTableName)
	switch ruleTableName {
	case ingressTable:
		delete(n.ingRules, server)
	case egressTable:
		delete(n.engressRules, server)
	}
}

// insertEgressForwardAclJumpNft adds inet FORWARD iif <egress> oif <netmaker> jump NETMAKER-ACL-FWD (appended via AddRule).
// dedupe is keyed by egress interface (inet filter matches both IPv4 and IPv6).
func (n *nftablesManager) insertEgressForwardAclJumpNft(egressIface string, dedupe map[string]struct{}, egressGwRoutes *[]ruleInfo) {
	if egressIface == "" {
		return
	}
	if _, ok := dedupe[egressIface]; ok {
		return
	}
	dedupe[egressIface] = struct{}{}
	nmIf := ncutils.GetInterfaceName()
	ruleSpec := []string{"-i", egressIface, "-o", nmIf, "-j", aclFwdRulesChain,
		"-m", "comment", "--comment", netmakerSignature}
	ruleKey := genRuleKey(ruleSpec...)
	n.deleteRule(defaultIpTable, iptableFWDChain, ruleKey)
	fwdRule := &nftables.Rule{
		Table:    filterTable,
		Chain:    &nftables.Chain{Name: iptableFWDChain, Table: filterTable},
		UserData: []byte(ruleKey),
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(egressIface),
			},
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(nmIf),
			},
			&expr.Verdict{
				Kind:  expr.VerdictJump,
				Chain: aclFwdRulesChain,
			},
		},
	}
	n.conn.AddRule(fwdRule)
	if err := n.conn.Flush(); err != nil {
		logger.Log(1, fmt.Sprintf("failed to add egress FORWARD ACL jump (nft): %v Err: %v", ruleSpec, err.Error()))
		delete(dedupe, egressIface)
		return
	}
	*egressGwRoutes = append(*egressGwRoutes, ruleInfo{
		nfRule: fwdRule,
		table:  defaultIpTable,
		chain:  iptableFWDChain,
		rule:   ruleSpec,
	})
}

// nftables.InsertEgressRoutingRules - inserts egress routes for the GW peers
func (n *nftablesManager) InsertEgressRoutingRules(server string, egressInfo models.EgressInfo) error {
	logger.Log(0, fmt.Sprintf("InsertEgressRoutingRules called for egress %s with %d ranges", egressInfo.EgressID, len(egressInfo.EgressGWCfg.RangesWithMetric)))
	ruleTable := n.FetchRuleTable(server, egressTable)
	defer n.SaveRules(server, egressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	// add jump Rules for egress GW
	var (
		rule           *nftables.Rule
		isIpv4         = isAddrIpv4(egressInfo.EgressGwAddr.String())
		egressGwRoutes = []ruleInfo{}
	)
	fwdJumpDedupe := make(map[string]struct{})
	ruleTable[egressInfo.EgressID] = rulesCfg{
		isIpv4:    isIpv4,
		rulesMap:  make(map[string][]ruleInfo),
		extraInfo: egressInfo.EgressGWCfg,
	}
	for _, egressGwRange := range egressInfo.EgressGWCfg.RangesWithMetric {
		// Check if virtual NAT should be applied first (before checking Nat flag)
		// This ensures VNAT is applied when switching from direct to virtual mode
		vnatInfo, shouldApply := shouldApplyVirtualNat(egressGwRange)
		logger.Log(0, fmt.Sprintf("Checking egress range %s: Nat=%v, Mode=%s, VirtualNetwork=%s, shouldApplyVNAT=%v",
			egressGwRange.Network, egressGwRange.Nat, egressGwRange.Mode, egressGwRange.VirtualNetwork, shouldApply))

		virtualNATApplied := false
		if shouldApply {
			logger.Log(0, fmt.Sprintf("Processing virtual NAT-enabled egress range: %s (virtual: %s)", egressGwRange.Network, egressGwRange.VirtualNetwork))
			if egressRangeIface, err := getInterfaceName(config.ToIPNet(egressGwRange.Network)); err != nil {
				logger.Log(0, "failed to get interface name for virtual NAT: ", egressRangeIface, err.Error())
			} else {
				logger.Log(1, fmt.Sprintf("Virtual NAT is disabled for nftables (no prefix NAT support). Egress %s requested virtual NAT: virtual=%s, real=%s",
					egressInfo.EgressID, vnatInfo.virtualRange.String(), vnatInfo.realRange.String()))
				logger.Log(1, "Virtual NAT not supported for nftables, falling back to regular NAT: virtual NAT is not supported for nftables - use iptables for virtual NAT functionality")
				// Fall through to regular NAT processing
				virtualNATApplied = false
			}
			// If virtual NAT was successfully applied, skip regular NAT processing
			if virtualNATApplied {
				continue
			}
			// Otherwise, fall through to regular NAT processing
			logger.Log(0, fmt.Sprintf("Falling back to regular NAT for egress range %s", egressGwRange.Network))
		}

		// Regular NAT processing (for direct NAT mode, or when virtual NAT failed/not supported)
		if !egressGwRange.Nat {
			// Non-NAT egress: still need LAN -> netmaker ACL in inet FORWARD.
			if egressRangeIface, err := getInterfaceName(config.ToIPNet(egressGwRange.Network)); err != nil {
				logger.Log(0, "failed to get interface name for non-NAT egress: ", egressRangeIface, err.Error())
			} else {
				n.insertEgressForwardAclJumpNft(egressRangeIface, fwdJumpDedupe, &egressGwRoutes)
			}
			continue
		}
		logger.Log(0, fmt.Sprintf("Processing NAT-enabled egress range: %s", egressGwRange.Network))
		source := egressInfo.Network.String()
		if !isAddrIpv4(egressGwRange.Network) {
			source = egressInfo.Network6.String()
		}
		if egressRangeIface, err := getInterfaceName(config.ToIPNet(egressGwRange.Network)); err != nil {
			logger.Log(0, "failed to get interface name: ", egressRangeIface, err.Error())
		} else {
			logger.Log(0, fmt.Sprintf("Egress range %s uses interface: %s", egressGwRange.Network, egressRangeIface))
			n.insertEgressForwardAclJumpNft(egressRangeIface, fwdJumpDedupe, &egressGwRoutes)
			ruleSpec := []string{"-s", source, "-o", egressRangeIface, "-j", "MASQUERADE"}
			// to avoid duplicate iface route rule,delete if exists
			var exp []expr.Any
			if len(config.GetNodes()) == 1 {
				ruleSpec = []string{"-o", egressRangeIface, "-j", "MASQUERADE"}
				exp = []expr.Any{

					// Match outgoing interface by index
					&expr.Meta{
						Key:      expr.MetaKeyOIFNAME,
						Register: 1,
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(egressRangeIface),
					},
					// Perform masquerade
					&expr.Masq{},
				}
			} else {
				if isAddrIpv4(source) {
					exp = []expr.Any{
						// Match source IP address
						&expr.Payload{
							DestRegister: 1,
							Base:         expr.PayloadBaseNetworkHeader,
							Offset:       12, // Source address offset in IP header
							Len:          4,
						},
						&expr.Bitwise{
							SourceRegister: 1,
							DestRegister:   1,
							Len:            4,
							Mask:           egressInfo.Network.Mask, // /16 mask for 100.64.0.0/16
							Xor:            []byte{0, 0, 0, 0},
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     egressInfo.Network.IP.To4(), // 100.64.0.0/16
						},
						// Match outgoing interface by index
						&expr.Meta{
							Key:      expr.MetaKeyOIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(egressRangeIface),
						},
						// Perform masquerade
						&expr.Masq{},
					}
				} else {
					exp = []expr.Any{
						// Match source IPv6 address (2001:db8::/64)
						&expr.Payload{
							DestRegister: 1,
							Base:         expr.PayloadBaseNetworkHeader,
							Offset:       8,  // Source address offset in IPv6 header
							Len:          16, // Length of IPv6 address
						},
						&expr.Bitwise{
							SourceRegister: 1,
							DestRegister:   1,
							Len:            16,
							Mask:           egressInfo.Network6.Mask, // /64 mask
							Xor:            []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     egressInfo.Network6.IP.To16(), // 2001:db8::/64
						},
						// Match outgoing interface by name
						&expr.Meta{
							Key:      expr.MetaKeyOIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(egressRangeIface),
						},
						// Perform masquerade
						&expr.Masq{},
					}
				}
			}

			n.deleteRule(defaultNatTable, nattablePRTChain, genRuleKey(ruleSpec...))
			rule = &nftables.Rule{
				Table:    natTable,
				Chain:    &nftables.Chain{Name: nattablePRTChain, Table: natTable},
				UserData: []byte(genRuleKey(ruleSpec...)),
				Exprs:    exp,
			}
			n.conn.InsertRule(rule)
			if err := n.conn.Flush(); err != nil {
				logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
			} else {
				egressGwRoutes = append(egressGwRoutes, ruleInfo{
					nfRule: rule,
					table:  defaultNatTable,
					chain:  nattablePRTChain,
					rule:   ruleSpec,
				})
			}
			// Add additional egress NAT rule for LAN CIDR traffic exiting via VPN interface.
			// Skip when egress is via the default/WAN interface (same as iptables).
			defaultIface := config.Netclient().DefaultInterface
			if egressRangeIface == defaultIface || egressRangeIface == "eth0" {
				logger.Log(0, fmt.Sprintf("skipping destination-specific egress SNAT rule for %s via default interface %s", egressGwRange.Network, egressRangeIface))
			} else {
				lanCIDR := config.ToIPNet(egressGwRange.Network)
				additionalRuleSpec := []string{
					"-s", egressGwRange.Network,
					"-o", ncutils.GetInterfaceName(),
					"-j", "MASQUERADE",
				}
				var additionalExp []expr.Any
				if isAddrIpv4(egressGwRange.Network) {
					additionalExp = []expr.Any{
						&expr.Payload{
							DestRegister: 1,
							Base:         expr.PayloadBaseNetworkHeader,
							Offset:       12, // Source address offset in IPv4 header
							Len:          4,
						},
						&expr.Bitwise{
							SourceRegister: 1,
							DestRegister:   1,
							Len:            4,
							Mask:           lanCIDR.Mask,
							Xor:            []byte{0, 0, 0, 0},
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     lanCIDR.IP.To4(),
						},
						&expr.Meta{
							Key:      expr.MetaKeyOIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(ncutils.GetInterfaceName()),
						},
						&expr.Masq{},
					}
				} else {
					additionalExp = []expr.Any{
						&expr.Payload{
							DestRegister: 1,
							Base:         expr.PayloadBaseNetworkHeader,
							Offset:       8,  // Source address offset in IPv6 header
							Len:          16, // Length of IPv6 address
						},
						&expr.Bitwise{
							SourceRegister: 1,
							DestRegister:   1,
							Len:            16,
							Mask:           lanCIDR.Mask,
							Xor:            []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     lanCIDR.IP.To16(),
						},
						&expr.Meta{
							Key:      expr.MetaKeyOIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(ncutils.GetInterfaceName()),
						},
						&expr.Masq{},
					}
				}
				n.deleteRule(defaultNatTable, nattablePRTChain, genRuleKey(additionalRuleSpec...))
				additionalRule := &nftables.Rule{
					Table:    natTable,
					Chain:    &nftables.Chain{Name: nattablePRTChain, Table: natTable},
					UserData: []byte(genRuleKey(additionalRuleSpec...)),
					Exprs:    additionalExp,
				}
				n.conn.InsertRule(additionalRule)
				if err := n.conn.Flush(); err != nil {
					logger.Log(0, fmt.Sprintf("failed to add additional egress NAT rule: %v, Err: %v ", additionalRuleSpec, err.Error()))
				} else {
					egressGwRoutes = append(egressGwRoutes, ruleInfo{
						nfRule: additionalRule,
						table:  defaultNatTable,
						chain:  nattablePRTChain,
						rule:   additionalRuleSpec,
					})
				}
			}

			// Add Docker-specific rule if egress interface is a Docker network
			if isDockerInterface(egressRangeIface) {
				logger.Log(0, fmt.Sprintf("Detected Docker interface: %s", egressRangeIface))
				dockerRuleSpec := []string{"-i", ncutils.GetInterfaceName(), "-o", egressRangeIface, "-j", "ACCEPT"}
				// Check if DOCKER-USER chain exists in IPv4 filter table (Docker uses 'ip' family, not 'inet')
				dockerUserChain := &nftables.Chain{
					Name:  "DOCKER-USER",
					Table: ipFilterTable,
				}
				chains, err := n.conn.ListChains()
				dockerChainExists := false
				if err != nil {
					logger.Log(0, fmt.Sprintf("Failed to list chains: %v", err))
				} else {
					for _, ch := range chains {
						if ch.Name == "DOCKER-USER" && ch.Table.Name == ipFilterTable.Name && ch.Table.Family == nftables.TableFamilyIPv4 {
							dockerUserChain = ch
							dockerChainExists = true
							logger.Log(0, "Found DOCKER-USER chain in ip filter table")
							break
						}
					}
					if !dockerChainExists {
						logger.Log(0, "DOCKER-USER chain not found in ip filter table")
					}
				}

				if dockerChainExists {
					// Build nftables expressions for the Docker rule
					// Note: We can't jump to NETMAKER-ACL-IN chain here because it's in the 'inet' family
					// and DOCKER-USER is in the 'ip' family. Instead, we accept the traffic here,
					// and it will be filtered by the FORWARD chain rules in the inet table anyway.
					dockerExp := []expr.Any{
						// Match incoming interface (netmaker interface)
						&expr.Meta{
							Key:      expr.MetaKeyIIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(ncutils.GetInterfaceName()),
						},
						// Match outgoing interface (docker interface)
						&expr.Meta{
							Key:      expr.MetaKeyOIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(egressRangeIface),
						},
						// Accept the traffic (ACL filtering happens in inet FORWARD chain)
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictAccept,
						},
					}

					// Note: Can't use deleteRule here as it searches in 'inet' family, but DOCKER-USER is in 'ip' family
					// Check if rule already exists
					existingRules, err := n.conn.GetRules(ipFilterTable, dockerUserChain)
					if err == nil {
						for _, rule := range existingRules {
							if string(rule.UserData) == genRuleKey(dockerRuleSpec...) {
								n.conn.DelRule(rule)
								break
							}
						}
					}

					dockerRule := &nftables.Rule{
						Table:    ipFilterTable,
						Chain:    dockerUserChain,
						UserData: []byte(genRuleKey(dockerRuleSpec...)),
						Exprs:    dockerExp,
						Position: 0, // Insert at the beginning, before Docker's RETURN rule
					}
					logger.Log(0, fmt.Sprintf("Inserting Docker rule: %v", dockerRuleSpec))
					n.conn.InsertRule(dockerRule)
					if err := n.conn.Flush(); err != nil {
						logger.Log(0, fmt.Sprintf("ERROR: failed to add Docker rule: %v, Err: %v ", dockerRuleSpec, err.Error()))
					} else {
						egressGwRoutes = append(egressGwRoutes, ruleInfo{
							nfRule:       dockerRule,
							table:        defaultIpTable,
							chain:        "DOCKER-USER",
							rule:         dockerRuleSpec,
							isDockerRule: true, // Mark as Docker rule so cleanup knows to delete from 'ip' family
						})
						logger.Log(0, fmt.Sprintf("SUCCESS: added Docker network rule for interface: %s", egressRangeIface))
					}
				} else {
					logger.Log(0, "Skipping Docker rule - DOCKER-USER chain does not exist")
				}
			}
		}
	}
	ruleTable[egressInfo.EgressID].rulesMap[egressInfo.EgressID] = egressGwRoutes

	return nil
}

// nftables.FetchRuleTable - fetches the rule table by table name
func (n *nftablesManager) FetchRuleTable(server string, tableName string) ruletable {
	n.mux.Lock()
	defer n.mux.Unlock()
	var rules ruletable
	switch tableName {
	case ingressTable:
		rules = n.ingRules[server]
	case egressTable:
		rules = n.engressRules[server]
	case aclTable:
		rules = n.aclRules[server]
	}
	if rules == nil {
		rules = make(ruletable)
	}
	return rules
}

// nftables.SaveRules - saves the rule table by tablename
func (n *nftablesManager) SaveRules(server, tableName string, rules ruletable) {
	n.mux.Lock()
	defer n.mux.Unlock()
	logger.Log(0, "Saving rules to table: ", tableName)
	switch tableName {
	case ingressTable:
		n.ingRules[server] = rules
	case egressTable:
		n.engressRules[server] = rules
	case aclTable:
		n.aclRules[server] = rules
	}
}

// nftables.RemoveRoutingRules removes an nfatbles rules related to a peer
func (n *nftablesManager) RemoveRoutingRules(server, ruletableName, peerKey string) error {
	rulesTable := n.FetchRuleTable(server, ruletableName)
	defer n.SaveRules(server, ruletableName, rulesTable)
	n.mux.Lock()
	defer n.mux.Unlock()

	if _, ok := rulesTable[peerKey]; !ok {
		// Peer not in rulesTable, but we've already attempted VNAT cleanup above
		// Return error but cleanup was attempted
		return errors.New("peer not found in rule table: " + peerKey)
	}

	for _, rules := range rulesTable[peerKey].rulesMap {
		for _, rule := range rules {
			var err error
			if rule.isDockerRule {
				// Docker rules are in 'ip' family table, use special delete function
				err = n.deleteDockerRule(rule.chain, genRuleKey(rule.rule...))
				if err != nil {
					logger.Log(1, fmt.Sprintf("failed to delete Docker rule [%v] for %s: %v", rule.rule, peerKey, err))
				}
			} else if rule.table == "netmaker_vnat" {
				// Virtual NAT rules are handled by removeVirtualNATRules above
				// Skip individual rule deletion as chains are deleted
				continue
			} else {
				// Regular rules are in 'inet' family table
				err = n.deleteRule(rule.table, rule.chain, genRuleKey(rule.rule...))
				if err != nil {
					slog.Debug("failed to del egress rule: ", "error", fmt.Errorf("nftables: error while removing existing %s rules [%v] for %s: %v",
						rule.table, rule.rule, peerKey, err))
				}
			}
		}
	}
	delete(rulesTable, peerKey)
	return nil
}

// nftables.DeleteRoutingRule - removes an nftables rule pair from forwarding and nat chains
func (n *nftablesManager) DeleteRoutingRule(server, ruletableName, srcPeerKey, dstPeerKey string) error {
	rulesTable := n.FetchRuleTable(server, ruletableName)
	defer n.SaveRules(server, ruletableName, rulesTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	if _, ok := rulesTable[srcPeerKey]; !ok {
		return errors.New("peer not found in rule table: " + srcPeerKey)
	}
	if rules, ok := rulesTable[srcPeerKey].rulesMap[dstPeerKey]; ok {
		for _, rule := range rules {
			var err error
			if rule.isDockerRule {
				// Docker rules are in 'ip' family table
				err = n.deleteDockerRule(rule.chain, genRuleKey(rule.rule...))
			} else {
				// Regular rules are in 'inet' family table
				err = n.deleteRule(rule.table, rule.chain, genRuleKey(rule.rule...))
			}
			if err != nil {
				return fmt.Errorf("nftables: error while removing existing %s rules [%v] for %s: %v",
					rule.table, rule.rule, srcPeerKey, err)
			}
		}
	} else {
		return errors.New("rules not found for: " + dstPeerKey)
	}
	return nil
}

// nftables.FlushAll - removes all the rules added by netmaker and deletes the netmaker chains
func (n *nftablesManager) FlushAll() {
	n.mux.Lock()
	defer n.mux.Unlock()
	logger.Log(0, "flushing netmaker rules...")
	slog.Debug("[pqc] firewall flush: listing chains")

	// Clean up any Docker USER rules we added (in 'ip' family table)
	chains, err := n.conn.ListChains()
	slog.Debug("[pqc] firewall flush: listed chains", "err", err, "count", len(chains))
	if err == nil {
		for _, ch := range chains {
			if ch.Name == "DOCKER-USER" && ch.Table.Family == nftables.TableFamilyIPv4 {
				rules, err := n.conn.GetRules(ipFilterTable, ch)
				if err == nil {
					for _, rule := range rules {
						ruleKey := string(rule.UserData)
						// Delete rules that match our signature (netmaker interface rules)
						if strings.Contains(ruleKey, ncutils.GetInterfaceName()) && strings.Contains(ruleKey, "ACCEPT") {
							n.conn.DelRule(rule)
							logger.Log(0, fmt.Sprintf("Removed Docker USER rule: %s", ruleKey))
						}
					}
				}
				break
			}
		}
	}

	// Flush our inet tables
	slog.Debug("[pqc] firewall flush: flushing filter table")
	n.conn.FlushTable(filterTable)
	slog.Debug("[pqc] firewall flush: flushing nat table")
	n.conn.FlushTable(natTable)
	slog.Debug("[pqc] firewall flush: committing")
	if err := n.conn.Flush(); err != nil {
		logger.Log(0, "Error flushing tables: ", err.Error())
	}
	slog.Debug("[pqc] firewall flush: done")
}

// private functions

//lint:ignore U1000 might be useful in future
func (n *nftablesManager) getTable(tableName string) (*nftables.Table, error) {
	tables, err := n.conn.ListTables()
	if err != nil {
		return nil, err
	}
	for idx := range tables {
		if tables[idx].Name == tableName {
			return tables[idx], nil
		}
	}
	return nil, errors.New("No such table exists: " + tableName)
}

func (n *nftablesManager) getChain(tableName, chainName string) (*nftables.Chain, error) {
	chains, err := n.conn.ListChains()
	if err != nil {
		return nil, err
	}
	for idx := range chains {
		if chains[idx].Name == chainName && chains[idx].Table.Name == tableName {
			return chains[idx], nil
		}
	}
	return nil, fmt.Errorf("chain %s doesnt exists for table %s: ", chainName, tableName)
}

var errRuleNotFound = errors.New("no such rule exists")

func (n *nftablesManager) getRule(tableName, chainName, ruleKey string) (*nftables.Rule, error) {
	rules, err := n.conn.GetRules(
		&nftables.Table{Name: tableName, Family: nftables.TableFamilyINet},
		&nftables.Chain{Name: chainName})
	if err != nil {
		return nil, err
	}
	for idx := range rules {
		if string(rules[idx].UserData) == ruleKey {
			return rules[idx], nil
		}
	}
	return nil, fmt.Errorf("%w: %s", errRuleNotFound, ruleKey)
}

//lint:ignore U1000 might be useful in future
func (n *nftablesManager) deleteChain(table, chain string) {
	chainObj, err := n.getChain(table, chain)
	if err != nil {
		logger.Log(0, fmt.Sprintf("failed to fetch chain: %s", err.Error()))
		return
	}
	n.conn.DelChain(chainObj)
	if err := n.conn.Flush(); err != nil {
		logger.Log(0, fmt.Sprintf("failed to delete chain: %s", err.Error()))
	}
}

func (n *nftablesManager) deleteRule(tableName, chainName, ruleKey string) error {
	rule, err := n.getRule(tableName, chainName, ruleKey)
	if err != nil {
		return n.trackACLError(chainName, ruleKey, err)
	}
	if err := n.conn.DelRule(rule); err != nil {
		return err
	}
	return n.trackACLError(chainName, ruleKey, n.conn.Flush())
}

// deleteDockerRule deletes a rule from the Docker's 'ip' family filter table
func (n *nftablesManager) deleteDockerRule(chainName, ruleKey string) error {
	rules, err := n.conn.GetRules(ipFilterTable, &nftables.Chain{Name: chainName, Table: ipFilterTable})
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if string(rule.UserData) == ruleKey {
			if err := n.conn.DelRule(rule); err != nil {
				return err
			}
			return n.conn.Flush()
		}
	}
	return fmt.Errorf("docker rule not found: %s in chain %s", ruleKey, chainName)
}

func (n *nftablesManager) addJumpRules() {

	for _, rule := range nfFilterJumpRules {
		nfRule := rule.nfRule.(*nftables.Rule)
		if nfRule.Chain.Name == iptableFWDChain {
			nfRule.Position = 0
			n.conn.InsertRule(nfRule)
		}
		n.conn.AddRule(nfRule)
	}
	for _, rule := range nfNatJumpRules {
		n.conn.AddRule(rule.nfRule.(*nftables.Rule))
	}
	// add metrics rule
	server := config.GetServer(config.CurrServer)
	if server != nil {
		portB := portToBytes(uint16(server.MetricsPort))
		rule := &nftables.Rule{
			Table: filterTable,
			Chain: &nftables.Chain{Name: aclInputRulesChain},
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},                                                // Match incoming interface
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nullTerminatedString(ncutils.GetInterfaceName())}, // Match interface name
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},         // Match TCP destination port
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: portB},                                            // Port in network byte order
				&expr.Verdict{Kind: expr.VerdictAccept},                                                          // Accept packet
			},
		}
		n.conn.InsertRule(rule)
		n.conn.InsertRule(&nftables.Rule{
			Table: filterTable,
			Chain: &nftables.Chain{Name: aclInputRulesChain},
			Exprs: []expr.Any{
				// [ meta load iifname => reg 1 ]
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				// [ cmp eq reg 1 netmaker ]
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     nullTerminatedString(ncutils.GetInterfaceName()),
				},
				// [ payload load 1b @ network header + 9 => reg 1 ]  (proto)
				&expr.Payload{
					DestRegister: 1,
					Base:         expr.PayloadBaseNetworkHeader,
					Offset:       9, // Protocol field in IPv4
					Len:          1,
				},
				// [ cmp eq reg 1 0x11 ]  (UDP)
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     []byte{unix.IPPROTO_UDP},
				},
				// [ payload load 2b @ transport header + 2 => reg 1 ] (dport)
				&expr.Payload{
					DestRegister: 1,
					Base:         expr.PayloadBaseTransportHeader,
					Offset:       2,
					Len:          2,
				},
				// [ cmp eq reg 1 53 ]
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     []byte{0x00, 0x35}, // 53 in big-endian
				},
				// [ verdict accept ]
				&expr.Verdict{
					Kind: expr.VerdictAccept,
				},
			},
		})

		// Desktop never runs the embedded SSH server.
		if !local.IsDesktopBuild() {
			sshPortB := portToBytes(uint16(sshserver.DefaultPort))
			n.conn.InsertRule(&nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclInputRulesChain},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},                                                // Match incoming interface
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nullTerminatedString(ncutils.GetInterfaceName())}, // Match interface name
					&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, // Match TCP destination port
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: sshPortB},                                 // Port in network (big-endian) byte order
					&expr.Verdict{Kind: expr.VerdictAccept},                                                  // Accept packet
				},
			})
		}
	}
	if err := n.conn.Flush(); err != nil {
		logger.Log(0, fmt.Sprintf("failed to add jump rules, Err: %s", err.Error()))
	}
	n.AddDropRules(nfDropRules)
}

//lint:ignore U1000 might be useful in future
func (n *nftablesManager) removeJumpRules() {
	for _, rule := range nfJumpRules {
		r := rule.nfRule.(*nftables.Rule)
		if err := n.deleteRule(r.Table.Name, r.Chain.Name, string(r.UserData)); err != nil {
			logger.Log(0, fmt.Sprintf("failed to rm rule: %v, Err: %v ", rule.rule, err.Error()))
		}
	}
}

func genRuleKey(rule ...string) string {
	return strings.Join(rule, ":")
}

func (n *nftablesManager) getExprForProto(proto models.Protocol, isv4 bool) []expr.Any {

	ipNetHeaderExpr := &expr.Payload{
		DestRegister: 1,
		Base:         expr.PayloadBaseNetworkHeader,
		Offset:       9, // Offset for protocol in IPv4 header
		Len:          1, // Protocol field length
	}
	if !isv4 {
		ipNetHeaderExpr = &expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseNetworkHeader,
			Offset:       6, // Offset for "Next Header" field in IPv6 header
			Len:          1, // Length of the "Next Header" field
		}
	}
	var protoExpr *expr.Cmp
	switch proto {
	case schema.UDP:

		protoExpr = &expr.Cmp{
			Register: 1,
			Op:       expr.CmpOpEq,
			Data:     []byte{syscall.IPPROTO_UDP}, // UDP protocol number
		}

	case schema.TCP:
		protoExpr = &expr.Cmp{
			Register: 1,
			Op:       expr.CmpOpEq,
			Data:     []byte{syscall.IPPROTO_TCP}, // TCP protocol number
		}
	case schema.ICMP:
		if isv4 {
			protoExpr = &expr.Cmp{
				Register: 1,
				Op:       expr.CmpOpEq,
				Data:     []byte{syscall.IPPROTO_ICMP}, // ICMP protocol number
			}
		} else {
			protoExpr = &expr.Cmp{
				Register: 1,
				Op:       expr.CmpOpEq,
				Data:     []byte{syscall.IPPROTO_ICMPV6}, // ICMP protocol number
			}
		}
	}
	return []expr.Any{
		ipNetHeaderExpr,
		protoExpr,
	}
}

// expandPortList splits ACL port entries on commas so values like
// "80,443" or "80,8000-9000" become individual port/range tokens.
func expandPortList(ports []string) []string {
	var expanded []string
	for _, port := range ports {
		for _, part := range strings.Split(port, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				expanded = append(expanded, part)
			}
		}
	}
	return expanded
}

func portToBytes(port uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, port)
	return b
}

func parsePortToken(port string) (start, end uint16, ok bool) {
	if strings.Contains(port, "-") {
		parts := strings.Split(port, "-")
		if len(parts) != 2 {
			return 0, 0, false
		}
		startPortInt, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil || startPortInt < 0 || startPortInt > 65535 {
			return 0, 0, false
		}
		endPortInt, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || endPortInt < 0 || endPortInt > 65535 {
			return 0, 0, false
		}
		if startPortInt > endPortInt {
			return 0, 0, false
		}
		return uint16(startPortInt), uint16(endPortInt), true
	}
	portInt, err := strconv.Atoi(port)
	if err != nil || portInt < 0 || portInt > 65535 {
		return 0, 0, false
	}
	p := uint16(portInt)
	return p, p, true
}

func (n *nftablesManager) getExprForSinglePort(port string) []expr.Any {
	ipTransPortHeader := &expr.Payload{
		DestRegister: 1,
		Base:         expr.PayloadBaseTransportHeader,
		Offset:       2, // Offset for destination port in TCP/UDP header
		Len:          2, // Port field length
	}
	start, end, ok := parsePortToken(port)
	if !ok {
		return nil
	}
	if start != end {
		return []expr.Any{
			ipTransPortHeader,
			&expr.Range{
				Op:       expr.CmpOpEq,
				Register: 1,
				FromData: portToBytes(start),
				ToData:   portToBytes(end),
			},
		}
	}
	return []expr.Any{
		ipTransPortHeader,
		&expr.Cmp{
			Register: 1,
			Op:       expr.CmpOpEq,
			Data:     portToBytes(start),
		},
	}
}

// getExprForPort builds nftables expressions that match destination ports.
// Multiple ports must use a set lookup (OR); chaining Cmp/Range expressions
// would AND them and never match.
func (n *nftablesManager) getExprForPort(ports []string) []expr.Any {
	ports = expandPortList(ports)
	if len(ports) == 0 {
		return nil
	}
	if len(ports) == 1 {
		return n.getExprForSinglePort(ports[0])
	}

	type portSpan struct{ start, end uint16 }
	spans := make([]portSpan, 0, len(ports))
	hasRange := false
	for _, port := range ports {
		start, end, ok := parsePortToken(port)
		if !ok {
			continue
		}
		if start != end {
			hasRange = true
		}
		spans = append(spans, portSpan{start: start, end: end})
	}
	if len(spans) == 0 {
		return nil
	}

	set := &nftables.Set{
		Anonymous: true,
		Constant:  true,
		Table:     filterTable,
		KeyType:   nftables.TypeInetService,
	}
	var elements []nftables.SetElement
	if hasRange {
		// Discrete ports are encoded as [p, p+1) so they can share an interval set
		// with explicit ranges (e.g. "80,443,8000-9000").
		set.Interval = true
		// Anonymous interval sets need a leading "gap" marker from 0, matching nft(8).
		elements = append(elements, nftables.SetElement{
			Key:         portToBytes(0),
			IntervalEnd: true,
		})
		for _, s := range spans {
			elements = append(elements, nftables.SetElement{Key: portToBytes(s.start)})
			if s.end < 65535 {
				// Interval sets use a half-open range [start, endExclusive).
				elements = append(elements, nftables.SetElement{
					Key:         portToBytes(s.end + 1),
					IntervalEnd: true,
				})
			}
			// end == 65535: open-ended through the max port value (no IntervalEnd).
		}
	} else {
		for _, s := range spans {
			elements = append(elements, nftables.SetElement{Key: portToBytes(s.start)})
		}
	}

	if err := n.conn.AddSet(set, elements); err != nil {
		slog.Error("failed to add nftables port set for ACL rule", "error", err, "ports", ports)
		// Never-match expressions so a failed set does not open all ports.
		return []expr.Any{
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseTransportHeader,
				Offset:       2,
				Len:          2,
			},
			&expr.Cmp{Register: 1, Op: expr.CmpOpEq, Data: portToBytes(0)},
			&expr.Cmp{Register: 1, Op: expr.CmpOpEq, Data: portToBytes(65535)},
		}
	}

	return []expr.Any{
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseTransportHeader,
			Offset:       2,
			Len:          2,
		},
		portLookup{&expr.Lookup{
			SourceRegister: 1,
			SetName:        set.Name,
			SetID:          set.ID,
		}, ports},
	}
}

func (n *nftablesManager) getRuleCnt(table *nftables.Table, chain *nftables.Chain) (cnt uint64) {
	// Fetch existing rules
	rules, err := n.conn.GetRules(table, chain)
	if err != nil {
		return
	}
	return uint64(len(rules))
}

func (n *nftablesManager) InsertIngressRoutingRules(server string, ingressInfo models.IngressInfo) error {
	ruleTable := n.FetchRuleTable(server, ingressTable)
	defer n.SaveRules(server, ingressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	var ingressRules rulesCfg
	var ok bool
	ingressRules, ok = ruleTable[ingressInfo.IngressID]
	if !ok {
		ingressRules = rulesCfg{
			rulesMap: make(map[string][]ruleInfo),
		}
	}
	ingressGwRoutes := []ruleInfo{}
	for _, ip := range ingressInfo.StaticNodeIps {
		ruleSpec := []string{"-s", ip.String(), "-j", targetDrop}
		ruleSpec = appendNetmakerCommentToRule(ruleSpec)
		n.deleteRule(defaultIpTable, iptableINChain, genRuleKey(ruleSpec...))
		druleSpec := []string{"-d", ip.String(), "-j", targetDrop}
		druleSpec = appendNetmakerCommentToRule(druleSpec)
		n.deleteRule(defaultIpTable, iptableINChain, genRuleKey(druleSpec...))
		// to avoid duplicate iface route rule,delete if exists
		rule := &nftables.Rule{}
		drule := &nftables.Rule{}
		if ip.To4() != nil {
			rule = &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclInputRulesChain},
				Exprs: []expr.Any{
					// Match packets from source IP 100.59.157.250/32
					&expr.Payload{
						DestRegister: 1,
						Base:         expr.PayloadBaseNetworkHeader,
						Offset:       12, // Source IP offset
						Len:          4,  // IPv4 address size
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     ip.To4(),
					},
					// Jump to the netmakerfilter chain
					&expr.Verdict{
						Kind: expr.VerdictDrop,
					},
				},
				UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
			}
			drule = &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclInputRulesChain},
				Exprs: []expr.Any{
					// Match destination IP address
					&expr.Payload{
						DestRegister: 1,
						Base:         expr.PayloadBaseNetworkHeader,
						Offset:       16, // IPv4 destination address starts at offset 16
						Len:          4,  // IPv4 addresses are 4 bytes
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     ip.To4(),
					},
					// Drop the packet
					&expr.Verdict{
						Kind: expr.VerdictDrop,
					},
				},
				UserData: []byte(genRuleKey(druleSpec...)),
			}
		} else {
			rule = &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclInputRulesChain},
				Exprs: []expr.Any{
					// Match packets from source IP 2001:db8::1/128
					&expr.Payload{
						DestRegister: 1,
						Base:         expr.PayloadBaseNetworkHeader,
						Offset:       8,  // IPv6 Source IP offset
						Len:          16, // IPv6 address length
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     ip.To16(), // IPv6 source address
					},

					// Jump to the netmakerfilter chain
					&expr.Verdict{
						Kind: expr.VerdictDrop,
					},
				},
				UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
			}
			drule = &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclInputRulesChain},
				Exprs: []expr.Any{
					// Match destination IPv6 address
					&expr.Payload{
						DestRegister: 1,
						Base:         expr.PayloadBaseNetworkHeader,
						Offset:       24, // IPv6 destination address starts at offset 24
						Len:          16, // IPv6 addresses are 16 bytes
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     ip.To16(),
					},
					// Drop the packet
					&expr.Verdict{
						Kind: expr.VerdictDrop,
					},
				},
				UserData: []byte(genRuleKey(druleSpec...)),
			}

		}
		rule.Position = n.getRuleCnt(rule.Table, rule.Chain) - 1
		if rule.Position < 1 {
			rule.Position = 0
		}
		n.conn.InsertRule(rule)
		drule.Position = rule.Position - 1
		if drule.Position < 1 {
			drule.Position = 0
		}
		n.conn.InsertRule(drule)
		if err := n.conn.Flush(); err != nil {
			logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
		} else {
			ingressGwRoutes = append(ingressGwRoutes, ruleInfo{
				nfRule: rule,
				table:  defaultIpTable,
				chain:  aclInputRulesChain,
				rule:   ruleSpec,
			})
		}
	}
	for _, rule := range ingressInfo.Rules {
		if !rule.Allow {
			continue
		}
		ruleSpec := []string{"-s", rule.SrcIP.String()}
		if rule.AllowedProtocol.String() != "" && rule.AllowedProtocol != schema.ALL {
			ruleSpec = append(ruleSpec, "-p", rule.AllowedProtocol.String())
		}
		ruleSpec = append(ruleSpec, "-d", rule.DstIP.String())
		if len(rule.AllowedPorts) > 0 {
			ruleSpec = append(ruleSpec, "--dport",
				strings.Join(rule.AllowedPorts, ","))
		}
		ruleSpec = append(ruleSpec, "-j", "ACCEPT")
		ruleSpec = appendNetmakerCommentToRule(ruleSpec)
		n.deleteRule(defaultIpTable, aclInputRulesChain, genRuleKey(ruleSpec...))
		var nfRule *nftables.Rule
		if rule.SrcIP.IP.To4() != nil {
			e := []expr.Any{
				// Match packets from source IP 100.59.157.252/32
				&expr.Payload{
					DestRegister: 1,
					Base:         expr.PayloadBaseNetworkHeader,
					Offset:       12, // IPv4 Source IP offset
					Len:          4,  // IPv4 address size
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     rule.SrcIP.IP.To4(), // IPv4 source address
				},
				// Match packets to destination IP 100.59.157.250/32
				&expr.Payload{
					DestRegister: 1,
					Base:         expr.PayloadBaseNetworkHeader,
					Offset:       16, // IPv4 Destination IP offset
					Len:          4,  // IPv4 address size
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     rule.DstIP.IP.To4(), // IPv4 destination address
				},
			}
			if rule.AllowedProtocol.String() != "" && rule.AllowedProtocol != schema.ALL {
				e = append(e, n.getExprForProto(rule.AllowedProtocol, true)...)
			}
			if len(rule.AllowedPorts) > 0 {
				e = append(e, n.getExprForPort(rule.AllowedPorts)...)
			}
			e = append(e, // Accept the packet
				&expr.Verdict{
					Kind: expr.VerdictAccept, // ACCEPT verdict
				})
			nfRule = &nftables.Rule{
				Table:    filterTable,
				Chain:    &nftables.Chain{Name: aclInputRulesChain},
				Exprs:    e,
				UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
			}

		} else {
			e := []expr.Any{
				// Match packets from source IP 2001:db8::1/128
				&expr.Payload{
					DestRegister: 1,
					Base:         expr.PayloadBaseNetworkHeader,
					Offset:       8,  // IPv6 Source IP offset
					Len:          16, // IPv6 address length
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     rule.SrcIP.IP.To16(), // IPv6 source address
				},
				// Match packets to destination IP 2001:db8::2/128
				&expr.Payload{
					DestRegister: 1,
					Base:         expr.PayloadBaseNetworkHeader,
					Offset:       24, // IPv6 Destination IP offset
					Len:          16, // IPv6 address length
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     rule.DstIP.IP.To16(), // IPv6 destination address
				},
			}
			if rule.AllowedProtocol.String() != "" && rule.AllowedProtocol != schema.ALL {
				e = append(e, n.getExprForProto(rule.AllowedProtocol, false)...)
			}
			if len(rule.AllowedPorts) > 0 {
				e = append(e, n.getExprForPort(rule.AllowedPorts)...)
			}
			e = append(e, // Accept the packet
				&expr.Verdict{
					Kind: expr.VerdictAccept, // ACCEPT verdict
				})
			nfRule = &nftables.Rule{
				Table:    filterTable,
				Chain:    &nftables.Chain{Name: aclInputRulesChain},
				Exprs:    e,
				UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
			}
		}
		n.conn.InsertRule(nfRule)
		if err := n.flushACLInsert(nfRule); err != nil {
			logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
		} else {
			ingressGwRoutes = append(ingressGwRoutes, ruleInfo{
				nfRule: nfRule,
				table:  defaultIpTable,
				chain:  aclInputRulesChain,
				rule:   ruleSpec,
			})
		}

	}
	ingressRules.rulesMap[staticNodeRules] = ingressGwRoutes
	ingressRules.extraInfo = ingressInfo
	ruleTable[ingressInfo.IngressID] = ingressRules
	return nil
}
func (n *nftablesManager) GetIpExpr(srcIP net.IPNet, dstIP net.IPNet) []expr.Any {
	var e []expr.Any
	if srcIP.IP.To4() != nil {
		// Match source IP
		e = append(e,
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseNetworkHeader,
				Offset:       12, // Source IP offset in IPv4 header
				Len:          4,  // IPv4 address length
			},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           srcIP.Mask,
				Xor:            []byte{0, 0, 0, 0},
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     srcIP.IP.To4(),
			})

		if dstIP.IP != nil && dstIP.IP.To4() != nil {
			e = append(e,
				&expr.Payload{
					DestRegister: 1,
					Base:         expr.PayloadBaseNetworkHeader,
					Offset:       16, // Destination IP offset in IPv4 header
					Len:          4,  // IPv4 address length
				},
				&expr.Bitwise{
					SourceRegister: 1,
					DestRegister:   1,
					Len:            4,
					Mask:           dstIP.Mask, // Destination IP netmask
					Xor:            []byte{0, 0, 0, 0},
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     dstIP.IP.To4(), // Destination IP address
				},
			)
		}

	} else {

		e = append(e,
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseNetworkHeader,
				Offset:       8,  // Source IP offset in IPv6 header
				Len:          16, // IPv6 address length
			},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            16,         // Length of the IPv6 address
				Mask:           srcIP.Mask, // Mask for /16
				Xor:            []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     srcIP.IP.To16(), // Replace with subnet prefix
			},
		)

		if dstIP.IP != nil && dstIP.IP.To16() != nil {
			e = append(e,
				&expr.Payload{
					DestRegister: 1,
					Base:         expr.PayloadBaseNetworkHeader,
					Offset:       24, // IPv6 destination address offset
					Len:          16, // IPv6 address length
				},
				&expr.Bitwise{
					SourceRegister: 1,
					DestRegister:   1,
					Len:            16,
					Mask:           dstIP.Mask,       // net.IPMask with 16 bytes (CIDR mask)
					Xor:            make([]byte, 16), // 16 zero bytes
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     dstIP.IP, // Must be 16 bytes (IPv6 address)
				})
		}

	}
	return e
}

func (n *nftablesManager) AddAclRules(server string, aclRules map[string]models.AclRule) {
	ruleTable := n.FetchRuleTable(server, aclTable)
	defer n.SaveRules(server, aclTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	if ruleTable == nil {
		ruleTable = make(ruletable)
	}
	for _, aclRule := range aclRules {
		rules := []ruleInfo{}
		if _, ok := ruleTable[aclRule.ID]; !ok {
			ruleTable[aclRule.ID] = rulesCfg{
				rulesMap: make(map[string][]ruleInfo),
			}
		}
		if len(aclRule.IPList) > 0 {
			for _, ip := range aclRule.IPList {
				if len(aclRule.Dst) > 0 {
					for _, dstI := range aclRule.Dst {
						if dstI.IP == nil {
							continue
						}
						ruleSpec := []string{"-s", ip.String(), "-d", dstI.String()}
						if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
							ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
						}
						if len(aclRule.AllowedPorts) > 0 {
							ruleSpec = append(ruleSpec, "--dport",
								strings.Join(aclRule.AllowedPorts, ","))
						}
						ruleSpec = append(ruleSpec, "-j", "ACCEPT")
						ruleSpec = appendNetmakerCommentToRule(ruleSpec)
						n.deleteRule(defaultIpTable, aclInputRulesChain, genRuleKey(ruleSpec...))
						e := []expr.Any{}
						e = append(e, n.GetIpExpr(ip, dstI)...)
						if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
							e = append(e, n.getExprForProto(aclRule.AllowedProtocol, true)...)
						}
						if len(aclRule.AllowedPorts) > 0 {
							e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
						}

						e = append(e, // Accept the packet
							&expr.Verdict{
								Kind: expr.VerdictAccept, // ACCEPT verdict
							})
						nfRule := &nftables.Rule{
							Table:    filterTable,
							Chain:    &nftables.Chain{Name: aclInputRulesChain},
							Exprs:    e,
							UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
						}
						n.conn.InsertRule(nfRule)
						if err := n.flushACLInsert(nfRule); err != nil {
							logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
						} else {
							rules = append(rules, ruleInfo{
								isIpv4: true,
								nfRule: nfRule,
								table:  defaultIpTable,
								chain:  aclInputRulesChain,
								rule:   ruleSpec,
							})

						}
					}
				} else {
					ruleSpec := []string{"-s", ip.String()}
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
					}
					if len(aclRule.AllowedPorts) > 0 {
						ruleSpec = append(ruleSpec, "--dport",
							strings.Join(aclRule.AllowedPorts, ","))
					}
					ruleSpec = append(ruleSpec, "-j", "ACCEPT")
					ruleSpec = appendNetmakerCommentToRule(ruleSpec)
					n.deleteRule(defaultIpTable, aclInputRulesChain, genRuleKey(ruleSpec...))
					e := []expr.Any{}
					e = append(e, n.GetIpExpr(ip, net.IPNet{})...)
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						e = append(e, n.getExprForProto(aclRule.AllowedProtocol, true)...)
					}
					if len(aclRule.AllowedPorts) > 0 {
						e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
					}

					e = append(e, // Accept the packet
						&expr.Verdict{
							Kind: expr.VerdictAccept, // ACCEPT verdict
						})
					nfRule := &nftables.Rule{
						Table:    filterTable,
						Chain:    &nftables.Chain{Name: aclInputRulesChain},
						Exprs:    e,
						UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
					}
					n.conn.InsertRule(nfRule)
					if err := n.flushACLInsert(nfRule); err != nil {
						logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
					} else {
						rules = append(rules, ruleInfo{
							isIpv4: true,
							nfRule: nfRule,
							table:  defaultIpTable,
							chain:  aclInputRulesChain,
							rule:   ruleSpec,
						})

					}
				}
			}

		}

		if len(aclRule.IP6List) > 0 {
			for _, ip := range aclRule.IP6List {
				if len(aclRule.Dst6) > 0 {
					for _, dstI := range aclRule.Dst6 {
						if dstI.IP == nil {
							continue
						}
						ruleSpec := []string{"-s", ip.String(), "-d", dstI.String()}
						if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
							ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
						}
						if len(aclRule.AllowedPorts) > 0 {
							ruleSpec = append(ruleSpec, "--dport",
								strings.Join(aclRule.AllowedPorts, ","))
						}
						ruleSpec = append(ruleSpec, "-j", "ACCEPT")
						ruleSpec = appendNetmakerCommentToRule(ruleSpec)
						n.deleteRule(defaultIpTable, aclInputRulesChain, genRuleKey(ruleSpec...))
						e := []expr.Any{}
						e = append(e, n.GetIpExpr(ip, dstI)...)
						if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
							e = append(e, n.getExprForProto(aclRule.AllowedProtocol, false)...)
						}
						if len(aclRule.AllowedPorts) > 0 {
							e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
						}

						e = append(e, // Accept the packet
							&expr.Verdict{
								Kind: expr.VerdictAccept, // ACCEPT verdict
							})
						nfRule := &nftables.Rule{
							Table:    filterTable,
							Chain:    &nftables.Chain{Name: aclInputRulesChain},
							Exprs:    e,
							UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
						}
						n.conn.InsertRule(nfRule)
						if err := n.flushACLInsert(nfRule); err != nil {
							logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
						} else {
							rules = append(rules, ruleInfo{
								isIpv4: false,
								nfRule: nfRule,
								table:  defaultIpTable,
								chain:  aclInputRulesChain,
								rule:   ruleSpec,
							})

						}
					}
				} else {
					ruleSpec := []string{"-s", ip.String()}
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
					}
					if len(aclRule.AllowedPorts) > 0 {
						ruleSpec = append(ruleSpec, "--dport",
							strings.Join(aclRule.AllowedPorts, ","))
					}
					ruleSpec = append(ruleSpec, "-j", "ACCEPT")
					ruleSpec = appendNetmakerCommentToRule(ruleSpec)
					n.deleteRule(defaultIpTable, aclInputRulesChain, genRuleKey(ruleSpec...))
					e := []expr.Any{}
					e = append(e, n.GetIpExpr(ip, net.IPNet{})...)
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						e = append(e, n.getExprForProto(aclRule.AllowedProtocol, false)...)
					}
					if len(aclRule.AllowedPorts) > 0 {
						e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
					}

					e = append(e, // Accept the packet
						&expr.Verdict{
							Kind: expr.VerdictAccept, // ACCEPT verdict
						})
					nfRule := &nftables.Rule{
						Table:    filterTable,
						Chain:    &nftables.Chain{Name: aclInputRulesChain},
						Exprs:    e,
						UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
					}
					n.conn.InsertRule(nfRule)
					if err := n.flushACLInsert(nfRule); err != nil {
						logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
					} else {
						rules = append(rules, ruleInfo{
							isIpv4: false,
							nfRule: nfRule,
							table:  defaultIpTable,
							chain:  aclInputRulesChain,
							rule:   ruleSpec,
						})

					}
				}

			}
		}
		if len(rules) > 0 {
			rCfg := rulesCfg{
				rulesMap: map[string][]ruleInfo{
					aclRule.ID: rules,
				},
				extraInfo: aclRule,
			}
			ruleTable[aclRule.ID] = rCfg
		}
	}
}

func (n *nftablesManager) UpsertAclRule(server string, aclRule models.AclRule) {
	ruleTable := n.FetchRuleTable(server, aclTable)
	defer n.SaveRules(server, aclTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	ruleTable[aclRule.ID] = rulesCfg{
		rulesMap: make(map[string][]ruleInfo),
	}
	rules := []ruleInfo{}
	if _, ok := ruleTable[aclRule.ID]; !ok {
		ruleTable[aclRule.ID] = rulesCfg{
			rulesMap: make(map[string][]ruleInfo),
		}
	}
	if len(aclRule.IPList) > 0 {
		for _, ip := range aclRule.IPList {
			if len(aclRule.Dst) > 0 {
				for _, dstI := range aclRule.Dst {
					if dstI.IP == nil {
						continue
					}
					ruleSpec := []string{"-s", ip.String(), "-d", dstI.String()}
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
					}
					if len(aclRule.AllowedPorts) > 0 {
						ruleSpec = append(ruleSpec, "--dport",
							strings.Join(aclRule.AllowedPorts, ","))
					}
					ruleSpec = append(ruleSpec, "-j", "ACCEPT")
					ruleSpec = appendNetmakerCommentToRule(ruleSpec)
					n.deleteRule(defaultIpTable, aclInputRulesChain, genRuleKey(ruleSpec...))
					e := []expr.Any{}
					e = append(e, n.GetIpExpr(ip, dstI)...)
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						e = append(e, n.getExprForProto(aclRule.AllowedProtocol, true)...)
					}
					if len(aclRule.AllowedPorts) > 0 {
						e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
					}

					e = append(e, // Accept the packet
						&expr.Verdict{
							Kind: expr.VerdictAccept, // ACCEPT verdict
						})
					nfRule := &nftables.Rule{
						Table:    filterTable,
						Chain:    &nftables.Chain{Name: aclInputRulesChain},
						Exprs:    e,
						UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
					}
					n.conn.InsertRule(nfRule)
					if err := n.flushACLInsert(nfRule); err != nil {
						logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
					} else {
						rules = append(rules, ruleInfo{
							isIpv4: true,
							nfRule: nfRule,
							table:  defaultIpTable,
							chain:  aclInputRulesChain,
							rule:   ruleSpec,
						})

					}
				}
			} else {
				ruleSpec := []string{"-s", ip.String()}
				if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
					ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
				}
				if len(aclRule.AllowedPorts) > 0 {
					ruleSpec = append(ruleSpec, "--dport",
						strings.Join(aclRule.AllowedPorts, ","))
				}
				ruleSpec = append(ruleSpec, "-j", "ACCEPT")
				ruleSpec = appendNetmakerCommentToRule(ruleSpec)
				n.deleteRule(defaultIpTable, aclInputRulesChain, genRuleKey(ruleSpec...))
				e := []expr.Any{}
				e = append(e, n.GetIpExpr(ip, net.IPNet{})...)
				if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
					e = append(e, n.getExprForProto(aclRule.AllowedProtocol, true)...)
				}
				if len(aclRule.AllowedPorts) > 0 {
					e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
				}

				e = append(e, // Accept the packet
					&expr.Verdict{
						Kind: expr.VerdictAccept, // ACCEPT verdict
					})
				nfRule := &nftables.Rule{
					Table:    filterTable,
					Chain:    &nftables.Chain{Name: aclInputRulesChain},
					Exprs:    e,
					UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
				}
				n.conn.InsertRule(nfRule)
				if err := n.flushACLInsert(nfRule); err != nil {
					logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
				} else {
					rules = append(rules, ruleInfo{
						isIpv4: true,
						nfRule: nfRule,
						table:  defaultIpTable,
						chain:  aclInputRulesChain,
						rule:   ruleSpec,
					})

				}
			}

		}

	}

	if len(aclRule.IP6List) > 0 {
		for _, ip := range aclRule.IP6List {
			if len(aclRule.Dst6) > 0 {
				for _, dstI := range aclRule.Dst6 {
					if dstI.IP == nil {
						continue
					}
					ruleSpec := []string{"-s", ip.String()}
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
					}
					if len(aclRule.AllowedPorts) > 0 {
						ruleSpec = append(ruleSpec, "--dport",
							strings.Join(aclRule.AllowedPorts, ","))
					}
					ruleSpec = append(ruleSpec, "-j", "ACCEPT")
					ruleSpec = appendNetmakerCommentToRule(ruleSpec)
					n.deleteRule(defaultIpTable, aclInputRulesChain, genRuleKey(ruleSpec...))
					e := []expr.Any{}
					e = append(e, n.GetIpExpr(ip, dstI)...)
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						e = append(e, n.getExprForProto(aclRule.AllowedProtocol, false)...)
					}
					if len(aclRule.AllowedPorts) > 0 {
						e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
					}

					e = append(e, // Accept the packet
						&expr.Verdict{
							Kind: expr.VerdictAccept, // ACCEPT verdict
						})
					nfRule := &nftables.Rule{
						Table:    filterTable,
						Chain:    &nftables.Chain{Name: aclInputRulesChain},
						Exprs:    e,
						UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
					}
					n.conn.InsertRule(nfRule)
					if err := n.flushACLInsert(nfRule); err != nil {
						logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
					} else {
						rules = append(rules, ruleInfo{
							isIpv4: false,
							nfRule: nfRule,
							table:  defaultIpTable,
							chain:  aclInputRulesChain,
							rule:   ruleSpec,
						})

					}
				}
			} else {
				ruleSpec := []string{"-s", ip.String()}
				if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
					ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
				}
				if len(aclRule.AllowedPorts) > 0 {
					ruleSpec = append(ruleSpec, "--dport",
						strings.Join(aclRule.AllowedPorts, ","))
				}
				ruleSpec = append(ruleSpec, "-j", "ACCEPT")
				ruleSpec = appendNetmakerCommentToRule(ruleSpec)
				n.deleteRule(defaultIpTable, aclInputRulesChain, genRuleKey(ruleSpec...))
				e := []expr.Any{}
				e = append(e, n.GetIpExpr(ip, net.IPNet{})...)
				if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
					e = append(e, n.getExprForProto(aclRule.AllowedProtocol, false)...)
				}
				if len(aclRule.AllowedPorts) > 0 {
					e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
				}

				e = append(e, // Accept the packet
					&expr.Verdict{
						Kind: expr.VerdictAccept, // ACCEPT verdict
					})
				nfRule := &nftables.Rule{
					Table:    filterTable,
					Chain:    &nftables.Chain{Name: aclInputRulesChain},
					Exprs:    e,
					UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
				}
				n.conn.InsertRule(nfRule)
				if err := n.flushACLInsert(nfRule); err != nil {
					logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
				} else {
					rules = append(rules, ruleInfo{
						isIpv4: false,
						nfRule: nfRule,
						table:  defaultIpTable,
						chain:  aclInputRulesChain,
						rule:   ruleSpec,
					})

				}
			}

		}
	}

	if len(rules) > 0 {
		rCfg := rulesCfg{
			rulesMap: map[string][]ruleInfo{
				aclRule.ID: rules,
			},
			extraInfo: aclRule,
		}
		ruleTable[aclRule.ID] = rCfg
	}

}

type nftACLKey struct{ chain, userData string }

// portLookup keeps the ports of an anonymous set, which is lost with its rule.
type portLookup struct {
	*expr.Lookup
	ports []string
}

// trackACLError leaves a failed policy rule change to reconcileACLs. It returns
// errors of other rules, including the interface targets in the ACL chains.
func (n *nftablesManager) trackACLError(chain, userData string, err error) error {
	if err == nil || errors.Is(err, errRuleNotFound) || (chain != aclInputRulesChain && chain != aclFwdRulesChain) ||
		strings.HasPrefix(userData, "-i:") || strings.HasPrefix(userData, "-o:") {
		return err
	}
	if n.dirtyACLs == nil {
		n.dirtyACLs = make(map[nftACLKey]struct{})
	}
	n.dirtyACLs[nftACLKey{chain, userData}] = struct{}{}
	slog.Warn("nftables ACL rule needs reconciliation", "chain", chain, "rule", userData, "error", err)
	return nil
}

func (n *nftablesManager) flushACLInsert(rule *nftables.Rule) error {
	return n.trackACLError(rule.Chain.Name, string(rule.UserData), n.conn.Flush())
}

// aclMatch drops what may differ between equal rules: the names of port sets,
// whose ports are in UserData, and the full host masks that ingress rules omit.
func aclMatch(rule *nftables.Rule) (match []expr.Any) {
	for _, e := range rule.Exprs {
		switch x := e.(type) {
		case *expr.Lookup, portLookup:
			e = nil
		case *expr.Bitwise:
			if slices.Equal(x.Mask, slices.Repeat([]byte{0xff}, int(x.Len))) && slices.Equal(x.Xor, make([]byte, x.Len)) {
				continue
			}
		}
		match = append(match, e)
	}
	return match
}

// heldACLs returns the distinct rules that the local tables hold in a chain.
func (n *nftablesManager) heldACLs(chain string) map[string][]*nftables.Rule {
	held := make(map[string][]*nftables.Rule)
	for _, servers := range []serverrulestable{n.ingRules, n.engressRules, n.aclRules} {
		for _, table := range servers {
			for _, cfg := range table {
				for _, rules := range cfg.rulesMap {
					for _, rule := range rules {
						if nf, ok := rule.nfRule.(*nftables.Rule); ok && rule.chain == chain {
							if key := string(nf.UserData); indexACL(held[key], nf) < 0 {
								held[key] = append(held[key], nf)
							}
						}
					}
				}
			}
		}
	}
	return held
}

func indexACL(rules []*nftables.Rule, rule *nftables.Rule) int {
	return slices.IndexFunc(rules, func(r *nftables.Rule) bool { return reflect.DeepEqual(aclMatch(r), aclMatch(rule)) })
}

// reconcileACLs makes the rules that saw an nftables error match the local tables.
// Policies can share a rule, so it is checked until no table holds it.
func (n *nftablesManager) reconcileACLs() {
	n.mux.Lock()
	defer n.mux.Unlock()
	dirty := make(map[string][]string)
	for key := range n.dirtyACLs {
		dirty[key.chain] = append(dirty[key.chain], key.userData)
	}
	for chain, keys := range dirty {
		live, err := n.conn.GetRules(filterTable, &nftables.Chain{Name: chain})
		if err != nil {
			slog.Warn("failed to read nftables ACL rules", "chain", chain, "error", err)
			continue
		}
		held := n.heldACLs(chain)
		for _, userData := range keys {
			if err := n.reconcileACL(userData, live, held[userData]); err != nil {
				slog.Warn("failed to reconcile nftables ACL rule", "chain", chain, "rule", userData, "error", err)
			} else if len(held[userData]) == 0 {
				delete(n.dirtyACLs, nftACLKey{chain, userData})
			}
		}
	}
}

func (n *nftablesManager) reconcileACL(userData string, live, missing []*nftables.Rule) error {
	for _, rule := range live {
		if string(rule.UserData) != userData {
			continue
		}
		if i := indexACL(missing, rule); i >= 0 {
			missing = slices.Delete(missing, i, i+1)
		} else if err := n.conn.DelRule(rule); err != nil {
			return err
		}
	}
	for _, rule := range missing {
		add := *rule
		for i, e := range rule.Exprs {
			if lookup, ok := e.(portLookup); ok {
				// Its set went with the rule: rebuild the port payload and lookup.
				add.Exprs = slices.Concat(rule.Exprs[:i-1], n.getExprForPort(lookup.ports), rule.Exprs[i+1:])
			}
		}
		n.conn.InsertRule(&add)
	}
	return n.conn.Flush()
}

func (n *nftablesManager) DeleteAclRule(server, aclID string) {
	ruleTable := n.FetchRuleTable(server, aclTable)
	defer n.SaveRules(server, aclTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	rulesCfg, ok := ruleTable[aclID]
	if !ok {
		return
	}
	rules := rulesCfg.rulesMap[aclID]
	for _, rule := range rules {
		n.deleteRule(rule.table, rule.chain, genRuleKey(rule.rule...))
	}
	n.conn.Flush()
	delete(ruleTable, aclID)
}
func (n *nftablesManager) ChangeACLFwdTarget(target string) {
	nm := ncutils.GetInterfaceName()
	v := &expr.Verdict{Kind: expr.VerdictAccept}
	if target == targetDrop {
		v = &expr.Verdict{Kind: expr.VerdictDrop}
	}

	newRuleIn := &nftables.Rule{
		Table: filterTable,
		Chain: &nftables.Chain{Name: aclFwdRulesChain, Table: filterTable},
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(nm),
			},
			&expr.Counter{},
			v,
		},
		UserData: []byte(genRuleKey("-i", nm, "-j", target)),
	}
	newRuleOut := &nftables.Rule{
		Table: filterTable,
		Chain: &nftables.Chain{Name: aclFwdRulesChain, Table: filterTable},
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(nm),
			},
			&expr.Counter{},
			v,
		},
		UserData: []byte(genRuleKey("-o", nm, "-j", target)),
	}
	if n.ruleExists(newRuleIn) && n.ruleExists(newRuleOut) {
		return
	}
	slog.Info("setting acl forward chain target to", "target", target)

	other := targetAccept
	if target == targetAccept {
		other = targetDrop
	}
	_ = n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey("-i", nm, "-j", other))
	_ = n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey("-o", nm, "-j", other))

	n.conn.AddRule(newRuleIn)
	n.conn.AddRule(newRuleOut)
	if err := n.conn.Flush(); err != nil {
		logger.Log(0, "Error Changing ACL TArget: %v\n", err.Error())
	}
}

func (n *nftablesManager) AddAclEgressRules(server string, egressInfo models.EgressInfo) {
	ruleTable := n.FetchRuleTable(server, egressTable)
	defer n.SaveRules(server, egressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	if ruleTable == nil {
		ruleTable = make(ruletable)
	}
	aclRules := egressInfo.EgressFwRules
	rCfg := rulesCfg{
		rulesMap: make(map[string][]ruleInfo),
	}
	for _, aclRule := range aclRules {
		rules := []ruleInfo{}
		if _, ok := ruleTable[aclRule.ID]; !ok {
			ruleTable[aclRule.ID] = rulesCfg{
				rulesMap: make(map[string][]ruleInfo),
			}
		}

		if len(aclRule.IPList) > 0 {
			for _, ip := range aclRule.IPList {

				if len(aclRule.Dst) > 0 {
					for _, dstI := range aclRule.Dst {
						ruleSpec := []string{"-s", ip.String()}
						if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
							ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
						}
						if len(aclRule.AllowedPorts) > 0 {
							ruleSpec = append(ruleSpec, "--dport",
								strings.Join(aclRule.AllowedPorts, ","))
						}
						ruleSpec = append(ruleSpec, "-d", dstI.String())
						ruleSpec = append(ruleSpec, "-j", "ACCEPT")
						ruleSpec = appendNetmakerCommentToRule(ruleSpec)
						n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey(ruleSpec...))
						e := []expr.Any{}
						e = append(e, n.GetIpExpr(ip, dstI)...)
						if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
							e = append(e, n.getExprForProto(aclRule.AllowedProtocol, true)...)
						}
						if len(aclRule.AllowedPorts) > 0 {
							e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
						}

						e = append(e, // Accept the packet
							&expr.Verdict{
								Kind: expr.VerdictAccept, // ACCEPT verdict
							})
						nfRule := &nftables.Rule{
							Table:    filterTable,
							Chain:    &nftables.Chain{Name: aclFwdRulesChain},
							Exprs:    e,
							UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
						}
						n.conn.InsertRule(nfRule)
						if err := n.flushACLInsert(nfRule); err != nil {
							logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
						} else {
							rules = append(rules, ruleInfo{
								isIpv4: true,
								nfRule: nfRule,
								table:  defaultIpTable,
								chain:  aclFwdRulesChain,
								rule:   ruleSpec,
							})

						}
					}
				} else {
					ruleSpec := []string{"-s", ip.String()}
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
					}
					if len(aclRule.AllowedPorts) > 0 {
						ruleSpec = append(ruleSpec, "--dport",
							strings.Join(aclRule.AllowedPorts, ","))
					}
					ruleSpec = append(ruleSpec, "-j", "ACCEPT")
					ruleSpec = appendNetmakerCommentToRule(ruleSpec)
					n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey(ruleSpec...))
					e := []expr.Any{}
					e = append(e, n.GetIpExpr(ip, net.IPNet{})...)
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						e = append(e, n.getExprForProto(aclRule.AllowedProtocol, true)...)
					}
					if len(aclRule.AllowedPorts) > 0 {
						e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
					}

					e = append(e, // Accept the packet
						&expr.Verdict{
							Kind: expr.VerdictAccept, // ACCEPT verdict
						})
					nfRule := &nftables.Rule{
						Table:    filterTable,
						Chain:    &nftables.Chain{Name: aclFwdRulesChain},
						Exprs:    e,
						UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
					}
					n.conn.InsertRule(nfRule)
					if err := n.flushACLInsert(nfRule); err != nil {
						logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
					} else {
						rules = append(rules, ruleInfo{
							isIpv4: true,
							nfRule: nfRule,
							table:  defaultIpTable,
							chain:  aclFwdRulesChain,
							rule:   ruleSpec,
						})

					}
				}

			}

		}

		if len(aclRule.IP6List) > 0 {
			for _, ip := range aclRule.IP6List {

				if len(aclRule.Dst6) > 0 {
					for _, dstI := range aclRule.Dst6 {
						ruleSpec := []string{"-s", ip.String()}
						if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
							ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
						}
						if len(aclRule.AllowedPorts) > 0 {
							ruleSpec = append(ruleSpec, "--dport",
								strings.Join(aclRule.AllowedPorts, ","))
						}
						ruleSpec = append(ruleSpec, "-d", dstI.String())
						ruleSpec = append(ruleSpec, "-j", "ACCEPT")
						ruleSpec = appendNetmakerCommentToRule(ruleSpec)
						n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey(ruleSpec...))
						e := []expr.Any{}
						e = append(e, n.GetIpExpr(ip, dstI)...)
						if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
							e = append(e, n.getExprForProto(aclRule.AllowedProtocol, false)...)
						}
						if len(aclRule.AllowedPorts) > 0 {
							e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
						}
						e = append(e, // Accept the packet
							&expr.Verdict{
								Kind: expr.VerdictAccept, // ACCEPT verdict
							})
						nfRule := &nftables.Rule{
							Table:    filterTable,
							Chain:    &nftables.Chain{Name: aclFwdRulesChain},
							Exprs:    e,
							UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
						}
						n.conn.InsertRule(nfRule)
						if err := n.flushACLInsert(nfRule); err != nil {
							logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
						} else {
							rules = append(rules, ruleInfo{
								isIpv4: false,
								nfRule: nfRule,
								table:  defaultIpTable,
								chain:  aclFwdRulesChain,
								rule:   ruleSpec,
							})

						}
					}
				} else {
					ruleSpec := []string{"-s", ip.String()}
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
					}
					if len(aclRule.AllowedPorts) > 0 {
						ruleSpec = append(ruleSpec, "--dport",
							strings.Join(aclRule.AllowedPorts, ","))
					}
					ruleSpec = append(ruleSpec, "-j", "ACCEPT")
					ruleSpec = appendNetmakerCommentToRule(ruleSpec)
					n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey(ruleSpec...))
					e := []expr.Any{}
					e = append(e, n.GetIpExpr(ip, net.IPNet{})...)
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						e = append(e, n.getExprForProto(aclRule.AllowedProtocol, false)...)
					}
					if len(aclRule.AllowedPorts) > 0 {
						e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
					}
					e = append(e, // Accept the packet
						&expr.Verdict{
							Kind: expr.VerdictAccept, // ACCEPT verdict
						})
					nfRule := &nftables.Rule{
						Table:    filterTable,
						Chain:    &nftables.Chain{Name: aclFwdRulesChain},
						Exprs:    e,
						UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
					}
					n.conn.InsertRule(nfRule)
					if err := n.flushACLInsert(nfRule); err != nil {
						logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
					} else {
						rules = append(rules, ruleInfo{
							isIpv4: false,
							nfRule: nfRule,
							table:  defaultIpTable,
							chain:  aclFwdRulesChain,
							rule:   ruleSpec,
						})

					}
				}
			}
		}
		if len(rules) > 0 {
			rCfg.rulesMap[aclRule.ID] = rules

		} else {
			delete(aclRules, aclRule.ID)
		}
	}
	rCfg.extraInfo = aclRules
	ruleTable[fmt.Sprintf("acl#%s", egressInfo.EgressID)] = rCfg
}

func (n *nftablesManager) UpsertAclEgressRule(server, egressID string, aclRule models.AclRule) {

	ruleTable := n.FetchRuleTable(server, egressTable)
	defer n.SaveRules(server, egressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	rCfg := ruleTable[egressID]
	extraInfo := rCfg.extraInfo.(map[string]models.AclRule)
	rules := []ruleInfo{}
	if len(aclRule.IPList) > 0 {
		for _, ip := range aclRule.IPList {

			if len(aclRule.Dst) > 0 {
				for _, dstI := range aclRule.Dst {
					ruleSpec := []string{"-s", ip.String()}
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
					}
					if len(aclRule.AllowedPorts) > 0 {
						ruleSpec = append(ruleSpec, "--dport",
							strings.Join(aclRule.AllowedPorts, ","))
					}
					ruleSpec = append(ruleSpec, "-d", dstI.String())
					ruleSpec = append(ruleSpec, "-j", "ACCEPT")
					ruleSpec = appendNetmakerCommentToRule(ruleSpec)
					n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey(ruleSpec...))
					e := []expr.Any{}
					e = append(e, n.GetIpExpr(ip, dstI)...)
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						e = append(e, n.getExprForProto(aclRule.AllowedProtocol, true)...)
					}
					if len(aclRule.AllowedPorts) > 0 {
						e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
					}

					e = append(e, // Accept the packet
						&expr.Verdict{
							Kind: expr.VerdictAccept, // ACCEPT verdict
						})
					nfRule := &nftables.Rule{
						Table:    filterTable,
						Chain:    &nftables.Chain{Name: aclFwdRulesChain},
						Exprs:    e,
						UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
					}
					n.conn.InsertRule(nfRule)
					if err := n.conn.Flush(); err != nil {
						logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
					} else {
						rules = append(rules, ruleInfo{
							isIpv4: true,
							nfRule: nfRule,
							table:  defaultIpTable,
							chain:  aclFwdRulesChain,
							rule:   ruleSpec,
						})

					}
				}
			} else {
				ruleSpec := []string{"-s", ip.String()}
				if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
					ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
				}
				if len(aclRule.AllowedPorts) > 0 {
					ruleSpec = append(ruleSpec, "--dport",
						strings.Join(aclRule.AllowedPorts, ","))
				}
				ruleSpec = append(ruleSpec, "-j", "ACCEPT")
				ruleSpec = appendNetmakerCommentToRule(ruleSpec)
				n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey(ruleSpec...))
				e := []expr.Any{}
				e = append(e, n.GetIpExpr(ip, net.IPNet{})...)
				if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
					e = append(e, n.getExprForProto(aclRule.AllowedProtocol, true)...)
				}
				if len(aclRule.AllowedPorts) > 0 {
					e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
				}

				e = append(e, // Accept the packet
					&expr.Verdict{
						Kind: expr.VerdictAccept, // ACCEPT verdict
					})
				nfRule := &nftables.Rule{
					Table:    filterTable,
					Chain:    &nftables.Chain{Name: aclFwdRulesChain},
					Exprs:    e,
					UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
				}
				n.conn.InsertRule(nfRule)
				if err := n.conn.Flush(); err != nil {
					logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
				} else {
					rules = append(rules, ruleInfo{
						isIpv4: true,
						nfRule: nfRule,
						table:  defaultIpTable,
						chain:  aclFwdRulesChain,
						rule:   ruleSpec,
					})

				}
			}

		}

	}

	if len(aclRule.IP6List) > 0 {
		for _, ip := range aclRule.IP6List {

			if len(aclRule.Dst6) > 0 {
				for _, dstI := range aclRule.Dst6 {
					ruleSpec := []string{"-s", ip.String()}
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
					}
					if len(aclRule.AllowedPorts) > 0 {
						ruleSpec = append(ruleSpec, "--dport",
							strings.Join(aclRule.AllowedPorts, ","))
					}
					ruleSpec = append(ruleSpec, "-d", dstI.String())
					ruleSpec = append(ruleSpec, "-j", "ACCEPT")
					ruleSpec = appendNetmakerCommentToRule(ruleSpec)
					n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey(ruleSpec...))
					e := []expr.Any{}
					e = append(e, n.GetIpExpr(ip, dstI)...)
					if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
						e = append(e, n.getExprForProto(aclRule.AllowedProtocol, false)...)
					}
					if len(aclRule.AllowedPorts) > 0 {
						e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
					}

					e = append(e, // Accept the packet
						&expr.Verdict{
							Kind: expr.VerdictAccept, // ACCEPT verdict
						})
					nfRule := &nftables.Rule{
						Table:    filterTable,
						Chain:    &nftables.Chain{Name: aclFwdRulesChain},
						Exprs:    e,
						UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
					}
					n.conn.InsertRule(nfRule)
					if err := n.conn.Flush(); err != nil {
						logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
					} else {
						rules = append(rules, ruleInfo{
							isIpv4: false,
							nfRule: nfRule,
							table:  defaultIpTable,
							chain:  aclFwdRulesChain,
							rule:   ruleSpec,
						})

					}
				}
			} else {
				ruleSpec := []string{"-s", ip.String()}
				if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
					ruleSpec = append(ruleSpec, "-p", aclRule.AllowedProtocol.String())
				}
				if len(aclRule.AllowedPorts) > 0 {
					ruleSpec = append(ruleSpec, "--dport",
						strings.Join(aclRule.AllowedPorts, ","))
				}
				ruleSpec = append(ruleSpec, "-j", "ACCEPT")
				ruleSpec = appendNetmakerCommentToRule(ruleSpec)
				n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey(ruleSpec...))
				e := []expr.Any{}
				e = append(e, n.GetIpExpr(ip, net.IPNet{})...)
				if aclRule.AllowedProtocol.String() != "" && aclRule.AllowedProtocol != schema.ALL {
					e = append(e, n.getExprForProto(aclRule.AllowedProtocol, false)...)
				}
				if len(aclRule.AllowedPorts) > 0 {
					e = append(e, n.getExprForPort(aclRule.AllowedPorts)...)
				}

				e = append(e, // Accept the packet
					&expr.Verdict{
						Kind: expr.VerdictAccept, // ACCEPT verdict
					})
				nfRule := &nftables.Rule{
					Table:    filterTable,
					Chain:    &nftables.Chain{Name: aclFwdRulesChain},
					Exprs:    e,
					UserData: []byte(genRuleKey(ruleSpec...)), // Equivalent to the comment in iptables
				}
				n.conn.InsertRule(nfRule)
				if err := n.conn.Flush(); err != nil {
					logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
				} else {
					rules = append(rules, ruleInfo{
						isIpv4: false,
						nfRule: nfRule,
						table:  defaultIpTable,
						chain:  aclFwdRulesChain,
						rule:   ruleSpec,
					})

				}
			}
		}
	}

	if len(rules) > 0 {
		rCfg.rulesMap[aclRule.ID] = rules
		extraInfo[aclRule.ID] = aclRule
		rCfg.extraInfo = extraInfo
		ruleTable[egressID] = rCfg
	}

}

func (n *nftablesManager) DeleteAclEgressRule(server, egressID, aclID string) {

	ruleTable := n.FetchRuleTable(server, egressTable)
	defer n.SaveRules(server, egressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	rulesCfg, ok := ruleTable[egressID]
	if !ok {
		return
	}
	rules := rulesCfg.rulesMap[aclID]
	for _, rule := range rules {
		n.deleteRule(rule.table, rule.chain, genRuleKey(rule.rule...))
	}
	n.conn.Flush()
	delete(rulesCfg.rulesMap, aclID)
	ruleTable[egressID] = rulesCfg
}
func (n *nftablesManager) DeleteAllAclEgressRules(server, egressID string) {
	ruleTable := n.FetchRuleTable(server, egressTable)
	defer n.SaveRules(server, egressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	rulesCfg, ok := ruleTable[egressID]
	if !ok {
		return
	}
	for _, rules := range rulesCfg.rulesMap {
		for _, rule := range rules {
			n.deleteRule(rule.table, rule.chain, genRuleKey(rule.rule...))
		}
	}

	n.conn.Flush()
	delete(ruleTable, egressID)
}

func (n *nftablesManager) ChangeACLInTarget(target string) {
	// check if rule exists with current target
	v := &expr.Verdict{
		Kind: expr.VerdictAccept,
	}
	if target == targetDrop {
		v = &expr.Verdict{
			Kind: expr.VerdictDrop,
		}
	}

	newRule := &nftables.Rule{
		Table: filterTable,
		Chain: &nftables.Chain{Name: aclInputRulesChain},
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(ncutils.GetInterfaceName()),
			},
			&expr.Counter{},
			v,
		},
		UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-j", target)),
	}
	if n.ruleExists(newRule) {
		return
	}
	slog.Info("setting acl input chain target to", "target", target)
	// delete old target and insert new rule
	oldVerdict := &expr.Verdict{
		Kind: expr.VerdictAccept,
	}
	oldTarget := targetAccept
	if target == targetAccept {
		oldVerdict = &expr.Verdict{
			Kind: expr.VerdictDrop,
		}
		oldTarget = targetDrop
	}
	oldRule := &nftables.Rule{
		Table: filterTable,
		Chain: &nftables.Chain{Name: aclInputRulesChain},
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(ncutils.GetInterfaceName()),
			},
			&expr.Counter{},
			oldVerdict,
		},
		UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-j", oldTarget)),
	}
	rules, err := n.conn.GetRules(newRule.Table, newRule.Chain)
	if err != nil {
		slog.Error("Error fetching rules: %v", err.Error())
	}
	for _, rI := range rules {
		if rulesEqual(rI, oldRule) {
			logger.Log(0, "DELETING OLD TARGET ", oldTarget)
			err = n.conn.DelRule(rI)
			if err != nil {
				logger.Log(0, "failed to delete old target ", err.Error())
			}
			break
		}
	}

	n.conn.AddRule(newRule)
	// Apply the changes
	if err := n.conn.Flush(); err != nil {
		logger.Log(0, "Error Changing ACL TArget: %v\n", err.Error())
	}
}

func (n *nftablesManager) ruleExists(r *nftables.Rule) bool {
	rules, err := n.conn.GetRules(r.Table, r.Chain)
	if err != nil {
		return false
	}
	for _, rule := range rules {
		if rulesEqual(r, rule) {
			return true
		}
	}
	return false
}

// rulesEqual checks if two rules are equivalent
func rulesEqual(rule1, rule2 *nftables.Rule) bool {
	if len(rule1.Exprs) != len(rule2.Exprs) {
		return false
	}
	if string(rule1.UserData) == string(rule2.UserData) {
		return true
	}

	return false
}

func nullTerminatedString(s string) []byte {
	return []byte(s + "\x00")
}
