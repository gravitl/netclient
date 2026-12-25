package firewall

import (
	"bytes"
	"net"
	"strconv"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// TestUpsertAclRuleKeepsEveryIPv6Destination checks that an ACL with several
// IPv6 destinations keeps a rule for each of them.
func TestUpsertAclRuleKeepsEveryIPv6Destination(t *testing.T) {
	kernel, manager := newIPv6DstTestManager(t)
	acl := ipv6DstTestAcl(t, "acl")
	acl.Dst6 = append(acl.Dst6, cidr(t, "2001:db8::3/128"))
	manager.UpsertAclRule("server", acl)
	if len(kernel.rules) != 2 {
		t.Fatalf("%s holds %d rules after UpsertAclRule with two destinations, want 2: %q", aclInputRulesChain, len(kernel.rules), kernel.log)
	}
}

// TestUpsertAclRuleKeepsRuleOfAnotherIPv6Acl adds ACLs with one IPv6 match, acl-a in the
// first update, and removes the later ones again: every ACL left must keep its rule.
func TestUpsertAclRuleKeepsRuleOfAnotherIPv6Acl(t *testing.T) {
	kernel, manager := newIPv6DstTestManager(t)
	update := func(ids ...string) {
		acls := make(map[string]models.AclRule)
		for _, id := range ids {
			acls[id] = ipv6DstTestAcl(t, id, "22")
		}
		ProcessAclRules("server", &models.FwUpdate{AclRules: acls})
		for _, id := range ids {
			rules := manager.aclRules["server"][id].rulesMap[id]
			if len(rules) != 1 || !kernel.has(genRuleKey(rules[0].rule...)) {
				t.Fatalf("%s has no rule of %s after an update with %v: %q", aclInputRulesChain, id, ids, kernel.log)
			}
		}
	}
	update("acl-a")
	update("acl-a", "acl-b")
	update("acl-a", "acl-b", "acl-c")
	update("acl-a", "acl-b")
	update("acl-a")
}

// TestUpsertAclRuleIPv6DestinationKeyFitsUserData: with 33 four digit ports the key is 238
// bytes without the destination. Telling two of them apart has to fit the kernel's 256 bytes.
func TestUpsertAclRuleIPv6DestinationKeyFitsUserData(t *testing.T) {
	kernel, manager := newIPv6DstTestManager(t)
	ports := make([]string, 0, 33)
	for port := 1001; port <= 1033; port++ {
		ports = append(ports, strconv.Itoa(port))
	}
	acl := ipv6DstTestAcl(t, "acl", ports...)
	acl.Dst6 = append(acl.Dst6, cidr(t, "2001:db8::3/128"))
	manager.UpsertAclRule("server", acl)
	rules := manager.aclRules["server"]["acl"].rulesMap["acl"]
	if len(rules) != 2 || len(kernel.rules) != 2 || !kernel.has(genRuleKey(rules[0].rule...)) || !kernel.has(genRuleKey(rules[1].rule...)) ||
		genRuleKey(rules[0].rule...) == genRuleKey(rules[1].rule...) {
		t.Fatalf("%s does not hold two rules with their own keys for 33 ports and two destinations: %q", aclInputRulesChain, kernel.log)
	}
}

func cidr(t *testing.T, s string) net.IPNet {
	t.Helper()
	_, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return *ipNet
}

func ipv6DstTestAcl(t *testing.T, id string, ports ...string) models.AclRule {
	return models.AclRule{ID: id, IP6List: []net.IPNet{cidr(t, "2001:db8::2/128")}, Dst6: []net.IPNet{cidr(t, "2001:db8::1/128")},
		AllowedProtocol: schema.TCP, AllowedPorts: ports, Allowed: true}
}

func newIPv6DstTestManager(t *testing.T) (*ipv6DstTestKernel, *nftablesManager) {
	kernel := &ipv6DstTestKernel{rules: make(map[uint64]netlink.Message)}
	conn, err := nftables.New(nftables.WithTestDial(kernel.dial))
	if err != nil {
		t.Fatal(err)
	}
	manager := &nftablesManager{conn: conn, ingRules: make(serverrulestable), engressRules: make(serverrulestable), aclRules: make(serverrulestable)}
	previous := fwCrtl
	fwCrtl = manager
	t.Cleanup(func() { fwCrtl = previous })
	return kernel, manager
}

// ipv6DstTestKernel keeps, dumps and deletes rules like the kernel and logs their UserData.
type ipv6DstTestKernel struct {
	rules  map[uint64]netlink.Message
	handle uint64
	log    []string
}

func (k *ipv6DstTestKernel) dial(req []netlink.Message) ([]netlink.Message, error) {
	if len(req) == 1 && req[0].Header.Flags&netlink.Dump != 0 {
		var rules []netlink.Message
		for _, m := range k.rules {
			if bytes.Equal(ipv6DstTestAttr(m, unix.NFTA_RULE_CHAIN), ipv6DstTestAttr(req[0], unix.NFTA_RULE_CHAIN)) {
				rules = append(rules, m)
			}
		}
		return rules, nil
	}
	for _, m := range req {
		userData := string(ipv6DstTestAttr(m, unix.NFTA_RULE_USERDATA))
		switch m.Header.Type {
		case netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWRULE):
			if len(userData) > 256 {
				return nil, unix.ERANGE
			}
			k.handle++
			handle, _ := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_RULE_HANDLE, Data: binaryutil.BigEndian.PutUint64(k.handle)}})
			k.rules[k.handle] = netlink.Message{Header: m.Header, Data: append(append([]byte{}, m.Data...), handle...)}
			k.log = append(k.log, "NEW "+userData)
		case netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELRULE):
			handle := binaryutil.BigEndian.Uint64(ipv6DstTestAttr(m, unix.NFTA_RULE_HANDLE))
			k.log = append(k.log, "DEL "+string(ipv6DstTestAttr(k.rules[handle], unix.NFTA_RULE_USERDATA)))
			delete(k.rules, handle)
		}
	}
	return ipv6DstTestDial(req)
}

func (k *ipv6DstTestKernel) has(key string) bool {
	for _, m := range k.rules {
		if string(ipv6DstTestAttr(m, unix.NFTA_RULE_USERDATA)) == key {
			return true
		}
	}
	return false
}

func ipv6DstTestAttr(m netlink.Message, typ uint16) []byte {
	attrs, err := netlink.UnmarshalAttributes(m.Data[min(len(m.Data), 4):])
	if err != nil {
		return nil
	}
	for _, a := range attrs {
		if a.Type == typ {
			return a.Data
		}
	}
	return nil
}

// ipv6DstTestDial answers a rule batch the way the kernel does: a rule create that
// asks for an echo (newer google/nftables sets NLM_F_ECHO) gets its message back
// with a rule handle, then the first message of the batch is acknowledged. A
// receive with nothing pending gets a bare acknowledgement, which is what older
// library versions read once per message.
func ipv6DstTestDial(req []netlink.Message) ([]netlink.Message, error) {
	if len(req) == 1 && req[0].Header.Flags&netlink.Dump != 0 {
		return nil, nil
	}
	var replies []netlink.Message
	for _, m := range req {
		if m.Header.Flags&netlink.Echo == 0 {
			continue
		}
		handle, _ := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_RULE_HANDLE, Data: binaryutil.BigEndian.PutUint64(uint64(m.Header.Sequence))}})
		replies = append(replies, netlink.Message{
			Header: netlink.Header{Type: m.Header.Type, Sequence: m.Header.Sequence},
			Data:   append(append([]byte{}, m.Data[:4]...), handle...),
		})
	}
	ack := netlink.Message{Header: netlink.Header{Type: netlink.Error}, Data: []byte{0, 0, 0, 0}}
	if len(req) > 1 {
		ack.Header.Sequence = req[1].Header.Sequence
	}
	return append(replies, ack), nil
}
