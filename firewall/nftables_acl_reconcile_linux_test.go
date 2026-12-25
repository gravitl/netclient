package firewall

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// fakeNft stores allow rules and fails the queued faults: G a listing, D a deletion, I an insertion.
type fakeNft struct {
	t      *testing.T
	rules  []netlink.Message
	handle uint64
	faults string
}

func (f *fakeNft) fail(op string) (hit bool) {
	f.faults, hit = strings.CutPrefix(f.faults, op)
	return hit
}

func (f *fakeNft) dial(req []netlink.Message) ([]netlink.Message, error) {
	if len(req) == 0 {
		return nil, io.EOF
	}
	if req[0].Header.Flags&netlink.Dump != 0 {
		if f.fail("G") {
			return nil, unix.EINTR
		}
		return slices.DeleteFunc(slices.Clone(f.rules), func(r netlink.Message) bool { return !bytes.Contains(r.Data, req[0].Data[4:]) }), nil
	}
	rules := slices.Clone(f.rules)
	for i, m := range req {
		switch {
		case m.Header.Type == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWRULE && bytes.Contains(m.Data, []byte("-j:ACCEPT")):
			if f.fail("I") || bytes.Contains(m.Data, []byte("lookup")) &&
				!slices.ContainsFunc(req[:i], func(m netlink.Message) bool { return m.Header.Type == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWSET }) {
				return nil, unix.ENOENT
			}
			f.handle++
			attr, _ := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_RULE_HANDLE, Data: binary.BigEndian.AppendUint64(nil, f.handle)}})
			rules = append(rules, netlink.Message{Header: netlink.Header{Type: m.Header.Type}, Data: append(m.Data, attr...)})
		case m.Header.Type == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_DELRULE:
			if fwMutex.TryLock() {
				fwMutex.Unlock()
				f.t.Error("rule deletion is not serialized with firewall updates")
			}
			if f.fail("D") {
				return nil, unix.EINTR
			}
			rules = slices.DeleteFunc(rules, func(r netlink.Message) bool { return bytes.Contains(m.Data, r.Data[len(r.Data)-12:]) })
		}
	}
	f.rules = rules
	return []netlink.Message{{Header: netlink.Header{Type: netlink.Error}, Data: make([]byte, 4)}}, nil
}

// list names each rule by policy, chain, source and destination, "?" if no policy holds its key.
func (f *fakeNft) list() (list []string) {
	n := fwCrtl.(*nftablesManager)
	for _, chain := range []string{aclInputRulesChain, aclFwdRulesChain} {
		rules, err := n.conn.GetRules(filterTable, &nftables.Chain{Name: chain})
		if err != nil {
			f.t.Fatal(err)
		}
		for _, r := range rules {
			ids, match := "", strings.TrimPrefix(chain, "NETMAKER-ACL")
			for _, e := range r.Exprs {
				if p, ok := e.(*expr.Payload); ok && p.Len >= 4 {
					match += fmt.Sprintf(" %d", p.Offset)
				} else if c, ok := e.(*expr.Cmp); ok && len(c.Data) >= 4 {
					match += "=" + net.IP(c.Data).String()
				}
			}
			for _, tables := range []serverrulestable{n.aclRules, n.ingRules, n.engressRules} {
				for id, cfg := range tables["s"] {
					if slices.ContainsFunc(slices.Concat(slices.Collect(maps.Values(cfg.rulesMap))...), func(held ruleInfo) bool { return genRuleKey(held.rule...) == string(r.UserData) }) {
						ids += id[len(id)-1:]
					}
				}
			}
			for _, id := range cmp.Or(ids, "?") {
				list = append(list, string(id)+match)
			}
		}
	}
	return slices.Sorted(slices.Values(list))
}

// applyACLs runs an update and returns the rules it wants. "a1 b1" allows source 1 to host 9 in policies
// a and b. Policy i is an ingress, e an egress, p has ports and v allows source 9 to IPv6 destinations.
func applyACLs(state string) (want []string) {
	ip := func(s string, n int) net.IPNet { return net.IPNet{IP: net.ParseIP(s), Mask: net.CIDRMask(n, n)} }
	acls := map[string]models.AclRule{}
	for _, p := range strings.Fields(state) {
		r := acls[p[:1]]
		r.ID, r.IPList, r.Dst = p[:1], append(r.IPList, ip("192.0.2."+p[1:], 32)), []net.IPNet{ip("192.0.2.9", 32)}
		match := map[string]string{"e": "-FWD 12=192.0.2.%c 16=192.0.2.9", "v": "-IN 8=2001:db8::9 24=2001:db8::%c"}[r.ID]
		want = append(want, r.ID+fmt.Sprintf(cmp.Or(match, "-IN 12=192.0.2.%c 16=192.0.2.9"), p[1]))
		if r.ID == "p" {
			r.AllowedProtocol, r.AllowedPorts = schema.TCP, []string{"80", "443"}
		} else if r.ID == "v" {
			r.IPList, r.IP6List, r.Dst6 = nil, []net.IPNet{ip("2001:db8::9", 128)}, append(r.Dst6, ip("2001:db8::"+p[1:], 128))
		}
		acls[r.ID] = r
	}
	egress, ingress := acls["e"], models.IngressInfo{IngressID: "i"}
	for _, src := range acls["i"].IPList {
		ingress.Rules = append(ingress.Rules, models.FwRule{SrcIP: src, DstIP: ip("192.0.2.9", 32), Allow: true})
	}
	maps.DeleteFunc(acls, func(id string, _ models.AclRule) bool { return id == "e" || id == "i" })
	if egress.ID == "" {
		DeleteEgressGwRoutes("s")
	} else {
		SetEgressRoutes("s", map[string]models.EgressInfo{"e": {EgressID: "e", EgressFwRules: map[string]models.AclRule{"e": egress}}})
	}
	if ingress.Rules == nil {
		RemoveIngressRoutingRules("s")
	} else {
		ProcessIngressUpdate("s", map[string]models.IngressInfo{"i": ingress})
	}
	ProcessAclRules("s", &models.FwUpdate{AclRules: acls})
	return want
}

func TestReconcileAclErrors(t *testing.T) {
	// The faults hit the change. After the next update (none if "-") only the last state may have rules.
	for _, tc := range []struct{ name, before, change, after, faults string }{
		// Without reconciliation these leave a wrong set of rules.
		{"revoked", "a1", "", "", "DD"},
		{"shared rule deleted after an error", "a1 b1 c1", "c1", "c1", "D"},
		{"deletion before insertion failed", "a1", "a1 a2", "a1 a2", "DD"},
		{"insertion failed", "", "a1 a2", "a1 a2", "I"},
		{"port set insertion failed", "", "p1 p2", "p1 p2", "I"},
		{"ingress insertion failed", "", "i1", "i1", "I"},
		{"egress insertion failed", "e1", "e1 e2", "-", "I"},
		{"deletion and insertion failed", "a1", "a1 a2", "a1 a2", "DDI"},
		{"ingress deletion and insertion failed", "i1", "i1 i2", "i1 i2", "DDI"},
		{"egress deletion and insertion failed", "e1", "e1 e2", "-", "DDI"},
		{"ACL added beside changed ingress", "i1", "a1 i1 i2", "a1 i1 i2", "DD"},
		{"IPv6 destination added", "v1", "v1 v2", "v1 v2", "DD"},
		{"ingress removed", "i1 i2", "", "", "DDD"},
		{"egress removed", "e1", "", "", "DD"},
		{"listing before deletion failed", "i1", "", "", "G"},
		{"listing for reconciliation failed", "i1", "", "", "DGGGGGG"},
		// These guard against losing a rule that another policy still allows.
		{"owner replaced, then reduced", "a1 b1", "b1 c1", "c1", "DD"},
		{"ingress insertion failed beside ACL", "", "a1 i1", "a1", "I"},
		{"ingress removed beside ACL", "a1 i1", "a1", "a1", "D"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeNft{t: t}
			conn, _ := nftables.New(nftables.WithTestDial(f.dial))
			defer func(previous firewallController) { fwCrtl = previous }(fwCrtl)
			fwCrtl = &nftablesManager{conn: conn, aclRules: make(serverrulestable), ingRules: make(serverrulestable), engressRules: make(serverrulestable)}
			applyACLs(tc.before)
			f.faults = tc.faults
			want := applyACLs(tc.change)
			unused := f.faults
			f.faults = ""
			if tc.after != "-" {
				want = applyACLs(tc.after)
			}
			if got := f.list(); !slices.Equal(got, want) || unused != "" {
				t.Fatalf("rules %q, want %q; faults that did not occur %q", got, want, unused)
			}
		})
	}
}
