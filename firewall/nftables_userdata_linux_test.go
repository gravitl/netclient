package firewall

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestUpsertAclRuleUserDataLimit(t *testing.T) {
	var requests []netlink.Message
	conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		requests = append(requests, req...)
		return req, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	n := nftablesManager{conn: conn, aclRules: make(serverrulestable)}
	_, src, _ := net.ParseCIDR("192.0.2.1/32")
	_, dst, _ := net.ParseCIDR("192.0.2.123/32")
	acl := models.AclRule{ID: "web", IPList: []net.IPNet{*src}, Dst: []net.IPNet{*dst}, AllowedProtocol: schema.TCP}
	for port := 1000; port < 1033; port++ {
		acl.AllowedPorts = append(acl.AllowedPorts, strconv.Itoa(port))
	}
	insert := func(ports []string) string {
		t.Helper()
		requests = nil
		acl.AllowedPorts = ports
		n.UpsertAclRule("server", acl)
		rules := n.FetchRuleTable("server", aclTable)[acl.ID].rulesMap[acl.ID]
		if len(rules) != 1 {
			t.Fatalf("got %d saved rules, want 1", len(rules))
		}
		key := string(rules[0].nfRule.(*nftables.Rule).UserData)
		if len(key) == 0 || len(key) > unix.NFT_USERDATA_MAXLEN {
			t.Errorf("%d ports: got %d bytes of user data", len(ports), len(key))
		}
		if key != genRuleKey(rules[0].rule...) {
			t.Error("saved rule does not reproduce the deletion key")
		}
		for _, req := range requests {
			if bytes.Contains(req.Data, []byte(key)) {
				return key
			}
		}
		t.Fatal("missing rule key in netlink request")
		return ""
	}
	ports := acl.AllowedPorts
	for _, short := range [][]string{ports, append(ports, "80")} {
		want := "-s:192.0.2.1/32:-d:192.0.2.123/32:-p:tcp:--dport:" + strings.Join(short, ",") + ":-j:ACCEPT:-m:comment:--comment:NETMAKER"
		if got := insert(short); got != want {
			t.Errorf("key at %d bytes changed to %q", len(want), got)
		}
	}
	long := append(ports, "1033")
	key := insert(long)
	prefix := append(long, "1034", "1035", "1036", "1037", "1038", "1039", "1040", "1041")
	if insert(long) != key || insert(append(prefix, "1042")) == insert(append(prefix, "1043")) {
		t.Error("long rule keys must be stable and distinguish trailing ports")
	}
}
