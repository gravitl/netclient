package firewall

import (
	"reflect"

	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
)

// ApplyDesktopACLDefaults enforces default-deny inbound (and forward) on the
// mesh iface for Desktop builds. Server ACL / egress / ingress rules are not
// applied on the device — policy is enforced server-side. Outbound stays open.
func ApplyDesktopACLDefaults() {
	fwMutex.Lock()
	defer fwMutex.Unlock()
	if fwCrtl == nil {
		return
	}
	fwCrtl.ChangeACLInTarget(targetDrop)
	fwCrtl.ChangeACLFwdTarget(targetDrop)
	logger.Log(0, "desktop ACL: default deny inbound/forward (server FW rules skipped)")
}

func ProcessAclRules(server string, fwUpdate *models.FwUpdate) {
	fwMutex.Lock()
	defer fwMutex.Unlock()
	if fwCrtl == nil {
		return
	}
	if nft, ok := fwCrtl.(interface{ reconcileACLs() }); ok {
		defer nft.reconcileACLs()
	}
	if fwUpdate.AllowAll {
		fwCrtl.ChangeACLInTarget(targetAccept)
		fwCrtl.ChangeACLFwdTarget(targetAccept)
	} else {
		fwCrtl.ChangeACLInTarget(targetDrop)
		fwCrtl.ChangeACLFwdTarget(targetDrop)
	}

	aclRules := fwUpdate.AclRules
	ruleTable := fwCrtl.FetchRuleTable(server, aclTable)
	if len(ruleTable) == 0 && len(aclRules) > 0 {
		fwCrtl.AddAclRules(server, aclRules)
		return
	}
	// add new acl rules
	for _, aclRule := range aclRules {
		if _, ok := ruleTable[aclRule.ID]; !ok {
			fwCrtl.UpsertAclRule(server, aclRule)
		} else {
			// check if there is a update
			ruleCfg := ruleTable[aclRule.ID]
			var localAclRule models.AclRule
			if ruleCfg.extraInfo != nil {
				localAclRule = ruleCfg.extraInfo.(models.AclRule)
			}
			if (len(localAclRule.IPList) != len(aclRule.IPList)) ||
				(!reflect.DeepEqual(localAclRule.IPList, aclRule.IPList)) ||
				(len(localAclRule.IP6List) != len(aclRule.IP6List)) ||
				(!reflect.DeepEqual(localAclRule.IP6List, aclRule.IP6List)) ||
				(len(localAclRule.Dst) != len(aclRule.Dst)) ||
				(!reflect.DeepEqual(localAclRule.Dst, aclRule.Dst)) ||
				(len(localAclRule.Dst6) != len(aclRule.Dst6)) ||
				(!reflect.DeepEqual(localAclRule.Dst6, aclRule.Dst6)) ||
				(len(localAclRule.AllowedPorts) != len(aclRule.AllowedPorts)) ||
				(!reflect.DeepEqual(localAclRule.AllowedPorts, aclRule.AllowedPorts)) ||
				(aclRule.AllowedProtocol != localAclRule.AllowedProtocol) ||
				(localAclRule.Direction != aclRule.Direction) {
				fwCrtl.DeleteAclRule(server, aclRule.ID)
				fwCrtl.UpsertAclRule(server, aclRule)
			}
		}
	}
	// check if any rules needs to be deleted
	for aclID := range ruleTable {
		if _, ok := aclRules[aclID]; !ok {
			fwCrtl.DeleteAclRule(server, aclID)
		}
	}
}
