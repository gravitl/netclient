package appproxy

import (
	"net"
	"sort"
	"strings"

	"github.com/gravitl/netclient/config"
)

// MatchDomains returns OS split-DNS suffixes for consuming App Proxy assignments.
// Wildcard patterns such as "*.example.com" become "example.com" because OS
// match domains are suffix-based. A later Resolve miss still falls through.
func MatchDomains() []string {
	nodes := config.GetNodes()
	seen := make(map[string]struct{})
	var domains []string
	for _, a := range Assignments() {
		node, ok := nodes[a.Network]
		if !ok || !node.Connected || !assignmentConsumes(a, node) {
			continue
		}
		for _, pattern := range a.Domains {
			domain := osMatchDomain(pattern)
			if domain == "" {
				continue
			}
			if _, ok := seen[domain]; ok {
				continue
			}
			seen[domain] = struct{}{}
			domains = append(domains, domain)
		}
	}
	return collapseMatchDomains(domains)
}

func osMatchDomain(pattern string) string {
	domain := strings.ToLower(strings.TrimSpace(pattern))
	domain = strings.TrimSuffix(domain, ".")
	domain = strings.TrimPrefix(domain, "*.")
	if domain == "" || strings.Contains(domain, "..") || strings.HasPrefix(domain, ".") {
		return ""
	}
	if strings.ContainsAny(domain, `/\`) {
		return ""
	}
	if net.ParseIP(domain) != nil {
		return ""
	}
	return domain
}

func collapseMatchDomains(domains []string) []string {
	if len(domains) == 0 {
		return nil
	}
	sort.Strings(domains)
	out := make([]string, 0, len(domains))
	for _, domain := range domains {
		covered := false
		for _, other := range domains {
			if other != domain && strings.HasSuffix(domain, "."+other) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, domain)
		}
	}
	return out
}
