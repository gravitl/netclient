package dns

import (
	"net"
	"net/netip"
	"slices"
	"sync"

	internal "github.com/gravitl/netclient/internal/appproxy"
	proxy "github.com/gravitl/proxy/appproxy"
	"github.com/miekg/dns"
	"golang.org/x/exp/slog"
)

var (
	appProxyMatchMu      sync.Mutex
	appliedAppProxyMatch []string
)

func noteAppliedAppProxyMatchDomains(domains []string) {
	appProxyMatchMu.Lock()
	appliedAppProxyMatch = append([]string(nil), domains...)
	appProxyMatchMu.Unlock()
}

// SyncAppProxyMatchDomains reapplies OS DNS when consuming App Proxy match
// domains change. Split DNS otherwise never sends those names to this listener.
func SyncAppProxyMatchDomains() {
	next := internal.MatchDomains()
	appProxyMatchMu.Lock()
	same := slices.Equal(next, appliedAppProxyMatch)
	appProxyMatchMu.Unlock()
	if same {
		return
	}
	// Daemon startup reconciles App Proxy before the DNS listener starts.
	// Start() will Configure with the current match domains.
	if GetDNSServerInstance().ListenerAddr() == "" {
		return
	}
	ScheduleReconfigure()
}

func answerAppProxy(w dns.ResponseWriter, r *dns.Msg, reply *dns.Msg) bool {
	if r == nil || len(r.Question) == 0 {
		return false
	}
	q := r.Question[0]
	slog.Debug("appproxy dns query", "name", q.Name, "qtype", q.Qtype)
	var rec proxy.RecordType
	switch q.Qtype {
	case dns.TypeA:
		rec = proxy.RecordA
	case dns.TypeAAAA:
		rec = proxy.RecordAAAA
	default:
		res, err := internal.Resolve(q.Name, proxy.RecordA)
		slog.Debug("appproxy dns non-A/AAAA", "name", q.Name, "kind", res.Kind, "error", err)
		if res.Kind == proxy.ResolveMiss && err == nil {
			return false
		}
		reply.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(reply)
		return true
	}
	res, err := internal.Resolve(q.Name, rec)
	slog.Debug("appproxy dns resolve", "name", q.Name, "kind", res.Kind, "addr", res.Addr, "reason", res.Reason, "error", err)
	switch res.Kind {
	case proxy.ResolveMiss:
		return false
	case proxy.ResolveMatchedFailure:
		slog.Debug("appproxy dns matched failure", "name", q.Name, "reason", res.Reason)
		reply.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(reply)
		return true
	case proxy.ResolveSynthetic:
		slog.Debug("appproxy dns synthetic answer", "name", q.Name, "addr", res.Addr)
		ttl := uint32(res.TTL.Seconds())
		if ttl == 0 {
			ttl = 60
		}
		if rec == proxy.RecordA && res.Addr.Is4() {
			reply.Answer = append(reply.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   net.IP(res.Addr.AsSlice()),
			})
		} else if rec == proxy.RecordAAAA && res.Addr.Is6() {
			reply.Answer = append(reply.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: net.IP(res.Addr.AsSlice()),
			})
		}
		_ = w.WriteMsg(reply)
		return true
	default:
		if err != nil {
			reply.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(reply)
			return true
		}
		return false
	}
}

func isSyntheticAddr(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return proxy.SuggestedIPv4Prefix.Contains(a.Unmap())
}
