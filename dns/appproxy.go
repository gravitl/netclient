package dns

import (
	"net"
	"net/netip"

	internal "github.com/gravitl/netclient/internal/appproxy"
	proxy "github.com/gravitl/proxy/appproxy"
	"github.com/miekg/dns"
)

func answerAppProxy(w dns.ResponseWriter, r *dns.Msg, reply *dns.Msg) bool {
	if r == nil || len(r.Question) == 0 {
		return false
	}
	q := r.Question[0]
	var rec proxy.RecordType
	switch q.Qtype {
	case dns.TypeA:
		rec = proxy.RecordA
	case dns.TypeAAAA:
		rec = proxy.RecordAAAA
	default:
		res, err := internal.Resolve(q.Name, proxy.RecordA)
		if res.Kind == proxy.ResolveMiss && err == nil {
			return false
		}
		reply.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(reply)
		return true
	}
	res, err := internal.Resolve(q.Name, rec)
	switch res.Kind {
	case proxy.ResolveMiss:
		return false
	case proxy.ResolveMatchedFailure:
		reply.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(reply)
		return true
	case proxy.ResolveSynthetic:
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
