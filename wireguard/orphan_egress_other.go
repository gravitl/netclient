//go:build !windows

package wireguard

// removeOrphanEgressRoutes is a no-op off Windows. Linux ApplyAddrs already
// deletes non-IGW routes on the netmaker iface; Darwin/FreeBSD follow the
// cache-backed RemoveRoutes path.
func removeOrphanEgressRoutes() {}
