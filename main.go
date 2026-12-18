//go:generate goversioninfo -icon=resources/windows/netclient.ico -manifest=resources/windows/netclient.exe.manifest.xml -64=true -o=netclient.syso

/*
Copyright © 2022 Netmaker Team <info@netmaker.io>
*/
package main

import (
	"github.com/gravitl/netclient/cmd"
	"github.com/gravitl/netclient/config"
)

// Product version and optional build metadata (injected via -ldflags for patches).
var (
	version       = "v1.8.0"
	buildRevision = ""
	gitCommit     = ""
	buildDate     = ""
)

func main() {
	config.SetVersion(version)
	config.SetBuildRevision(buildRevision)
	config.SetGitCommit(gitCommit)
	config.SetBuildDate(buildDate)
	cmd.Execute()
}
