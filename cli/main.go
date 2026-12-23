// Command certifly is the certifly CLI: SSH access for people, and host setup for servers.
package main

import (
	"os"

	"github.com/onesrvnet/certifly/cli/internal/cmd"
	"github.com/onesrvnet/certifly/cli/internal/connect"
)

func main() {
	if code, ran := connect.Askpass(); ran {
		os.Exit(code)
	}
	os.Exit(cmd.Execute())
}
