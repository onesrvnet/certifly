// certifly-gateway is the SSH gateway of certifly. It runs on a server that people can reach and
// that can reach the hosts, next to certifly or somewhere else.
package main

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/onesrvnet/certifly/cli/internal/gateway"
)

// version is set at build time with -ldflags.
var version = "dev"

func main() {
	if err := root().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "certifly-gateway:", err)
		os.Exit(1)
	}
}

func root() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "certifly-gateway",
		Short:         "SSH gateway for certifly",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
	}
	cmd.AddCommand(runCmd(), installCmd())
	return cmd
}

func runCmd() *cobra.Command {
	cfg := gateway.Config{Version: version}
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the gateway",
		Long: "Runs the gateway. The first start needs the address of certifly and a setup token, which certifly shows when you add a gateway.\n\n" +
			"Every setting can also come from the environment: CERTIFLY_SERVER, CERTIFLY_SETUP_TOKEN, CERTIFLY_GATEWAY_LISTEN, CERTIFLY_GATEWAY_STATE.",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			cfg.Token = os.Getenv("CERTIFLY_SETUP_TOKEN")
			cfg.Log = slog.New(slog.NewTextHandler(os.Stderr, nil))
			if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
				return err
			}
			g, err := gateway.Setup(ctx, cfg)
			if err != nil {
				return err
			}
			listener, err := net.Listen("tcp", cfg.Listen)
			if err != nil {
				return err
			}
			cfg.Log.Info("the gateway is ready", "listen", listener.Addr().String(), "host_key", g.HostKeyFingerprint(), "version", version)
			return g.Serve(ctx, listener)
		},
	}
	// systemd names the state directory itself.
	stateDir := cmp.Or(os.Getenv("CERTIFLY_GATEWAY_STATE"), os.Getenv("STATE_DIRECTORY"), "/var/lib/certifly-gateway")
	cmd.Flags().StringVar(&cfg.Server, "server", os.Getenv("CERTIFLY_SERVER"), "address of certifly")
	cmd.Flags().StringVar(&cfg.Listen, "listen", cmp.Or(os.Getenv("CERTIFLY_GATEWAY_LISTEN"), ":2222"), "address and port for SSH")
	cmd.Flags().StringVar(&cfg.StateDir, "state", stateDir, "directory for the gateway's keys")
	cmd.Flags().BoolVar(&cfg.AllowHTTP, "insecure-http", false, "allow plain http to certifly (everything travels unprotected)")
	return cmd
}

func installCmd() *cobra.Command {
	var server, listen string
	cmd := &cobra.Command{
		Use:   "install <setup token>",
		Short: "Install the gateway as a systemd service and start it (run as root)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return gateway.Install(server, args[0], listen, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "address of certifly")
	cmd.Flags().StringVar(&listen, "listen", "", "address and port for SSH (default \":2222\")")
	_ = cmd.MarkFlagRequired("server")
	return cmd
}
