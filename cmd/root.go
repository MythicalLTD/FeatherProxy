// Package cmd is the featherproxy command line.
package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/apex/log"
	"github.com/apex/log/handlers/cli"
	"github.com/spf13/cobra"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/mythicalltd/featherproxy/config"
	"github.com/mythicalltd/featherproxy/daemon"
	"github.com/mythicalltd/featherproxy/dns"
	"github.com/mythicalltd/featherproxy/dockernet"
	"github.com/mythicalltd/featherproxy/firewall"
	"github.com/mythicalltd/featherproxy/proxy"
	"github.com/mythicalltd/featherproxy/router"
	"github.com/mythicalltd/featherproxy/system"
	"github.com/mythicalltd/featherproxy/wg"
)

var (
	configPath = config.DefaultLocation
	debug      bool
)

var rootCommand = &cobra.Command{
	Use:   "featherproxy",
	Short: "Private networks and internal proxying between FeatherWings nodes.",
	RunE:  runDaemon,
}

var versionCommand = &cobra.Command{
	Use:   "version",
	Short: "Prints the version and exits.",
	Run: func(*cobra.Command, []string) {
		fmt.Printf("featherproxy v%s\nCopyright © %d MythicalSystems\n", system.Version, time.Now().Year())
	},
}

var keyCommand = &cobra.Command{
	Use:   "key",
	Short: "Prints this node's WireGuard public key (generates the key if needed).",
	RunE: func(*cobra.Command, []string) error {
		c, err := config.Load(configPath)
		if err != nil {
			return err
		}
		fmt.Println(c.PublicKey())
		return nil
	},
}

var genkeyCommand = &cobra.Command{
	Use:   "genkey",
	Short: "Prints a new WireGuard private key and its public key.",
	RunE: func(*cobra.Command, []string) error {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return err
		}
		fmt.Printf("private_key: %s\npublic_key:  %s\n", k, k.PublicKey())
		return nil
	},
}

var checkCommand = &cobra.Command{
	Use:   "check",
	Short: "Validates the configuration file.",
	RunE: func(*cobra.Command, []string) error {
		b, err := os.ReadFile(configPath)
		if err != nil {
			return err
		}
		if _, err := config.Parse(b); err != nil {
			return err
		}
		fmt.Println("configuration ok")
		return nil
	},
}

func init() {
	rootCommand.PersistentFlags().StringVar(&configPath, "config", config.DefaultLocation, "set the location for the configuration file")
	rootCommand.PersistentFlags().BoolVar(&debug, "debug", false, "pass in order to run in debug mode")
	rootCommand.AddCommand(versionCommand, keyCommand, genkeyCommand, checkCommand)
}

// Execute runs the command line.
func Execute() {
	if err := rootCommand.Execute(); err != nil {
		os.Exit(1)
	}
}

func runDaemon(*cobra.Command, []string) error {
	log.SetHandler(cli.Default)
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("load %s: %w", configPath, err)
	}
	if debug || cfg.Debug {
		log.SetLevel(log.DebugLevel)
	}
	log.WithFields(log.Fields{"version": system.Version, "node": cfg.NodeID}).Info("starting featherproxy")
	if err := os.MkdirAll(cfg.System.DataDirectory, 0o700); err != nil {
		return err
	}
	_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644)

	tunnel, err := wg.New(cfg.WireGuard.Interface, cfg.WireGuard.Mode, cfg.WireGuard.MTU)
	if err != nil {
		return fmt.Errorf("wireguard: %w", err)
	}
	defer tunnel.Close()
	log.WithFields(log.Fields{"interface": tunnel.Name(), "mode": tunnel.Mode(), "public_key": cfg.PublicKey()}).Info("wireguard interface ready")

	fw, err := firewall.NewManager()
	if err != nil {
		return fmt.Errorf("iptables: %w", err)
	}
	defer fw.Close()

	docker, err := dockernet.New(cfg.Docker.Socket, dockernet.Options{
		NetworkPrefix: cfg.Docker.NetworkPrefix,
		BridgePrefix:  cfg.Docker.BridgePrefix,
		MTU:           cfg.Docker.MTU,
	})
	if err != nil {
		return fmt.Errorf("docker: %w", err)
	}

	resolver := dns.New(cfg.DNS.Domain, cfg.DNS.TTL, cfg.DNS.Port, cfg.DNS.Upstreams)
	defer resolver.Close()
	proxies := proxy.NewManager(resolver)
	defer proxies.Close()

	d := daemon.New(daemon.Options{
		NodeID:     cfg.NodeID,
		PrivateKey: cfg.WireGuard.PrivateKey,
		PublicKey:  cfg.PublicKey(),
		ListenPort: cfg.WireGuard.ListenPort,
		StatePath:  cfg.StatePath(),
		DNSEnabled: cfg.DNS.Enabled,
		DNSDomain:  cfg.DNS.Domain,
	}, tunnel, fw, docker, resolver, proxies)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := d.LoadState(ctx); err != nil {
		log.WithField("error", err).Warn("saved topology did not apply cleanly; will retry")
	}
	go d.Run(ctx, 30*time.Second)
	go docker.Watch(ctx, d.Kick)
	if cfg.Panel.URL != "" {
		go d.PollPanel(ctx, cfg.Panel.URL, cfg.Panel.Token, time.Duration(cfg.Panel.PollInterval)*time.Second)
	}

	engine := router.New(d, router.Options{
		Token:             cfg.API.Token,
		JWTSecret:         cfg.API.JWTSecret,
		MetricsPublic:     cfg.API.MetricsPublic,
		DockerNetworkName: docker.NetworkName,
	})
	srv := &http.Server{
		Addr:              net.JoinHostPort(cfg.API.Host, strconv.Itoa(cfg.API.Port)),
		Handler:           engine,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	errCh := make(chan error, 1)
	go func() {
		log.WithField("addr", srv.Addr).Info("api listening")
		var err error
		if cfg.API.SSL.Enabled {
			err = srv.ListenAndServeTLS(cfg.API.SSL.CertFile, cfg.API.SSL.KeyFile)
		} else {
			err = srv.ListenAndServe()
		}
		if !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	select {
	case <-ctx.Done():
	case err := <-errCh:
		return fmt.Errorf("api: %w", err)
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	// Docker networks are left in place so game servers keep talking to
	// local members while the agent restarts.
	return nil
}
