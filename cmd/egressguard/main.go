// Command egressguard runs the deny-by-default egress proxy.
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/egressguard/egressguard/internal/admin"
	"github.com/egressguard/egressguard/internal/broker"
	"github.com/egressguard/egressguard/internal/config"
	"github.com/egressguard/egressguard/internal/proxy"
)

func main() {
	cfgPath := flag.String("config", "configs/config.json", "path to the policy document")
	adminAddr := flag.String("admin-addr", "", "override admin listen address (default: config)")
	caFile := flag.String("ca-file", "", "override ca_file (default: config)")
	flag.Parse()

	if len(os.Args) > 1 && os.Args[1] == "vault" {
		runVault(*cfgPath, os.Args[2:])
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("egressguard: config: %v", err)
	}
	if *adminAddr != "" {
		cfg.AdminAddr = *adminAddr
	}
	if *caFile != "" {
		cfg.CAFile = *caFile
	}
	// Insecure escape hatches are env-only (never in the config file). Using one
	// is itself a fail-closed event, so log it loudly.
	if os.Getenv("EGRESS_INSECURE_ALLOW_OPEN_ADMIN") == "true" {
		cfg.InsecureAllowOpenAdmin = true
		log.Printf("egressguard: fail_closed: insecure_allow_open_admin enabled via env (open admin API allowed)")
	}
	if os.Getenv("EGRESS_MTLS_INSECURE_ALLOW_DISABLED") == "true" {
		cfg.MTLS.InsecureAllowDisabled = true
		log.Printf("egressguard: fail_closed: mtls.insecure_allow_disabled enabled via env (disabled mTLS allowed)")
	}
	// Refuse to start on an open admin or disabled mTLS on a non-loopback bind,
	// unless the explicit escape hatch is set (fail-closed at boot).
	if err := cfg.ValidateStartup(); err != nil {
		log.Fatalf("egressguard: %v", err)
	}
	if cfg.UpstreamInsecureSkipVerify {
		log.Printf("egressguard: WARNING upstream_insecure_skip_verify is enabled: upstream certificates are NOT verified")
	}
	if cfg.AllowPrivateNetworks {
		log.Printf("egressguard: WARNING allow_private_networks is enabled: SSRF guard is OFF (tests only)")
	}
	if cfg.MTLS.Required {
		log.Printf("egressguard: mTLS required: sandboxes must present a client certificate signed by the internal CA (CN must match the agent)")
	} else {
		log.Printf("egressguard: WARNING mTLS is disabled: the X-EgressGuard-Agent token is spoofable by code inside the sandbox (set mtls.required=true in production)")
	}
	if cfg.AdminToken == "" {
		host := cfg.AdminAddr
		if h, _, err := net.SplitHostPort(cfg.AdminAddr); err == nil {
			host = h
		}
		if host != "" && !strings.EqualFold(host, "localhost") {
			if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
				log.Printf("egressguard: WARNING admin_token is empty and admin_addr %s is not loopback: the admin API is open (set admin_token in production)", cfg.AdminAddr)
			}
		}
	}

	p, err := proxy.New(cfg, os.Stdout)
	if err != nil {
		log.Fatalf("egressguard: %v", err)
	}
	defer p.Close()
	if cfg.Broker.Enabled {
		key, err := broker.LoadOrCreateKey(cfg.Broker.MasterKeyFile)
		if err != nil {
			log.Fatalf("egressguard: broker key: %v", err)
		}
		vault, err := broker.LoadVault(cfg.Broker.VaultFile)
		if err != nil {
			log.Fatalf("egressguard: broker vault: %v", err)
		}
		b, err := broker.New(cfg.Broker.Bindings, &broker.FileProvider{Vault: vault, Key: key})
		if err != nil {
			log.Fatalf("egressguard: broker: %v", err)
		}
		p.SetBroker(b)
		log.Printf("egressguard: credential brokering enabled (%d bindings)", len(cfg.Broker.Bindings))
	}

	// apply is the only path that swaps the policy: it is called with a
	// document that already passed Validate.
	apply := func(next *config.Config) error {
		p.SetPolicy(&next.Policy)
		p.log.SetDetection(next.Detect)
		p.Metrics().PolicyReqs.Add(1)
		log.Printf("egressguard: policy applied (%d agents)", len(next.Policy.Agents))
		return nil
	}
	reload := func() error {
		next, err := config.Load(*cfgPath)
		if err != nil {
			p.Metrics().PolicyStale.Add(1)
			log.Printf("egressguard: reload rejected, keeping previous policy: %v", err)
			return err
		}
		return apply(next)
	}

	rl, err := config.NewReloader(*cfgPath, apply, func(err error) {
		p.Metrics().PolicyStale.Add(1)
		log.Printf("egressguard: reload rejected, keeping previous policy: %v", err)
	})
	if err != nil {
		log.Fatalf("egressguard: reloader: %v", err)
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	rl.SetSignals(hup)
	rl.Start()
	defer rl.Stop()

	proxySrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	adminSrv := &http.Server{
		Addr: cfg.AdminAddr,
		Handler: admin.Handler(p, reload, admin.Options{
			AllowedHosts:   adminHosts(cfg.AdminAddr),
			AllowedOrigins: adminOrigins(cfg.AdminAddr),
			Token:          cfg.AdminToken,
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("egressguard: proxy listening on %s, admin on %s, CA at %s", cfg.ListenAddr, cfg.AdminAddr, cfg.CAFile)
		if err := proxySrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("egressguard: proxy: %v", err)
		}
	}()
	go func() {
		if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("egressguard: admin: %v", err)
		}
	}()

	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	<-interrupt

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = proxySrv.Shutdown(ctx)
	_ = adminSrv.Shutdown(ctx)
}

// adminHosts returns the Host header values the admin API accepts. Anything
// else (the DNS-rebinding case) is refused with 400.
func adminHosts(addr string) []string {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	out := []string{"localhost", "127.0.0.1", "::1"}
	if host != "" {
		out = append(out, host)
	}
	return out
}

// adminOrigins returns the browser origins allowed to call the admin API.
func adminOrigins(addr string) []string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return nil
	}
	return []string{
		fmt.Sprintf("http://localhost:%s", port),
		fmt.Sprintf("http://127.0.0.1:%s", port),
		fmt.Sprintf("http://[::1]:%s", port),
	}
}

// runVault implements "egressguard vault set|list".
func runVault(cfgPath string, args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: egressguard vault set|list [-config PATH] [-id ID] [-value-file F] (secret on stdin)")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("vault "+args[0], flag.ExitOnError)
	cfgFlag := fs.String("config", cfgPath, "config path")
	id := fs.String("id", "", "secret id")
	valueFile := fs.String("value-file", "", "file containing the secret (otherwise read stdin)")
	_ = fs.Parse(args[1:])

	cfg, err := config.Load(*cfgFlag)
	if err != nil {
		log.Fatalf("vault: config: %v", err)
	}
	if !cfg.Broker.Enabled || cfg.Broker.MasterKeyFile == "" || cfg.Broker.VaultFile == "" {
		log.Fatalf("vault: broker.enabled, master_key_file and vault_file must be set in %s", *cfgFlag)
	}
	key, err := broker.LoadOrCreateKey(cfg.Broker.MasterKeyFile)
	if err != nil {
		log.Fatalf("vault: key: %v", err)
	}
	vault, err := broker.LoadVault(cfg.Broker.VaultFile)
	if err != nil {
		log.Fatalf("vault: %v", err)
	}

	switch args[0] {
	case "list":
		for _, s := range vault.IDs() {
			fmt.Println(s)
		}
	case "set":
		if *id == "" {
			log.Fatal("vault set: -id is required")
		}
		// The secret never comes from argv: a flag value would be visible in
		// /proc/<pid>/cmdline and in the shell history.
		var secret string
		if *valueFile != "" {
			raw, err := os.ReadFile(*valueFile)
			if err != nil {
				log.Fatalf("vault set: %v", err)
			}
			secret = strings.TrimRight(string(raw), "\r\n")
		} else {
			secret = readSecretStdin()
		}
		if secret == "" {
			log.Fatal("vault set: empty secret")
		}
		if err := vault.Put(key, *id, secret); err != nil {
			log.Fatalf("vault set: %v", err)
		}
		if err := vault.Save(cfg.Broker.VaultFile); err != nil {
			log.Fatalf("vault set: %v", err)
		}
		fmt.Printf("stored %s\n", *id)
	case "rekey":
		// New master key on stdin (base64 of 32 bytes), never in argv.
		newKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(readSecretStdin()))
		if err != nil || len(newKey) != 32 {
			log.Fatal("vault rekey: new master key must be base64 of 32 bytes on stdin")
		}
		oldKey, err := broker.LoadOrCreateKey(cfg.Broker.MasterKeyFile)
		if err != nil {
			log.Fatalf("vault rekey: %v", err)
		}
		vault, err := broker.LoadVault(cfg.Broker.VaultFile)
		if err != nil {
			log.Fatalf("vault rekey: %v", err)
		}
		if err := vault.Rekey(oldKey, newKey); err != nil {
			log.Fatalf("vault rekey: %v", err)
		}
		// Back up the current key and vault first, and restore them if a write
		// fails, so a crash can never leave a half-rekeyed (unreadable) vault.
		if err := broker.Backup(cfg.Broker.MasterKeyFile); err != nil {
			log.Fatalf("vault rekey: backup key: %v", err)
		}
		if err := broker.Backup(cfg.Broker.VaultFile); err != nil {
			log.Fatalf("vault rekey: backup vault: %v", err)
		}
		if err := broker.WriteKey(cfg.Broker.MasterKeyFile, newKey); err != nil {
			_ = broker.Restore(cfg.Broker.MasterKeyFile)
			_ = broker.Restore(cfg.Broker.VaultFile)
			log.Fatalf("vault rekey: %v (restored from .bak)", err)
		}
		if err := vault.Save(cfg.Broker.VaultFile); err != nil {
			_ = broker.Restore(cfg.Broker.MasterKeyFile)
			_ = broker.Restore(cfg.Broker.VaultFile)
			log.Fatalf("vault rekey: %v (restored from .bak)", err)
		}
		fmt.Println("rekeyed")
	default:
		log.Fatalf("vault: unknown command %q", args[0])
	}
}

// readSecretStdin reads the secret from a pipe. Reading a terminal is refused
// so a secret is never echoed and never lands in the process' argv.
func readSecretStdin() string {
	st, err := os.Stdin.Stat()
	if err == nil && st.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprintln(os.Stderr, "vault set: refusing to read from a terminal; pipe the secret or use -value-file")
		os.Exit(2)
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		log.Fatalf("vault set: %v", err)
	}
	return strings.TrimRight(string(raw), "\r\n")
}