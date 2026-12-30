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
	// Subcommands are routed BEFORE flag.Parse: the global flag package
	// would otherwise swallow "vault"/"validate" as the first positional
	// argument and run the proxy. Positional args stop flag parsing, so
	// "-config" after the subcommand is handled by the subcommand itself.
	// Flags before the subcommand ("egressguard -config X vault set …", the
	// documented CI form) are also accepted: peel leading -config pairs,
	// then dispatch on the first positional.
	if len(os.Args) > 1 {
		rest := os.Args[1:]
		preCfg := ""
		for len(rest) >= 2 && (rest[0] == "-config" || rest[0] == "--config") {
			preCfg = rest[1]
			rest = rest[2:]
		}
		if len(rest) > 0 {
			switch rest[0] {
			case "vault":
				runVault(preCfg, rest[1:])
				return
			case "validate":
				runValidate(preCfg, rest[1:])
				return
			case "explain":
				runExplain(preCfg, rest[1:])
				return
			}
		}
	}
	cfgPath := flag.String("config", "configs/config.json", "path to the policy document")
	adminAddr := flag.String("admin-addr", "", "override admin listen address (default: config)")
	caFile := flag.String("ca-file", "", "override ca_file (default: config)")
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "usage: egressguard [-config PATH] [-admin-addr ADDR] [-ca-file PATH]\n       egressguard validate -config PATH\n       egressguard explain -config PATH -agent NAME -host HOST [-port N] [-method M]\n       egressguard vault set|list|delete|rekey [-config PATH] [-id ID]\n")
		os.Exit(2)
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
	// Admin TLS for a non-loopback bind: cert+key from env only (never the
	// config file). Both must be present — one alone is a broken setup.
	adminTLSCert := os.Getenv("EGRESS_ADMIN_TLS_CERT")
	adminTLSKey := os.Getenv("EGRESS_ADMIN_TLS_KEY")
	if (adminTLSCert == "") != (adminTLSKey == "") {
		log.Fatalf("egressguard: EGRESS_ADMIN_TLS_CERT and EGRESS_ADMIN_TLS_KEY must both be set (admin TLS)")
	}
	cfg.AdminTLSCert, cfg.AdminTLSKey = adminTLSCert, adminTLSKey
	if cfg.AdminTLSConfigured() {
		log.Printf("egressguard: admin TLS enabled (cert %s)", adminTLSCert)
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
	if cfg.AdminToken == "" && cfg.AdminReadToken == "" && cfg.AdminWriteToken == "" {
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
	var vaultProvider *broker.FileProvider
	if cfg.Broker.Enabled {
		key, err := broker.LoadOrCreateKey(cfg.Broker.MasterKeyFile)
		if err != nil {
			log.Fatalf("egressguard: broker key: %v", err)
		}
		vault, err := broker.LoadVault(cfg.Broker.VaultFile)
		if err != nil {
			log.Fatalf("egressguard: broker vault: %v", err)
		}
		vaultProvider = &broker.FileProvider{Vault: vault, Key: key}
		b, err := broker.New(cfg.Broker.Bindings, vaultProvider)
		if err != nil {
			log.Fatalf("egressguard: broker: %v", err)
		}
		p.SetBroker(b)
		log.Printf("egressguard: credential brokering enabled (%d bindings)", len(cfg.Broker.Bindings))
	}

	// apply is the only path that swaps the policy: it is called with a
	// document that already passed Validate AND the reloadable-field check
	// (the Reloader refuses any change outside policy/detect).
	//
	// Vault: broker bindings are frozen by the reload check, so the provider
	// pointer stays valid; the vault contents and master key are re-read from
	// disk and swapped atomically inside FileProvider (mutex, one consistent
	// pair per request). This is what makes `vault set/delete/rekey` live: the
	// vault file watcher below triggers the same serialized Reload path.
	// A failed vault reload rejects the whole reload and keeps the previous
	// (policy, vault) pair — never a torn state.
	apply := func(next *config.Config) error {
		if vaultProvider != nil {
			if err := vaultProvider.Reload(cfg.Broker.MasterKeyFile, cfg.Broker.VaultFile); err != nil {
				return fmt.Errorf("vault reload: %w", err)
			}
		}
		p.SetPolicy(&next.Policy)
		p.SetDetection(next.Detect)
		if vaultProvider != nil {
			log.Printf("egressguard: vault reloaded from disk")
		}
		p.Metrics().PolicyReqs.Add(1)
		log.Printf("egressguard: policy applied (%d agents)", len(next.Policy.Agents))
		return nil
	}
	rl, err := config.NewReloader(*cfgPath, apply, func(err error) {
		p.Metrics().PolicyStale.Add(1)
		log.Printf("egressguard: reload rejected, keeping previous policy: %v", err)
	})
	if err != nil {
		log.Fatalf("egressguard: reloader: %v", err)
	}
	// The boot document is the baseline: a reload may only touch policy and
	// detect. The admin POST goes through rl.Reload, so it gets exactly the
	// same serialized, checked path as fsnotify and SIGHUP.
	rl.SeedBaseline(cfg)
	reload := func() error { return rl.Reload() }

	// vault set/delete/rekey writes the vault file (atomic rename): watch it
	// and go through the same serialized Reload path so the provider swaps the
	// new (key, vault) pair live instead of waiting for a restart.
	if cfg.Broker.Enabled {
		stopVaultWatch, err := config.WatchFile(cfg.Broker.VaultFile, 250*time.Millisecond, func() {
			if err := rl.Reload(); err != nil {
				log.Printf("egressguard: vault reload rejected, keeping previous vault: %v", err)
			}
		})
		if err != nil {
			log.Fatalf("egressguard: watch vault: %v", err)
		}
		defer stopVaultWatch()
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
			ReadToken:      cfg.AdminReadToken,
			WriteToken:     cfg.AdminWriteToken,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		log.Printf("egressguard: proxy listening on %s, admin on %s, CA at %s", cfg.ListenAddr, cfg.AdminAddr, cfg.CAFile)
		if err := proxySrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("egressguard: proxy: %v", err)
		}
	}()
	go func() {
		var err error
		if cfg.AdminTLSConfigured() {
			log.Printf("egressguard: admin listening on %s (TLS)", cfg.AdminAddr)
			err = adminSrv.ListenAndServeTLS(cfg.AdminTLSCert, cfg.AdminTLSKey)
		} else {
			err = adminSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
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

// loadForCLI applies the env-only escape hatches exactly like the server
// boot path, then loads and validates the document. It returns the config
// and a fatalf-style error string ("" on success) so validate/explain can
// report precisely what the server would refuse — without starting it.
func loadForCLI(cfgPath string) (*config.Config, string) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, fmt.Sprintf("config: %v", err)
	}
	if os.Getenv("EGRESS_INSECURE_ALLOW_OPEN_ADMIN") == "true" {
		cfg.InsecureAllowOpenAdmin = true
	}
	if os.Getenv("EGRESS_MTLS_INSECURE_ALLOW_DISABLED") == "true" {
		cfg.MTLS.InsecureAllowDisabled = true
	}
	cfg.AdminTLSCert = os.Getenv("EGRESS_ADMIN_TLS_CERT")
	cfg.AdminTLSKey = os.Getenv("EGRESS_ADMIN_TLS_KEY")
	if err := cfg.ValidateStartup(); err != nil {
		return nil, err.Error()
	}
	return cfg, ""
}

// runValidate implements "egressguard validate -config PATH": parse and
// validate exactly like a boot, then report. Exit 0 = the server would
// start; exit 1 = it would refuse, with the refusal reason.
func runValidate(preCfg string, args []string) {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	def := "configs/config.json"
	if preCfg != "" {
		def = preCfg
	}
	cfgFlag := fs.String("config", def, "config path")
	_ = fs.Parse(args)
	if _, msg := loadForCLI(*cfgFlag); msg != "" {
		fmt.Fprintln(os.Stderr, "invalid:", msg)
		os.Exit(1)
	}
	fmt.Printf("ok: %s is valid (the proxy would start with it)\n", *cfgFlag)
}

// runExplain implements "egressguard explain -config PATH -agent A -host H
// [-port N] [-method M]": why would this request be allowed or denied?
// Exit 0 = allowed (prints the matching rule), 1 = denied, 2 = usage/config error.
func runExplain(preCfg string, args []string) {
	fs := flag.NewFlagSet("explain", flag.ExitOnError)
	def := "configs/config.json"
	if preCfg != "" {
		def = preCfg
	}
	cfgFlag := fs.String("config", def, "config path")
	agentFlag := fs.String("agent", "", "agent name")
	hostFlag := fs.String("host", "", "destination host")
	portFlag := fs.Int("port", 443, "destination port")
	methodFlag := fs.String("method", "GET", "HTTP method")
	_ = fs.Parse(args)
	if *agentFlag == "" || *hostFlag == "" {
		fmt.Fprintln(os.Stderr, "explain: -agent and -host are required")
		os.Exit(2)
	}
	cfg, msg := loadForCLI(*cfgFlag)
	if msg != "" {
		fmt.Fprintln(os.Stderr, "invalid config:", msg)
		os.Exit(2)
	}
	agent, ok := cfg.Policy.AgentByName(*agentFlag)
	if !ok {
		fmt.Printf("denied: unknown agent %q (no such agent in policy)\n", *agentFlag)
		os.Exit(1)
	}
	// Global CONNECT port gate first (same order as handleConnect).
	portOK := false
	for _, p := range cfg.AllowedConnectPorts {
		if p == *portFlag {
			portOK = true
		}
	}
	if !portOK {
		fmt.Printf("denied: port %d is not in allowed_connect_ports %v\n", *portFlag, cfg.AllowedConnectPorts)
		os.Exit(1)
	}
	if rule, ok := cfg.Policy.Match(agent, *hostFlag, *portFlag, *methodFlag); ok {
		fmt.Printf("allowed: agent %q, method %s, host %s, port %d matches rule %s\n", *agentFlag, *methodFlag, *hostFlag, *portFlag, rule.String())
		return
	}
	fmt.Printf("denied: no rule of agent %q allows method %s to %s:%d\n", *agentFlag, *methodFlag, *hostFlag, *portFlag)
	os.Exit(1)
}

// runVault implements "egressguard vault set|list|delete|rekey".
func runVault(cfgPath string, args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: egressguard vault set|list|delete|rekey [-config PATH] [-id ID] [-value-file F] (secret on stdin)")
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
	case "delete":
		if *id == "" {
			log.Fatal("vault delete: -id is required")
		}
		// Delete on an unknown id errors (fail-closed): a typo must never
		// look like a successful revocation. The atomic write below is seen
		// by a running proxy's vault watcher, which reloads the pair live.
		if err := vault.Delete(*id); err != nil {
			log.Fatalf("vault delete: %v", err)
		}
		if err := vault.Save(cfg.Broker.VaultFile); err != nil {
			log.Fatalf("vault delete: %v", err)
		}
		fmt.Printf("deleted %s\n", *id)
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
		// The rekey is durable on disk. Remove the backups now: the old
		// master key must not linger once rotation has succeeded.
		if err := broker.RemoveBackup(cfg.Broker.MasterKeyFile); err != nil {
			log.Fatalf("vault rekey: remove key backup: %v", err)
		}
		if err := broker.RemoveBackup(cfg.Broker.VaultFile); err != nil {
			log.Fatalf("vault rekey: remove vault backup: %v", err)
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
