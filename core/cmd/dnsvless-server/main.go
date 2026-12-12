package main

import (
	"context"
	"dnsvlesslite/server"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const version = "0.2.1-multi"

func main() { os.Exit(run()) }

func run() int {
	config := flag.String("config", "/etc/dns-vless-server/config.json", "private JSON config")
	check := flag.Bool("check", false, "validate config without opening ports")
	profile := flag.Bool("profile", false, "print private client profile; do not post it publicly")
	user := flag.String("user", "", "account name or UUID for -profile (optional)")
	qtype := flag.String("qtype", "SPF", "profile QTYPE")
	resolver := flag.String("resolver", "1.1.1.1:53", "profile recursive resolver")
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()

	if *showVersion {
		fmt.Println("DNS VLESS Server", version)
		return 0
	}
	f, e := os.Open(*config)
	if e != nil {
		fmt.Fprintln(os.Stderr, "Cannot read private server config")
		return 2
	}
	defer f.Close()

	var cfg server.Config
	dec := json.NewDecoder(io.LimitReader(f, 65536))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&cfg); e != nil {
		fmt.Fprintln(os.Stderr, "Invalid server config JSON:", e)
		return 2
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		fmt.Fprintln(os.Stderr, "Unexpected trailing config data")
		return 2
	}
	cfg.Defaults()
	if e = cfg.Validate(); e != nil {
		fmt.Fprintln(os.Stderr, "Config rejected:", e)
		return 2
	}
	if *check {
		fmt.Println("Config valid:", cfg.Summary())
		return 0
	}
	if *profile {
		kind := strings.ToUpper(*qtype)
		ok := false
		for _, v := range []string{"SPF", "URI", "CAA", "DNSKEY", "NULL", "TXT"} {
			ok = ok || kind == v
		}
		host, port, e := net.SplitHostPort(*resolver)
		if !ok || e != nil || host == "" || strings.Contains(host, ":") {
			fmt.Fprintln(os.Stderr, "Unsupported profile settings")
			return 2
		}
		if _, e = net.LookupPort("udp", port); e != nil {
			fmt.Fprintln(os.Stderr, "Invalid resolver port")
			return 2
		}

		uuidStr := cfg.UUID
		label := "DNS-VLESS-Own-Server"
		if cfg.AccountsFile != "" {
			mgr, err := server.NewAccountManagerReadOnly(cfg.AccountsFile, cfg.UUID)
			if err != nil {
				fmt.Fprintln(os.Stderr, "Cannot load accounts file:", err)
				return 2
			}
			if strings.TrimSpace(*user) != "" {
				acc, err := mgr.GetAccount(*user)
				if err != nil {
					fmt.Fprintln(os.Stderr, "Account not found:", *user)
					return 2
				}
				uuidStr = acc.UUID
				label = acc.Name
			} else if uuidStr == "" {
				list := mgr.ListAccounts()
				if len(list) == 0 {
					fmt.Fprintln(os.Stderr, "No accounts available. Create one first with dns-vlessctl user-add or Telegram bot.")
					return 2
				}
				uuidStr = list[0].UUID
				label = list[0].Name
			}
		}
		if uuidStr == "" {
			fmt.Fprintln(os.Stderr, "No account UUID available for profile")
			return 2
		}

		u := url.URL{
			Scheme:   "dnstt",
			User:     url.User(uuidStr),
			Host:     net.JoinHostPort(cfg.Nameserver, "53"),
			Fragment: label,
		}
		values := url.Values{
			"protocol":  {"vless"},
			"domain":    {cfg.Domain},
			"dns":       {*resolver},
			"qtype":     {kind},
			"transport": {"udp"},
			"utls":      {"none"},
		}
		u.RawQuery = values.Encode()
		fmt.Println(u.String())
		return 0
	}

	s, e := server.New(cfg)
	if e != nil {
		fmt.Fprintln(os.Stderr, "Cannot start server:", e)
		return 1
	}
	defer s.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	fmt.Println("DNS VLESS Server", version, "started.", cfg.Summary())

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = json.NewEncoder(os.Stdout).Encode(s.Snapshot())
			}
		}
	}()

	if e = s.Run(ctx); e != nil {
		fmt.Fprintln(os.Stderr, "Server stopped unexpectedly:", e)
		return 1
	}
	return 0
}
