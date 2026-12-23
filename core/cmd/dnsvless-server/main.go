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

const version = "0.6.12-hybrid-v4.1core-v4.7hc-1ftv2xq-uploadfix-dx42"

func main() { os.Exit(run()) }

func run() int {
	config := flag.String("config", "/etc/dns-vless-server/config.json", "private JSON config")
	check := flag.Bool("check", false, "validate config without opening ports")
	showPubKey := flag.Bool("pubkey", false, "print server Noise public key (hex)")
	profile := flag.Bool("profile", false, "print private client profile; do not post it publicly")
	format := flag.String("format", "maxdns", "profile format: maxdns or dnstt")
	user := flag.String("user", "", "account name or UUID for -profile (optional)")
	qtype := flag.String("qtype", "SPF", "profile QTYPE (for dnstt format)")
	resolver := flag.String("resolver", "112.215.198.248:53", "profile recursive resolver")
	apiCertInit := flag.Bool("api-cert-init", false, "ensure API TLS cert exists and print SHA-256 fingerprint")
	apiCertIP := flag.String("api-cert-ip", "", "optional public IPv4 to include in API TLS cert SAN")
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
	if *apiCertInit {
		if cfg.APITLSCertFile == "" || cfg.APITLSKeyFile == "" {
			fmt.Fprintln(os.Stderr, "apiTlsCertFile and apiTlsKeyFile are not set in config.json")
			return 2
		}
		fp, err := server.EnsureAPITLSCert(cfg.APITLSCertFile, cfg.APITLSKeyFile, cfg.Nameserver, *apiCertIP)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Failed to initialize API TLS cert:", err)
			return 2
		}
		fmt.Println(fp)
		return 0
	}
	if *showPubKey {
		pk, err := server.ReadPublicKeyHex(cfg.PrivKeyFile, cfg.PubKeyFile)
		if err != nil || pk == "" {
			fmt.Fprintln(os.Stderr, "Public key not available (ensure privKeyFile is configured and server has started once)")
			return 2
		}
		fmt.Println(pk)
		return 0
	}
	if *profile {
		uuidStr := cfg.UUID
		label := "MaxDNS"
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

		fmtMode := strings.ToLower(strings.TrimSpace(*format))
		if fmtMode == "maxdns" {
			pk, _ := server.ReadPublicKeyHex(cfg.PrivKeyFile, cfg.PubKeyFile)
			if pk != "" {
				maxRes := strings.TrimSpace(*resolver)
				if h, _, err := net.SplitHostPort(maxRes); err == nil && h != "" {
					maxRes = h
				}
				rawQuery := fmt.Sprintf(
					"domain=%s&mode=%s&resolver=%s&proto=vless&uuid=%s&addr=%s&port=80&sni=%s&path=%s&net=ws&tls=0",
					url.QueryEscape(cfg.Domain),
					url.QueryEscape("max"),
					url.QueryEscape(maxRes),
					url.QueryEscape(uuidStr),
					url.QueryEscape(cfg.Nameserver),
					url.QueryEscape(cfg.Nameserver),
					url.QueryEscape("/vless"),
				)
				u := url.URL{
					Scheme:   "maxdns",
					User:     url.User(pk),
					Host:     net.JoinHostPort(cfg.Nameserver, "53"),
					RawQuery: rawQuery,
					Fragment: label,
				}
				fmt.Println(u.String())
				return 0
			}
		}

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
		u := url.URL{
			Scheme:   "dnstt",
			User:     url.User(uuidStr),
			Host:     net.JoinHostPort(cfg.Nameserver, "53"),
			Fragment: label,
		}
		dnsttDom := cfg.Domain
		if cfg.DXDomain != "" {
			dnsttDom = cfg.DXDomain
		}
		values := url.Values{
			"protocol":  {"vless"},
			"domain":    {dnsttDom},
			"dns":       {*resolver},
			"qtype":     {kind},
			"transport": {"udp"},
			"utls":      {"none"},
		}
		u.RawQuery = strings.ReplaceAll(values.Encode(), "%3A", ":")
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
