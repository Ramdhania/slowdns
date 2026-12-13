// Package server implements the matching DNS/VLESS server independently.
package server

import (
	"dnsvlesslite/dns"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
)

type Config struct {
	Listen       string `json:"listen"`
	AltListen    string `json:"altListen"`
	Domain       string `json:"domain"`
	Nameserver   string `json:"nameserver"`
	UUID         string `json:"uuid,omitempty"`
	AccountsFile string `json:"accountsFile,omitempty"`
	PrivKeyFile  string `json:"privKeyFile,omitempty"`
	PubKeyFile   string `json:"pubKeyFile,omitempty"`
	TLSCertFile  string `json:"tlsCertFile,omitempty"`
	TLSKeyFile   string `json:"tlsKeyFile,omitempty"`
	APIListen    string `json:"apiListen,omitempty"`
	APIToken     string `json:"apiToken,omitempty"`
	MaxUDP       int    `json:"maxUDP"`
	Window       int    `json:"window"`
	MaxSessions  int    `json:"maxSessions"`
	MaxStreams   int    `json:"maxStreams"`
	Workers      int    `json:"workers"`
	MaxQPS       int    `json:"maxQPS"`
}

func (c *Config) Defaults() {
	if c.Listen == "" {
		c.Listen = "0.0.0.0:53"
	}
	if c.AltListen == "" {
		c.AltListen = "0.0.0.0:5300"
	}
	if c.MaxUDP == 0 {
		c.MaxUDP = 1232
	}
	if c.Window == 0 {
		c.Window = 8192
	}
	if c.MaxSessions == 0 {
		c.MaxSessions = 16
	}
	if c.MaxStreams == 0 {
		c.MaxStreams = 256
	}
	if c.Workers == 0 {
		c.Workers = 16
	}
	if c.MaxQPS == 0 {
		c.MaxQPS = 20000
	}
	c.Domain = strings.ToLower(strings.TrimSuffix(c.Domain, "."))
	c.Nameserver = strings.ToLower(strings.TrimSuffix(c.Nameserver, "."))
	c.UUID = strings.ToLower(strings.TrimSpace(c.UUID))
	c.AccountsFile = strings.TrimSpace(c.AccountsFile)
	c.PrivKeyFile = strings.TrimSpace(c.PrivKeyFile)
	c.PubKeyFile = strings.TrimSpace(c.PubKeyFile)
	c.TLSCertFile = strings.TrimSpace(c.TLSCertFile)
	c.TLSKeyFile = strings.TrimSpace(c.TLSKeyFile)
	c.APIListen = strings.TrimSpace(c.APIListen)
}

func (c Config) Validate() error {
	if c.Domain == "" || c.Nameserver == "" {
		return errors.New("domain and nameserver are required")
	}
	for _, name := range []string{c.Domain, c.Nameserver} {
		if len(name) > 253 || !strings.Contains(name, ".") {
			return errors.New("invalid DNS name")
		}
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return errors.New("invalid DNS label")
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
					return errors.New("use ASCII DNS names")
				}
			}
		}
		if _, e := dns.ParseName(name); e != nil {
			return errors.New("invalid DNS name")
		}
	}
	if c.Nameserver == c.Domain || strings.HasSuffix(c.Nameserver, "."+c.Domain) {
		return errors.New("nameserver host must be outside the delegated tunnel subdomain")
	}
	zone, _ := dns.ParseName(c.Domain)
	capacity := 254
	for _, label := range zone {
		capacity -= len(label) + 1
	}
	if (capacity*63/64)*5/8-13 < 80 {
		return errors.New("tunnel domain is too long for client")
	}
	if c.UUID == "" && c.AccountsFile == "" {
		return errors.New("uuid or accountsFile is required")
	}
	if c.UUID != "" && !validUUID(c.UUID) {
		return errors.New("invalid account UUID")
	}
	host, port, e := net.SplitHostPort(c.Listen)
	if e != nil || net.ParseIP(host) == nil || net.ParseIP(host).To4() == nil {
		return errors.New("listen must be an IPv4 address and port")
	}
	if _, e = net.LookupPort("udp", port); e != nil {
		return errors.New("invalid listen port")
	}
	altHost, altPort, e := net.SplitHostPort(c.AltListen)
	if e != nil || net.ParseIP(altHost) == nil || net.ParseIP(altHost).To4() == nil {
		return errors.New("altListen must be an IPv4 address and port")
	}
	if _, e = net.LookupPort("udp", altPort); e != nil {
		return errors.New("invalid altListen port")
	}
	if c.Listen == c.AltListen && port != "0" {
		return errors.New("altListen must differ from listen")
	}
	if c.APIListen != "" {
		apiHost, apiPort, e := net.SplitHostPort(c.APIListen)
		apiIP := net.ParseIP(apiHost)
		if e != nil || apiIP == nil {
			return errors.New("apiListen must be an IP address and port")
		}
		if _, e = net.LookupPort("tcp", apiPort); e != nil {
			return errors.New("invalid apiListen port")
		}
		if !apiIP.IsLoopback() && strings.TrimSpace(c.APIToken) == "" {
			return errors.New("apiToken is required when apiListen is not loopback")
		}
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return errors.New("tlsCertFile and tlsKeyFile must both be set together")
	}
	if c.MaxUDP < 1232 || c.MaxUDP > 4096 {
		return errors.New("maxUDP must be 1232..4096")
	}
	if c.Window < 64 || c.Window > 16384 ||
		c.MaxSessions < 1 || c.MaxSessions > 1024 ||
		c.MaxStreams < 1 || c.MaxStreams > 4096 ||
		c.Workers < 1 || c.Workers > 64 ||
		c.MaxQPS < 100 || c.MaxQPS > 100000 {
		return errors.New("tuning values exceed supported resource bounds")
	}
	return nil
}

func validUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	b, e := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if e != nil || len(b) != 16 {
		return false
	}
	nonzero := false
	for _, v := range b {
		nonzero = nonzero || v != 0
	}
	return nonzero
}

func (c Config) MTU() int {
	if c.MaxUDP >= 3000 {
		return 1200
	}
	if c.MaxUDP >= 2048 {
		return 900
	}
	return 480
}

func (c Config) Summary() string {
	mode := "single-account"
	if c.AccountsFile != "" {
		mode = "multi-account"
	}
	api := "off"
	if c.APIListen != "" {
		api = c.APIListen
	}
	pk := "plain-only"
	if c.PrivKeyFile != "" {
		pk = "dual(plain+noise-pubkey)"
	}
	return fmt.Sprintf("DNS/VLESS server (%s, %s): UDP+TCP DNS (port %s + alias %s), api=%s, window=%d, maxUDP=%d, sessions=%d, streams=%d",
		mode, pk, c.Listen, c.AltListen, api, c.Window, c.MaxUDP, c.MaxSessions, c.MaxStreams)
}
