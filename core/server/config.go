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
	DXDomain     string `json:"dxDomain,omitempty"`
	Nameserver   string `json:"nameserver"`
	UUID         string `json:"uuid,omitempty"`
	AccountsFile string `json:"accountsFile,omitempty"`
	PrivKeyFile  string `json:"privKeyFile,omitempty"`
	PubKeyFile   string `json:"pubKeyFile,omitempty"`
	TLSCertFile  string `json:"tlsCertFile,omitempty"`
	TLSKeyFile   string `json:"tlsKeyFile,omitempty"`
	APIListen      string   `json:"apiListen,omitempty"`
	APIToken       string   `json:"apiToken,omitempty"`
	APITLSCertFile string   `json:"apiTlsCertFile,omitempty"`
	APITLSKeyFile  string   `json:"apiTlsKeyFile,omitempty"`
	APIAllowedIPs  []string `json:"apiAllowedIps,omitempty"`
	HCSubdomain   string `json:"hcSubdomain,omitempty"`
	HCDomain      string `json:"hcDomain,omitempty"`
	HCRelayTarget string `json:"hcRelayTarget,omitempty"`
	HCVlessListen string `json:"hcVlessListen,omitempty"`
	FTSubdomain   string `json:"ftSubdomain,omitempty"`
	FTDomain      string `json:"ftDomain,omitempty"`
	FTRelayTarget string `json:"ftRelayTarget,omitempty"`
	FTVlessListen string `json:"ftVlessListen,omitempty"`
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
	c.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.Domain), "."))
	c.DXDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.DXDomain), "."))
	c.Nameserver = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.Nameserver), "."))
	c.UUID = strings.ToLower(strings.TrimSpace(c.UUID))
	c.AccountsFile = strings.TrimSpace(c.AccountsFile)
	c.PrivKeyFile = strings.TrimSpace(c.PrivKeyFile)
	c.PubKeyFile = strings.TrimSpace(c.PubKeyFile)
	c.TLSCertFile = strings.TrimSpace(c.TLSCertFile)
	c.TLSKeyFile = strings.TrimSpace(c.TLSKeyFile)
	c.APIListen = strings.TrimSpace(c.APIListen)
	c.APITLSCertFile = strings.TrimSpace(c.APITLSCertFile)
	c.APITLSKeyFile = strings.TrimSpace(c.APITLSKeyFile)
	if len(c.APIAllowedIPs) > 0 {
		cleaned := make([]string, 0, len(c.APIAllowedIPs))
		seen := make(map[string]bool, len(c.APIAllowedIPs))
		for _, raw := range c.APIAllowedIPs {
			s := strings.TrimSpace(raw)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			cleaned = append(cleaned, s)
		}
		c.APIAllowedIPs = cleaned
	}
	c.HCSubdomain = strings.ToLower(strings.Trim(strings.TrimSpace(c.HCSubdomain), "."))
	c.HCDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.HCDomain), "."))
	c.HCRelayTarget = strings.TrimSpace(c.HCRelayTarget)
	c.HCVlessListen = strings.TrimSpace(c.HCVlessListen)
	if c.HCRelayTarget != "" && c.HCDomain == "" && c.HCSubdomain == "" {
		c.HCSubdomain = "hc"
	}
	c.FTSubdomain = strings.ToLower(strings.Trim(strings.TrimSpace(c.FTSubdomain), "."))
	c.FTDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.FTDomain), "."))
	c.FTRelayTarget = strings.TrimSpace(c.FTRelayTarget)
	c.FTVlessListen = strings.TrimSpace(c.FTVlessListen)
	if c.FTRelayTarget != "" && c.FTDomain == "" && c.FTSubdomain == "" {
		c.FTSubdomain = "1ft"
	}
}

func (c Config) EffectiveDXDomain() string {
	if c.DXDomain != "" {
		return c.DXDomain
	}
	if c.Domain == "" {
		return ""
	}
	if strings.HasPrefix(c.Domain, "dx.") {
		return c.Domain
	}
	return "dx." + c.Domain
}

func (c Config) EffectiveHCDomain() string {
	if c.HCRelayTarget == "" {
		return ""
	}
	if c.HCDomain != "" {
		return c.HCDomain
	}
	if c.HCSubdomain == "" || c.Domain == "" {
		return ""
	}
	return c.HCSubdomain + "." + c.Domain
}

func (c Config) EffectiveFTDomain() string {
	if c.FTRelayTarget == "" {
		return ""
	}
	if c.FTDomain != "" {
		return c.FTDomain
	}
	if c.FTSubdomain == "" || c.Domain == "" {
		return ""
	}
	return c.FTSubdomain + "." + c.Domain
}

func validateDNSNameStrict(name string) error {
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
	return nil
}

func validateTunnelCapacity(name string) error {
	zone, e := dns.ParseName(name)
	if e != nil {
		return errors.New("invalid DNS name")
	}
	capacity := 254
	for _, label := range zone {
		capacity -= len(label) + 1
	}
	if (capacity*63/64)*5/8-13 < 80 {
		return errors.New("tunnel domain is too long for client")
	}
	return nil
}

func (c Config) Validate() error {
	if c.Domain == "" || c.Nameserver == "" {
		return errors.New("domain and nameserver are required")
	}
	for _, name := range []string{c.Domain, c.Nameserver} {
		if e := validateDNSNameStrict(name); e != nil {
			return e
		}
	}
	if c.Nameserver == c.Domain || strings.HasSuffix(c.Nameserver, "."+c.Domain) {
		return errors.New("nameserver host must be outside the delegated tunnel subdomain")
	}
	if e := validateTunnelCapacity(c.Domain); e != nil {
		return e
	}
	if c.DXDomain != "" {
		if e := validateDNSNameStrict(c.DXDomain); e != nil {
			return errors.New("invalid dxDomain: " + e.Error())
		}
		if e := validateTunnelCapacity(c.DXDomain); e != nil {
			return errors.New("dxDomain is too long for client")
		}
		if c.DXDomain == c.Domain {
			return errors.New("dxDomain must differ from domain")
		}
		if c.Nameserver == c.DXDomain || strings.HasSuffix(c.Nameserver, "."+c.DXDomain) {
			return errors.New("nameserver host must be outside dxDomain")
		}
	}
	if c.HCDomain != "" {
		if e := validateDNSNameStrict(c.HCDomain); e != nil {
			return errors.New("invalid hcDomain: " + e.Error())
		}
		if e := validateTunnelCapacity(c.HCDomain); e != nil {
			return errors.New("hcDomain is too long for client")
		}
		if c.HCDomain == c.Domain || (c.DXDomain != "" && c.HCDomain == c.DXDomain) {
			return errors.New("hcDomain must differ from domain and dxDomain")
		}
		if c.Nameserver == c.HCDomain || strings.HasSuffix(c.Nameserver, "."+c.HCDomain) {
			return errors.New("nameserver host must be outside hcDomain")
		}
	}
	if c.FTDomain != "" {
		if e := validateDNSNameStrict(c.FTDomain); e != nil {
			return errors.New("invalid ftDomain: " + e.Error())
		}
		if e := validateTunnelCapacity(c.FTDomain); e != nil {
			return errors.New("ftDomain is too long for client")
		}
		if c.FTDomain == c.Domain || (c.DXDomain != "" && c.FTDomain == c.DXDomain) {
			return errors.New("ftDomain must differ from domain and dxDomain")
		}
		if c.HCDomain != "" && c.FTDomain == c.HCDomain {
			return errors.New("ftDomain must differ from hcDomain")
		}
		if c.Nameserver == c.FTDomain || strings.HasSuffix(c.Nameserver, "."+c.FTDomain) {
			return errors.New("nameserver host must be outside ftDomain")
		}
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
	if (c.APITLSCertFile == "") != (c.APITLSKeyFile == "") {
		return errors.New("apiTlsCertFile and apiTlsKeyFile must both be set together")
	}
	if len(c.APIAllowedIPs) > 0 {
		if _, err := parseAllowedAPIAddrs(c.APIAllowedIPs); err != nil {
			return err
		}
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return errors.New("tlsCertFile and tlsKeyFile must both be set together")
	}
	if c.HCSubdomain != "" {
		if strings.Contains(c.HCSubdomain, ".") || len(c.HCSubdomain) > 63 || c.HCSubdomain[0] == '-' || c.HCSubdomain[len(c.HCSubdomain)-1] == '-' {
			return errors.New("hcSubdomain must be a single valid DNS label")
		}
		for _, ch := range c.HCSubdomain {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return errors.New("hcSubdomain must use ASCII letters, digits, or hyphen")
			}
		}
		if c.HCSubdomain == "dx" {
			return errors.New("hcSubdomain cannot be dx (reserved for DeemXray)")
		}
	}
	if c.HCRelayTarget != "" {
		hcHost, hcPort, e := net.SplitHostPort(c.HCRelayTarget)
		hcIP := net.ParseIP(hcHost)
		if e != nil || hcIP == nil || hcIP.To4() == nil {
			return errors.New("hcRelayTarget must be an IPv4 address and port")
		}
		if pNum, e := net.LookupPort("udp", hcPort); e != nil || pNum < 1 || pNum > 65535 {
			return errors.New("invalid hcRelayTarget port")
		}
		if c.HCRelayTarget == c.Listen || c.HCRelayTarget == c.AltListen {
			return errors.New("hcRelayTarget must differ from listen and altListen")
		}
	}
	if c.HCVlessListen != "" {
		vlHost, vlPort, e := net.SplitHostPort(c.HCVlessListen)
		vlIP := net.ParseIP(vlHost)
		if e != nil || vlIP == nil || !vlIP.IsLoopback() {
			return errors.New("hcVlessListen must be a loopback IP address and port")
		}
		if _, e = net.LookupPort("tcp", vlPort); e != nil {
			return errors.New("invalid hcVlessListen port")
		}
	}
	if c.FTSubdomain != "" {
		if strings.Contains(c.FTSubdomain, ".") || len(c.FTSubdomain) > 63 || c.FTSubdomain[0] == '-' || c.FTSubdomain[len(c.FTSubdomain)-1] == '-' {
			return errors.New("ftSubdomain must be a single valid DNS label")
		}
		for _, ch := range c.FTSubdomain {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return errors.New("ftSubdomain must use ASCII letters, digits, or hyphen")
			}
		}
		if c.FTSubdomain == "dx" {
			return errors.New("ftSubdomain cannot be dx (reserved for DeemXray)")
		}
		if c.HCDomain == "" && c.FTDomain == "" && c.HCSubdomain != "" && c.FTSubdomain == c.HCSubdomain {
			return errors.New("ftSubdomain must differ from hcSubdomain")
		}
	}
	if c.FTRelayTarget != "" {
		ftHost, ftPort, e := net.SplitHostPort(c.FTRelayTarget)
		ftIP := net.ParseIP(ftHost)
		if e != nil || ftIP == nil || ftIP.To4() == nil {
			return errors.New("ftRelayTarget must be an IPv4 address and port")
		}
		if pNum, e := net.LookupPort("udp", ftPort); e != nil || pNum < 1 || pNum > 65535 {
			return errors.New("invalid ftRelayTarget port")
		}
		if c.FTRelayTarget == c.Listen || c.FTRelayTarget == c.AltListen || (c.HCRelayTarget != "" && c.FTRelayTarget == c.HCRelayTarget) {
			return errors.New("ftRelayTarget must differ from listen, altListen, and hcRelayTarget")
		}
	}
	if c.FTVlessListen != "" {
		vlHost, vlPort, e := net.SplitHostPort(c.FTVlessListen)
		vlIP := net.ParseIP(vlHost)
		if e != nil || vlIP == nil || !vlIP.IsLoopback() {
			return errors.New("ftVlessListen must be a loopback IP address and port")
		}
		if _, e = net.LookupPort("tcp", vlPort); e != nil {
			return errors.New("invalid ftVlessListen port")
		}
		if c.HCVlessListen != "" && c.FTVlessListen == c.HCVlessListen && vlPort != "0" {
			return errors.New("ftVlessListen must differ from hcVlessListen")
		}
	}
	if effHC, effFT := c.EffectiveHCDomain(), c.EffectiveFTDomain(); effHC != "" && effFT != "" && effHC == effFT {
		return errors.New("effective HC and 1FT relay domains must differ")
	}
	for _, eff := range []string{c.EffectiveHCDomain(), c.EffectiveFTDomain()} {
		if eff != "" && (c.Nameserver == eff || strings.HasSuffix(c.Nameserver, "."+eff)) {
			return errors.New("nameserver host must be outside relay domains")
		}
	}
	if c.MaxUDP < 1232 || c.MaxUDP > 4096 {
		return errors.New("maxUDP must be 1232..4096")
	}
	if c.Window < 64 || c.Window > 16384 ||
		c.MaxSessions < 1 || c.MaxSessions > 1000000 ||
		c.MaxStreams < 1 || c.MaxStreams > 1000000 ||
		c.Workers < 1 || c.Workers > 256 ||
		c.MaxQPS < 100 || c.MaxQPS > 100000000 {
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
	hc := "off"
	if c.HCRelayTarget != "" {
		hc = fmt.Sprintf("%s->%s", c.EffectiveHCDomain(), c.HCRelayTarget)
	}
	ft := "off"
	if c.FTRelayTarget != "" {
		ft = fmt.Sprintf("%s->%s", c.EffectiveFTDomain(), c.FTRelayTarget)
	}
	dx := c.EffectiveDXDomain()
	return fmt.Sprintf("DNS/VLESS server (%s, %s): UDP+TCP DNS (port %s + alias %s), domain=%s, dx=%s, api=%s, hc=%s, 1ft=%s, window=%d, maxUDP=%d, sessions=%d, streams=%d",
		mode, pk, c.Listen, c.AltListen, c.Domain, dx, api, hc, ft, c.Window, c.MaxUDP, c.MaxSessions, c.MaxStreams)
}
