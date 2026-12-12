> v0.1.4 UPDATE: Added URI256, CAA257, DNSKEY48 codecs and successful live certificate-verified HTTPS tests for each in Mode2, both normal and optional large-buffer profiles. Normal KCP timing/window64 remains default; opt-in performance config uses window512 and larger buffers. Early aggressive-timing benchmark showed no consistent gain and was discarded. No DeemXray-equivalent speed claim. See ../README.md and sanitized validation/experiment JSON.

> v0.1.3 UPDATE: General IPv4 UDP now uses VLESS command2 with two-byte datagram lengths, persistent streams per destination, bounded flow counts and idle cleanup. Live STUN binding tests pass through authenticated SOCKS and the user-authorized DNS/VLESS server for Google19302 and Cloudflare3478. Local tests verify multiple packets, two destinations and zero/4096-byte datagrams. DNS retains the working IPv4 compatibility policy. No game/QUIC/video-call or physical-phone UDP success claim yet. Current user documentation: ../README.md.

> v0.1.2 UPDATE: Application SOCKS now uses explicit IPv4 compatibility after live IPv6 probes failed while IPv4 succeeded. TCP/UDP DNS share AAAA/SVCB/HTTPS NODATA policy and virtual resolver mapping. Phone-style live DNS A -> returned IP -> verified TLS succeeds for Google/YouTube/example.com. No physical-phone result yet. See ../README.md.

> UPDATE v0.1.1: The missing control-stream exchange has been independently implemented in engine/session.go. Live NULL/SPF over UDP/smux2 now reach certificate-verified Google HTTPS204. Live authenticated SOCKS/phone-style UDP DNS forwarding and SOCKS-to-HTTPS also pass. APK physical-phone validation is still pending. The older investigation notes below are historical, not the current success status.

> RELEASE UPDATE: The user explicitly requested an experimental APK for physical-phone testing despite the unresolved interoperability gate. Android 0.1.0-test is now built/signed for both ARM ABIs. This core remains unverified against the actual server; historical investigation notes below describe earlier stages. See ../README.md for current scope and validation. SPF support, authenticated SOCKS, protected Android resolver relay and TUN adapter are included.

# Experimental DNS/VLESS transport candidate — NOT an Android VPN release

This is a testable, independently assembled transport candidate. Compatibility with the user's existing DNSTT server or the DeemXray reference application has NOT been established. There is no APK yet. Do not describe this as a functioning replacement for the user's app.

## Candidate design, not confirmed protocol facts

- DNS names use the openly documented DNSTT ClientID/padding/base32 upstream layout.
- KCP stream -> smux -> VLESS, deliberately without stock DNSTT's public-key/Noise stage. This is a hypothesis requiring a real interoperability test, NOT inferred as proven by the missing URI public key.
- The candidate accepts only NULL, TXT and SPF responses; other QTYPEs are explicitly rejected. The separate Java parser recognizes 42 standard types, which does not mean the transport supports 42. SPF uses the standard TXT character-string RDATA structure (RR99).
- smux versions 1 and 2 are independently testable, default 2.
- A successful local fixture test does not prove compatibility, public resolver behavior, mobile routing, full-phone traffic, or real account authentication.
- No fallback direct connection and no certificate-verification bypass in the HTTPS probe.
- Account configuration enters the test CLI on stdin only. Do not put private profiles in tracked JSON files, command arguments, shell history, logs, or issues.

## Licensing and provenance

`dns/`, `turbotunnel/`, and the starting `transport/dns.go` implementation come from the CC0 DNSTT release archive at https://www.bamsoftware.com/software/dnstt/dnstt-20260501.zip . Downloaded archive SHA-256: a7b21d3d787570d9127643e360e150d2da7b33aa8039d0546a04dcfe8ee1864f . This is a locally recorded hash, not an independently checked publisher signature. Full upstream license: `licenses/DNSTT-CC0.txt`.

Local changes: transport QTYPE selection, counters, shutdown signal access, reduced diagnostic detail, timer cleanup. `engine/` and `cmd/` are independently written. No proprietary reference-app executable or source code is incorporated. Go dependencies are pinned in go.mod/go.sum; their respective licenses also require review/bundling before any release.

## Tests executed

```
go vet ./...
go test -race -count=3 -timeout 90s ./...
```

PASS: local DNS -> KCP -> smux -> VLESS -> certificate-verified TLS/HTTP payload, for NULL/TXT/SPF x smux1/smux2; malformed VLESS response rejection; unknown/unsupported config rejection; close cancels pending reads. Test certificates are explicitly trusted only for the local TLS test fixture. All account IDs/endpoints in tests are dummy. The fixture and candidate share an assumed wire design; this is not an independent real-server interoperability oracle.

Found and fixed during testing: truncated VLESS additional-data header was previously interpreted as a normal EOF; now returns UnexpectedEOF. Closed-UDP writes no longer spin/log during shutdown.

## Toolchain checks

- Go 1.27.4 installed from official go.dev release with published archive SHA-256 verification.
- Android ARM64 candidate CLI cross-build succeeds, but has NOT been executed on Android.
- Android ARM32 pure-Go build fails: external/cgo linking required. Need Android NDK linker setup before claiming dual-ARM packaging.
- Neither CLI build is an APK, JNI library, Android service, nor full-phone VPN.

## Blocking gates

1. A user-authorized live test profile was supplied and tested via process stdin without writing a credential file. The present candidate does not yet interoperate; obtain a matching licensed transport implementation or resolve the protocol discrepancy.
2. Validate real DNS -> existing server -> VLESS -> verified HTTPS. Never label success based on socket creation or smux.New alone.
3. Resolve remaining QTYPE interoperability and support required by user.
4. Only then finalize native Java VPN UI, Android Keystore persistence, protected resolver sockets, TUN lifecycle and dual-ARM packaging; physical-phone test required.


## Authorized live probe outcome (2026-12-05, reference date)

User reports SPF is fast in their working reference app. This is a user observation, not a speed result from this candidate.

- User-supplied Markdown-wrapped URI was normalized in memory. Account ID and actual hostnames are intentionally omitted here.
- Resolver: user-selected public 1.1.1.1:53; QTYPEs NULL and SPF.
- smux2: real DNS replies carrying decodable tunnel packets received, DNS RCODE 0. Both example.com HTTPS and Google HTTPS probes closed before a valid VLESS response header; verifiedHTTPS=false, vlessResponses=0 on the Google probes.
- smux1: both record types received DNS responses but HTTPS attempt timed out after about 20 seconds.
- These probes do NOT prove invalid credentials, server failure, or lack of SPF support. They demonstrate that this independently assembled candidate has not established end-to-end interoperability. No speed claim is justified.
- No direct-network fallback or TLS certificate bypass was used. Logs retain only counters, mode, timing, status and finite failure classes, not account fields or packet contents.
- Added SPF local fixture passes certificate-verified TLS for both smux versions. Added redacted failure categories and validated-response counters to distinguish DNS traffic from a working tunnel.
- No APK produced; native Java service, persistent Keystore storage and ARM32 external linking remain unfinished.
