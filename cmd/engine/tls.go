package main

// TR-34 (issue #34) — the engine TLS-termination secondary mode. The spec's
// [Spec §6.3 — Non-goals (the standing boundary)](https://github.com/trishula-dev/trishula/blob/main/docs/spec.md#63-non-goals-the-standing-boundary) non-goal carve-out carries the decision: the gateway owns termination
// in the reference deployment and Trishula inspects post-termination
// plaintext; engine-owned termination stays a secondary, feature-gated mode
// (the risk register's R4 mitigation: optional, gateway-owned is the
// default). This file is that gate.
//
// The gate resolves from the --tls-cert/--tls-key pair and is
// all-or-nothing: the pair off = the unchanged plaintext listener; a split
// pair is a boot error, never a half-open listener; the pair set = the
// listener terminates TLS and the unchanged host (the TR-06 proxy, the
// TR-08c consult, the same decision surfaces) serves behind it.
//
// Posture: the listener floor pins TLS 1.2. The key-exchange list = the
// TR-203 L4 profile (issue #264, decision 4): the listener accepts the
// hybrid X25519 + ML-KEM key exchange (X25519MLKEM768, group 0x11EC) and
// keeps X25519 as the fallback row. The set is a repo decision; see
// tlsPQCKeyExchange. Upstream re-encryption rides the
// --upstream URL scheme through the unchanged proxy transport — the engine
// opens no second port and grows no new surface. Transport constraints
// (docs/design/socket-plane-fast-path.md sections 3.1 and 3.2): this
// listener stays TCP/TLS; the kernel plane never depends on a termination
// path ([Spec §9.1 — The two-plane principle](https://github.com/trishula-dev/trishula/blob/main/docs/spec.md#91-the-two-plane-principle) — the shield's tls_seen hint records client-side TLS on the
// wire). The opt-in QUIC/HTTP-3 listener (TR-203 L3, the --h3-listen flag)
// is the separate UDP leg in h3.go: the same cert pair, the same L4
// key-exchange profile, the h3 ALPN, the Alt-Svc advertisement on this
// listener's responses (the 0-RTT posture = reject; see the record). With
// the flag off, no UDP surface exists and the default stays the
// gateway-terminated path (the spec's [Spec §6.3 — Non-goals (the standing boundary)](https://github.com/trishula-dev/trishula/blob/main/docs/spec.md#63-non-goals-the-standing-boundary) non-goal carve-out).

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
)

// errTLSPair classifies the half-configured gate: cert without key or key
// without cert never opens a listener.
var errTLSPair = errors.New("engine: TLS termination needs both --tls-cert and --tls-key")

// tlsPQCKeyExchange carries the TR-203 L4 termination profile for the
// listener: the hybrid X25519 + ML-KEM key exchange (X25519MLKEM768, group
// 0x11EC) plus X25519 as the classical fallback row. The list is a repo
// decision, not the toolchain default: crypto/tls carries the hybrid from
// Go 1.24 (the go.mod toolchain is 1.26.0), and the pin keeps the offer set
// stable across Go releases. Boundary (measured, go1.26.0): the operator
// GODEBUG=tlsmlkem=0 process env strips the hybrid handshake even under an
// explicit CurvePreferences pin — the profile never defeats that env. The
// repo ships no ML-KEM of its own. The PQ signatures (the CA and the cert
// chain) stay on the 2026.02/03 calendar lanes.
var tlsPQCKeyExchange = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}

// tlsTerminationSpec resolves the gate from the flag pair. Both empty = nil
// (the default: gateway-owned termination, the plaintext listener). Both set
// = the secondary mode's listener spec with the TLS 1.2 floor. Exactly one =
// errTLSPair.
func tlsTerminationSpec(certFile, keyFile string) (*tls.Config, error) {
	switch {
	case certFile == "" && keyFile == "":
		return nil, nil
	case certFile == "" || keyFile == "":
		return nil, errTLSPair
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: tlsPQCKeyExchange}, nil
}

// engineListener builds the engine's listening socket per the gate spec.
// nil spec passes the plaintext listener through. An active spec loads the
// cert pair and terminates TLS on the listener — the engine is the TLS
// endpoint; the host behind it is byte-identical (same handler, same
// consult, same decision surfaces). A cert-load failure closes the socket,
// so a bad pair fails at boot, never as a half-open listener.
func engineListener(addr, certFile, keyFile string) (net.Listener, error) {
	cfg, err := tlsTerminationSpec(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("engine: listen %s: %w", addr, err)
	}
	if cfg == nil {
		return ln, nil
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		ln.Close()
		return nil, fmt.Errorf("engine: tls cert load: %w", err)
	}
	cfg.Certificates = []tls.Certificate{pair}
	return tls.NewListener(ln, cfg), nil
}
