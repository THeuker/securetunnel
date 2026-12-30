package tunnel

import "crypto/tls"

// KeyExchange lists the key exchanges for connections between our own
// machines: tunnels, and connectors and edges with the control plane. It is
// a hybrid of P-384 and ML-KEM-1024, so traffic recorded today stays secret
// unless both are broken, also by a quantum computer.
//
// There is deliberately nothing to fall back to. Every release can do this
// one, because Go offers it by default since 1.26. Browsers and apps are not
// ours, and use what they support.
func KeyExchange() []tls.CurveID { return []tls.CurveID{tls.SecP384r1MLKEM1024} }
