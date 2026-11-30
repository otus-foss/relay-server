package proxy

import "crypto/tls"

// ACMEProtocol is the ALPN protocol of ACME TLS-ALPN-01 validation. A connection that negotiates
// it is closed right after the handshake.
const ACMEProtocol = "acme-tls/1"

// TLSConfig returns the relay's server TLS settings: TLS 1.3, or TLS 1.2 with ECDHE and AEAD
// suites only; ALPN http/1.1 (then any extra protocols, for example ACMEProtocol when
// certificates come from autocert); no session tickets and no session cache, so a resumed
// session cannot link token issuance to later tunnels. getCertificate supplies certificates.
func TLSConfig(getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error), extraProtos ...string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// TLS 1.3 suites are not configurable and are all AEAD.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		NextProtos:             append([]string{"http/1.1"}, extraProtos...),
		SessionTicketsDisabled: true,
		GetCertificate:         getCertificate,
	}
}
