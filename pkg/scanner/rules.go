package scanner

import (
	"regexp"
	"strings"
)

// Rule defines a static pattern rule for detecting quantum-vulnerable or legacy cryptography.
type Rule struct {
	ID             string
	Name           string
	Severity       Severity
	Category       CryptoCategory
	Primitive      string
	Extensions     []string
	Pattern        *regexp.Regexp
	Exclude        *regexp.Regexp
	Description    string
	Recommendation string
	NISTStandard   string
}

// AppliesToExtension reports whether the rule should run on a file with the given extension.
// An empty Extensions slice matches all text files.
func (r Rule) AppliesToExtension(ext string) bool {
	if len(r.Extensions) == 0 {
		return true
	}
	normalized := strings.ToLower(strings.TrimSpace(ext))
	for _, allowed := range r.Extensions {
		if strings.ToLower(allowed) == normalized {
			return true
		}
	}
	return false
}

// MatchesLine checks whether a single line of source or configuration text matches the rule.
// It returns the trimmed matched substring, 1-based column index, and true if matched.
func (r Rule) MatchesLine(line string) (string, int, bool) {
	if r.Pattern == nil {
		return "", 0, false
	}
	if r.Exclude != nil && r.Exclude.MatchString(line) {
		return "", 0, false
	}
	loc := r.Pattern.FindStringIndex(line)
	if loc == nil {
		return "", 0, false
	}
	snippet := strings.TrimSpace(line)
	const maxSnippetLen = 160
	if len(snippet) > maxSnippetLen {
		snippet = snippet[:maxSnippetLen] + "..."
	}
	return snippet, loc[0] + 1, true
}

// DefaultRules returns the built-in NIST PQC migration detection ruleset.
func DefaultRules() []Rule {
	return []Rule{
		{
			ID:             "PQC-RSA-001",
			Name:           "Classical RSA Usage",
			Severity:       SeverityHigh,
			Category:       CategorySignature,
			Primitive:      "RSA",
			Pattern:        regexp.MustCompile(`(?i)(crypto/rsa|\brsa\.(GenerateKey|SignPKCS1v15|SignPSS|EncryptPKCS1v15|EncryptOAEP|DecryptOAEP|DecryptPKCS1v15|PublicKey|PrivateKey)\b|\bRSA\.(generate|import_key)\b|KeyPairGenerator\.getInstance\(\s*["']RSA["']\s*\)|\bRSAPublicKey\b|\bRSAPrivateKey\b|\bEVP_PKEY_RSA\b|generateKeyPair(?:Sync)?\(\s*["']rsa["'])`),
			Description:    "RSA relies on integer factorization, which is broken in polynomial time by Shor's algorithm on a cryptographically relevant quantum computer.",
			Recommendation: "Replace RSA signatures with ML-DSA-65 and RSA key transport/wrapping with ML-KEM-768 (or a hybrid X25519+ML-KEM-768 scheme during transition).",
			NISTStandard:   "FIPS 203 (ML-KEM-768) / FIPS 204 (ML-DSA-65)",
		},
		{
			ID:             "PQC-RSA-002",
			Name:           "PEM-Encoded RSA Key Material",
			Severity:       SeverityHigh,
			Category:       CategoryKeyMaterial,
			Primitive:      "RSA",
			Pattern:        regexp.MustCompile(`-----BEGIN RSA (?:PRIVATE|PUBLIC) KEY-----`),
			Description:    "Static PEM-encoded RSA keys are vulnerable to Harvest Now, Decrypt Later (HNDL) attacks and quantum forgery.",
			Recommendation: "Rotate key infrastructure to ML-DSA-65 certificates/keys for authentication or ML-KEM-768 for key encapsulation.",
			NISTStandard:   "FIPS 203 (ML-KEM-768) / FIPS 204 (ML-DSA-65)",
		},
		{
			ID:             "PQC-RSA-003",
			Name:           "Weak or Static RSA Configuration",
			Severity:       SeverityCritical,
			Category:       CategoryProtocolConfig,
			Primitive:      "RSA",
			Pattern:        regexp.MustCompile(`(?i)(TLS_RSA_WITH_[A-Z0-9_]+|\bRSA[-_]?1024\b|\bkey_?size\s*[:=]\s*1024\b)`),
			Description:    "1024-bit RSA and static TLS_RSA_WITH_* cipher suites lack forward secrecy and are classically weak as well as quantum-broken.",
			Recommendation: "Disable TLS_RSA_WITH_* suites immediately; migrate TLS key exchange to hybrid X25519+ML-KEM-768 and authentication to ML-DSA-65.",
			NISTStandard:   "FIPS 203 Hybrid (X25519+ML-KEM-768)",
		},
		{
			ID:             "PQC-ECDSA-001",
			Name:           "Classical ECDSA Signature Usage",
			Severity:       SeverityHigh,
			Category:       CategorySignature,
			Primitive:      "ECDSA",
			Pattern:        regexp.MustCompile(`(?i)(crypto/ecdsa|\becdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1|PublicKey|PrivateKey)\b|\belliptic\.(P224|P256|P384|P521)\b|\bECDSA\b|\b(?:secp256r1|secp384r1|secp521r1|prime256v1)\b|["'](?:ES256|ES384|ES512)["'])`),
			Exclude:        regexp.MustCompile(`(?i)(ml[-_]?dsa|dilithium|pqc)`),
			Description:    "ECDSA relies on the elliptic curve discrete logarithm problem (ECDLP), which is broken by Shor's algorithm.",
			Recommendation: "Migrate digital signatures and JWT/TLS authentication to ML-DSA-65 (or composite ECDSA+ML-DSA-65 where dual-validation is required).",
			NISTStandard:   "FIPS 204 (ML-DSA-65)",
		},
		{
			ID:             "PQC-ECDSA-002",
			Name:           "PEM-Encoded EC Key Material",
			Severity:       SeverityHigh,
			Category:       CategoryKeyMaterial,
			Primitive:      "ECDSA",
			Pattern:        regexp.MustCompile(`-----BEGIN EC (?:PRIVATE KEY|PARAMETERS)-----`),
			Description:    "PEM-encoded elliptic curve keys are vulnerable to quantum key recovery via Shor's algorithm.",
			Recommendation: "Plan key rotation to ML-DSA-65 signing keys or ML-KEM-768 key encapsulation keys.",
			NISTStandard:   "FIPS 204 (ML-DSA-65)",
		},
		{
			ID:             "PQC-EDDSA-001",
			Name:           "Classical Ed25519 Signature Usage",
			Severity:       SeverityHigh,
			Category:       CategorySignature,
			Primitive:      "Ed25519",
			Pattern:        regexp.MustCompile(`(?i)(crypto/ed25519|\bed25519\.(GenerateKey|Sign|Verify|PublicKey|PrivateKey)\b|\bEd25519\b|\bssh-ed25519\b)`),
			Exclude:        regexp.MustCompile(`(?i)(ml[-_]?dsa|dilithium|hybrid|pqc)`),
			Description:    "Ed25519 is based on elliptic curve cryptography and is vulnerable to Shor's algorithm despite strong classical security.",
			Recommendation: "Migrate signature verification and identity keys to ML-DSA-65 (or hybrid Ed25519+ML-DSA-65).",
			NISTStandard:   "FIPS 204 (ML-DSA-65)",
		},
		{
			ID:             "PQC-KEX-001",
			Name:           "X25519 Key Exchange Without Hybrid PQC",
			Severity:       SeverityHigh,
			Category:       CategoryKeyExchange,
			Primitive:      "X25519",
			Pattern:        regexp.MustCompile(`(?i)(\bX25519\b|\becdh\.X25519\b|\bcurve25519\b|X25519KeyExchange)`),
			Exclude:        regexp.MustCompile(`(?i)(ml[-_]?kem|kyber|x25519mlkem|hybrid|pqc)`),
			Description:    "Standalone X25519 key exchange exposes encrypted traffic to Harvest Now, Decrypt Later (HNDL) quantum attacks.",
			Recommendation: "Upgrade key exchange to the hybrid X25519MLKEM768 construction or pure ML-KEM-768.",
			NISTStandard:   "FIPS 203 Hybrid (X25519+ML-KEM-768)",
		},
		{
			ID:             "PQC-KEX-002",
			Name:           "Classical ECDH Key Agreement Without Hybrid PQC",
			Severity:       SeverityHigh,
			Category:       CategoryKeyExchange,
			Primitive:      "ECDH",
			Pattern:        regexp.MustCompile(`(?i)(crypto/ecdh|\becdh\.(P256|P384|P521|Curve)\b|\bECDHE?\b|\bsecp256k1\b|KeyAgreement\.getInstance\(\s*["']ECDH["']\s*\))`),
			Exclude:        regexp.MustCompile(`(?i)(ml[-_]?kem|kyber|x25519mlkem|hybrid|pqc)`),
			Description:    "Classical ECDH/ECDHE key exchange is vulnerable to Shor's algorithm, enabling retrospective decryption of recorded sessions.",
			Recommendation: "Replace classical ECDH/ECDHE with hybrid X25519+ML-KEM-768 (X25519MLKEM768) or ML-KEM-768.",
			NISTStandard:   "FIPS 203 (ML-KEM-768 / X25519+ML-KEM-768)",
		},
		{
			ID:             "PQC-DSA-001",
			Name:           "Legacy DSA Signature Usage",
			Severity:       SeverityCritical,
			Category:       CategorySignature,
			Primitive:      "DSA",
			Pattern:        regexp.MustCompile(`(?i)(crypto/dsa|\bdsa\.(GenerateKey|Sign|Verify|PublicKey|PrivateKey)\b|-----BEGIN DSA PRIVATE KEY-----|KeyPairGenerator\.getInstance\(\s*["']DSA["']\s*\)|\bssh-dss\b)`),
			Description:    "DSA is deprecated classically and completely broken against quantum adversaries using Shor's algorithm.",
			Recommendation: "Remove DSA immediately and migrate signing operations to ML-DSA-65.",
			NISTStandard:   "FIPS 204 (ML-DSA-65)",
		},
		{
			ID:             "PQC-DH-001",
			Name:           "Classical Finite-Field Diffie-Hellman (DH/DHE)",
			Severity:       SeverityHigh,
			Category:       CategoryKeyExchange,
			Primitive:      "DH",
			Pattern:        regexp.MustCompile(`(?i)(\bDiffieHellman\b|\bdiffie[-_]?hellman\b|-----BEGIN DH PARAMETERS-----|\bdhparam\b|\bTLS_DHE_[A-Z0-9_]+|\bffdhe(?:2048|3072|4096)\b)`),
			Description:    "Finite-field Diffie-Hellman relies on the discrete logarithm problem, which is broken by Shor's algorithm.",
			Recommendation: "Migrate key establishment to ML-KEM-768 or hybrid X25519+ML-KEM-768.",
			NISTStandard:   "FIPS 203 (ML-KEM-768 / X25519+ML-KEM-768)",
		},
		{
			ID:             "PQC-HASH-001",
			Name:           "Deprecated MD5 Hash Function",
			Severity:       SeverityCritical,
			Category:       CategoryHash,
			Primitive:      "MD5",
			Pattern:        regexp.MustCompile(`(?i)(crypto/md5|\bmd5\.(New|Sum)\b|\bhashlib\.md5\b|MessageDigest\.getInstance\(\s*["']MD5["']\s*\)|\bEVP_md5\b|\bcreateHash\(\s*["']md5["']\s*\)|\bMD5\b)`),
			Description:    "MD5 is cryptographically broken against classical collision attacks and provides insufficient preimage resistance against Grover's algorithm.",
			Recommendation: "Replace MD5 with SHA-256, SHA-384, or SHA3-256 (at least 256-bit output for post-quantum security margins).",
			NISTStandard:   "FIPS 180-4 (SHA-256) / FIPS 202 (SHA3-256)",
		},
		{
			ID:             "PQC-HASH-002",
			Name:           "Deprecated SHA-1 Hash Function",
			Severity:       SeverityCritical,
			Category:       CategoryHash,
			Primitive:      "SHA-1",
			Pattern:        regexp.MustCompile(`(?i)(crypto/sha1|\bsha1\.(New|Sum)\b|\bhashlib\.sha1\b|MessageDigest\.getInstance\(\s*["']SHA-?1["']\s*\)|\bEVP_sha1\b|\bcreateHash\(\s*["']sha1["']\s*\)|\bSHA-?1\b)`),
			Description:    "SHA-1 is vulnerable to practical collision attacks and lacks adequate post-quantum security strength.",
			Recommendation: "Migrate all digest, HMAC, and signature hashing usages from SHA-1 to SHA-256 or SHA3-256.",
			NISTStandard:   "FIPS 180-4 (SHA-256) / FIPS 202 (SHA3-256)",
		},
		{
			ID:             "PQC-CFG-001",
			Name:           "Classical TLS Curve or Legacy Protocol Configuration",
			Severity:       SeverityMedium,
			Category:       CategoryProtocolConfig,
			Primitive:      "TLS-Config",
			Extensions:     []string{".go", ".yaml", ".yml", ".json", ".toml", ".conf", ".ini", ".tf"},
			Pattern:        regexp.MustCompile(`(?i)(\bCurvePreferences\b|\bssl_ecdh_curve\b|\bssl_protocols\b.*\bTLSv1(?:\.[01])?\b|\bVersionTLS1[01]\b|\btls_curves\b)`),
			Exclude:        regexp.MustCompile(`(?i)(X25519MLKEM768|MLKEM|Kyber)`),
			Description:    "TLS configuration explicitly sets legacy protocol versions or classical-only key exchange groups without post-quantum hybrid support.",
			Recommendation: "Enforce TLS 1.3 and configure hybrid key exchange group X25519MLKEM768 (e.g., tls.X25519MLKEM768 in Go 1.24+ or OpenSSL 3.5+).",
			NISTStandard:   "FIPS 203 Hybrid (X25519+ML-KEM-768)",
		},
	}
}
