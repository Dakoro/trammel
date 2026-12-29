package attest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/report"
)

const (
	// InTotoStatementType is the canonical in-toto Statement v1 type URI.
	InTotoStatementType = "https://in-toto.io/Statement/v1"
	// DSSEPayloadType is the standard DSSE payloadType for in-toto statements.
	DSSEPayloadType = "application/vnd.in-toto+json"
	// PredicateTypeVerifyPromote identifies Trammel verify+promote attestations.
	PredicateTypeVerifyPromote = "https://trammel.dev/attestation/verify-promote/v1"

	StatusValid   = "VALID"
	StatusInvalid = "INVALID"
	StatusError   = "ERROR"

	ExitValid   = 0
	ExitInvalid = 1
	ExitError   = 2
)

// KeyPairResult summarizes a freshly generated Ed25519 signing key pair.
type KeyPairResult struct {
	SchemaVersion  int    `json:"schema_version"`
	Status         string `json:"status"`
	Algorithm      string `json:"algorithm"`
	KeyID          string `json:"keyid"`
	PrivateKeyPath string `json:"private_key_path"`
	PublicKeyPath  string `json:"public_key_path"`
	Timestamp      string `json:"timestamp"`
}

// DSSEEnvelope implements the Dead Simple Signing Envelope v1 specification.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// DSSESignature holds one detached signature inside a DSSEEnvelope.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Statement implements the in-toto Statement v1 schema.
type Statement struct {
	Type          string           `json:"_type"`
	Subject       []Subject        `json:"subject"`
	PredicateType string           `json:"predicateType"`
	Predicate     PromotePredicate `json:"predicate"`
}

// Subject identifies an artifact bound by an in-toto Statement v1.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// GatesSummary aggregates gate statuses without exposing any held-out details.
type GatesSummary struct {
	Pass    int `json:"pass"`
	Fail    int `json:"fail"`
	Error   int `json:"error"`
	Skipped int `json:"skipped,omitempty"`
}

// PromotePredicate is the Trammel-specific predicate payload signed on promote.
// It strictly excludes any held-out paths, commands, outputs, or rule IDs.
type PromotePredicate struct {
	TrammelVersion   string       `json:"trammel_version"`
	PromotionID      string       `json:"promotion_id,omitempty"`
	PromotedAt       string       `json:"promoted_at"`
	ContractName     string       `json:"contract_name"`
	ContractSHA256   string       `json:"contract_sha256"`
	BaseSHA          string       `json:"base_sha"`
	NewSHA           string       `json:"new_sha"`
	DiffSHA256       string       `json:"diff_sha256"`
	Mode             string       `json:"mode"`
	CanaryVerifiedAt string       `json:"canary_verified_at,omitempty"`
	GatesSummary     GatesSummary `json:"gates_summary"`
}

// VerifyOptions specifies optional cross-checks performed by VerifyReceipt.
type VerifyOptions struct {
	RepoDir           string
	ExpectCommit      string
	ExpectContractSHA string
}

// VerifyResult is the structured output of `trammel receipt verify`.
type VerifyResult struct {
	SchemaVersion int               `json:"schema_version"`
	Status        string            `json:"status"`
	KeyID         string            `json:"keyid,omitempty"`
	SubjectCommit string            `json:"subject_commit,omitempty"`
	PredicateType string            `json:"predicate_type,omitempty"`
	Predicate     *PromotePredicate `json:"predicate,omitempty"`
	RepoVerified  bool              `json:"repo_verified,omitempty"`
	Reason        string            `json:"reason,omitempty"`
	Error         string            `json:"error,omitempty"`
	Timestamp     string            `json:"timestamp"`
}

// KeyID returns the deterministic 16-hex-character SHA-256 fingerprint of an
// Ed25519 public key's raw 32-byte material.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// PAE constructs the strict DSSE v1 Pre-Authentication Encoding:
//
//	"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload
func PAE(payloadType string, payload []byte) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	buf.Write(payload)
	return buf.Bytes()
}

// GenerateKeyPair creates a fresh Ed25519 key pair and writes PKCS#8 private
// PEM (0600) and PKIX public PEM (0644) with fsync. Refuses to overwrite
// existing files (fail-closed).
func GenerateKeyPair(privPath, pubPath string) (KeyPairResult, error) {
	if strings.TrimSpace(privPath) == "" {
		return KeyPairResult{}, fmt.Errorf("--out-private is required")
	}
	if strings.TrimSpace(pubPath) == "" {
		return KeyPairResult{}, fmt.Errorf("--out-public is required")
	}

	absPriv, err := filepath.Abs(privPath)
	if err != nil {
		return KeyPairResult{}, fmt.Errorf("resolve --out-private: %w", err)
	}
	absPub, err := filepath.Abs(pubPath)
	if err != nil {
		return KeyPairResult{}, fmt.Errorf("resolve --out-public: %w", err)
	}
	if absPriv == absPub {
		return KeyPairResult{}, fmt.Errorf("--out-private and --out-public must be distinct paths")
	}

	if _, err := os.Lstat(absPriv); err == nil {
		return KeyPairResult{}, fmt.Errorf("private key path %q already exists (refusing to overwrite)", privPath)
	} else if !os.IsNotExist(err) {
		return KeyPairResult{}, fmt.Errorf("stat %q: %w", privPath, err)
	}
	if _, err := os.Lstat(absPub); err == nil {
		return KeyPairResult{}, fmt.Errorf("public key path %q already exists (refusing to overwrite)", pubPath)
	} else if !os.IsNotExist(err) {
		return KeyPairResult{}, fmt.Errorf("stat %q: %w", pubPath, err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPairResult{}, fmt.Errorf("generate ed25519 keypair: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return KeyPairResult{}, fmt.Errorf("marshal PKCS#8 private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return KeyPairResult{}, fmt.Errorf("marshal PKIX public key: %w", err)
	}

	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	if err := writeFileSyncExclusive(absPriv, privPEM, 0o600, 0o700); err != nil {
		return KeyPairResult{}, fmt.Errorf("write private key %q: %w", privPath, err)
	}
	if err := writeFileSyncExclusive(absPub, pubPEM, 0o644, 0o700); err != nil {
		_ = os.Remove(absPriv)
		return KeyPairResult{}, fmt.Errorf("write public key %q: %w", pubPath, err)
	}

	return KeyPairResult{
		SchemaVersion:  contract.SchemaVersion1,
		Status:         "GENERATED",
		Algorithm:      "ed25519",
		KeyID:          KeyID(pub),
		PrivateKeyPath: absPriv,
		PublicKeyPath:  absPub,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// LoadPrivateKey parses a PKCS#8 PEM-encoded Ed25519 private key.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key %q: %w", path, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("invalid private key %q: no PEM block found", path)
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("invalid private key %q: expected PEM type PRIVATE KEY, got %q", path, block.Type)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key %q: %w", path, err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unsupported private key algorithm in %q (expected Ed25519)", path)
	}
	return priv, nil
}

// LoadPublicKey parses a PKIX PEM-encoded Ed25519 public key.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key %q: %w", path, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("invalid public key %q: no PEM block found", path)
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("invalid public key %q: expected PEM type PUBLIC KEY, got %q", path, block.Type)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key %q: %w", path, err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported public key algorithm in %q (expected Ed25519)", path)
	}
	return pub, nil
}

// BuildGatesSummary counts PASS/FAIL/ERROR/SKIPPED gates from a verdict without
// retaining any gate details, paths, commands, outputs, or rule IDs.
func BuildGatesSummary(v *report.Verdict) GatesSummary {
	var gs GatesSummary
	if v == nil {
		return gs
	}
	for _, g := range v.Gates {
		switch g.Status {
		case gates.StatusPass:
			gs.Pass++
		case gates.StatusFail:
			gs.Fail++
		case gates.StatusSkipped:
			gs.Skipped++
		default:
			gs.Error++
		}
	}
	return gs
}

// BuildPromoteStatement constructs a canonical in-toto Statement v1 binding
// the promoted git commit SHA to the Trammel verification/promotion predicate.
func BuildPromoteStatement(pred PromotePredicate) (Statement, error) {
	if strings.TrimSpace(pred.NewSHA) == "" {
		return Statement{}, fmt.Errorf("predicate new_sha is required for in-toto subject")
	}
	if strings.TrimSpace(pred.ContractSHA256) == "" {
		return Statement{}, fmt.Errorf("predicate contract_sha256 is required")
	}
	if strings.TrimSpace(pred.BaseSHA) == "" {
		return Statement{}, fmt.Errorf("predicate base_sha is required")
	}
	if strings.TrimSpace(pred.DiffSHA256) == "" {
		return Statement{}, fmt.Errorf("predicate diff_sha256 is required")
	}
	if strings.TrimSpace(pred.PromotedAt) == "" {
		pred.PromotedAt = time.Now().UTC().Format(time.RFC3339)
	}
	return Statement{
		Type: InTotoStatementType,
		Subject: []Subject{
			{
				Name: "git:" + pred.NewSHA,
				Digest: map[string]string{
					"gitCommit": pred.NewSHA,
				},
			},
		},
		PredicateType: PredicateTypeVerifyPromote,
		Predicate:     pred,
	}, nil
}

// SignStatement encodes stmt as canonical compact JSON and signs it inside a
// DSSE v1 envelope using Ed25519 over the strict DSSEv1 PAE.
func SignStatement(stmt Statement, priv ed25519.PrivateKey) (DSSEEnvelope, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return DSSEEnvelope{}, fmt.Errorf("invalid ed25519 private key length (%d)", len(priv))
	}
	payloadBytes, err := json.Marshal(stmt)
	if err != nil {
		return DSSEEnvelope{}, fmt.Errorf("marshal in-toto statement: %w", err)
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return DSSEEnvelope{}, fmt.Errorf("derive ed25519 public key failed")
	}
	pae := PAE(DSSEPayloadType, payloadBytes)
	sig := ed25519.Sign(priv, pae)

	return DSSEEnvelope{
		PayloadType: DSSEPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []DSSESignature{
			{
				KeyID: KeyID(pub),
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}, nil
}

// WriteReceipt persists a DSSE receipt as indented JSON with mode 0600 and fsync.
func WriteReceipt(path string, env DSSEEnvelope) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("receipt output path is required")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve receipt path: %w", err)
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal DSSE receipt: %w", err)
	}
	data = append(data, '\n')

	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return fmt.Errorf("create receipt parent dir: %w", err)
	}
	f, err := os.OpenFile(absPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open receipt %q: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod receipt %q: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write receipt %q: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync receipt %q: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close receipt %q: %w", path, err)
	}
	return nil
}

// VerifyReceipt reads a DSSE receipt and Ed25519 public key from disk and
// performs full cryptographic, schema, and optional git-commit verification.
// Exit codes: 0 = valid, 1 = invalid/tampered, 2 = I/O or argument error.
func VerifyReceipt(ctx context.Context, receiptPath, pubKeyPath string, opts VerifyOptions) (VerifyResult, int) {
	now := time.Now().UTC().Format(time.RFC3339)
	errRes := func(reason, msg string, code int) (VerifyResult, int) {
		status := StatusInvalid
		if code == ExitError {
			status = StatusError
		}
		return VerifyResult{
			SchemaVersion: contract.SchemaVersion1,
			Status:        status,
			Reason:        reason,
			Error:         msg,
			Timestamp:     now,
		}, code
	}

	if strings.TrimSpace(receiptPath) == "" {
		return errRes("", "--receipt is required", ExitError)
	}
	if strings.TrimSpace(pubKeyPath) == "" {
		return errRes("", "--pub-key is required", ExitError)
	}

	pub, err := LoadPublicKey(pubKeyPath)
	if err != nil {
		return errRes("", err.Error(), ExitError)
	}
	raw, err := os.ReadFile(receiptPath)
	if err != nil {
		return errRes("", fmt.Sprintf("read receipt %q: %v", receiptPath, err), ExitError)
	}
	return VerifyEnvelopeBytes(ctx, raw, pub, opts)
}

// VerifyEnvelopeBytes verifies raw DSSE JSON bytes against pub and opts.
func VerifyEnvelopeBytes(ctx context.Context, raw []byte, pub ed25519.PublicKey, opts VerifyOptions) (VerifyResult, int) {
	now := time.Now().UTC().Format(time.RFC3339)
	invalid := func(reason, msg string) (VerifyResult, int) {
		return VerifyResult{
			SchemaVersion: contract.SchemaVersion1,
			Status:        StatusInvalid,
			Reason:        reason,
			Error:         msg,
			Timestamp:     now,
		}, ExitInvalid
	}

	var env DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return invalid("receipt.invalid_json", fmt.Sprintf("parse DSSE envelope: %v", err))
	}
	if env.PayloadType != DSSEPayloadType {
		return invalid("receipt.invalid_payload_type", fmt.Sprintf("unexpected DSSE payloadType %q (expected %q)", env.PayloadType, DSSEPayloadType))
	}
	if strings.TrimSpace(env.Payload) == "" {
		return invalid("receipt.empty_payload", "DSSE payload is empty")
	}
	if len(env.Signatures) == 0 {
		return invalid("receipt.missing_signature", "DSSE envelope contains no signatures")
	}

	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return invalid("receipt.invalid_payload_base64", fmt.Sprintf("decode DSSE payload base64: %v", err))
	}

	pae := PAE(env.PayloadType, payloadBytes)
	expectedKeyID := KeyID(pub)

	verifiedSig := false
	matchedKeyID := ""
	for _, s := range env.Signatures {
		sigBytes, decErr := base64.StdEncoding.DecodeString(s.Sig)
		if decErr != nil || len(sigBytes) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae, sigBytes) {
			if s.KeyID != "" && s.KeyID != expectedKeyID {
				return invalid("receipt.keyid_mismatch", fmt.Sprintf("signature keyid %q does not match public key %q", s.KeyID, expectedKeyID))
			}
			verifiedSig = true
			matchedKeyID = expectedKeyID
			break
		}
	}
	if !verifiedSig {
		return invalid("receipt.invalid_signature", "Ed25519 signature verification failed")
	}

	var stmt Statement
	if err := json.Unmarshal(payloadBytes, &stmt); err != nil {
		return invalid("receipt.invalid_statement", fmt.Sprintf("parse in-toto statement: %v", err))
	}
	if stmt.Type != InTotoStatementType {
		return invalid("receipt.invalid_statement_type", fmt.Sprintf("unexpected statement _type %q (expected %q)", stmt.Type, InTotoStatementType))
	}
	if stmt.PredicateType != PredicateTypeVerifyPromote {
		return invalid("receipt.invalid_predicate_type", fmt.Sprintf("unexpected predicateType %q (expected %q)", stmt.PredicateType, PredicateTypeVerifyPromote))
	}
	if len(stmt.Subject) != 1 {
		return invalid("receipt.invalid_subject", fmt.Sprintf("expected exactly 1 subject, got %d", len(stmt.Subject)))
	}
	subj := stmt.Subject[0]
	subjCommit := strings.TrimSpace(subj.Digest["gitCommit"])
	if subjCommit == "" {
		return invalid("receipt.invalid_subject", "subject missing digest.gitCommit")
	}
	if subj.Name != "git:"+subjCommit {
		return invalid("receipt.invalid_subject", fmt.Sprintf("subject name %q does not match digest.gitCommit %q", subj.Name, subjCommit))
	}
	if stmt.Predicate.NewSHA != subjCommit {
		return invalid("receipt.subject_predicate_mismatch", fmt.Sprintf("predicate new_sha %q does not match subject gitCommit %q", stmt.Predicate.NewSHA, subjCommit))
	}
	if strings.TrimSpace(stmt.Predicate.ContractSHA256) == "" || strings.TrimSpace(stmt.Predicate.BaseSHA) == "" || strings.TrimSpace(stmt.Predicate.DiffSHA256) == "" {
		return invalid("receipt.incomplete_predicate", "predicate missing required sha256/commit fields")
	}

	if opts.ExpectCommit != "" && !strings.EqualFold(subjCommit, strings.TrimSpace(opts.ExpectCommit)) {
		return invalid("receipt.commit_mismatch", fmt.Sprintf("receipt commit %q does not match --expect-commit %q", subjCommit, opts.ExpectCommit))
	}
	if opts.ExpectContractSHA != "" && !strings.EqualFold(stmt.Predicate.ContractSHA256, strings.TrimSpace(opts.ExpectContractSHA)) {
		return invalid("receipt.contract_sha_mismatch", fmt.Sprintf("receipt contract_sha256 %q does not match --expect-contract-sha %q", stmt.Predicate.ContractSHA256, opts.ExpectContractSHA))
	}

	repoVerified := false
	if strings.TrimSpace(opts.RepoDir) != "" {
		canonRepo, err := contract.CanonicalPath(opts.RepoDir)
		if err != nil {
			return VerifyResult{
				SchemaVersion: contract.SchemaVersion1,
				Status:        StatusError,
				Error:         fmt.Sprintf("resolve --repo %q: %v", opts.RepoDir, err),
				Timestamp:     now,
			}, ExitError
		}
		if info, err := os.Stat(canonRepo); err != nil || !info.IsDir() {
			return VerifyResult{
				SchemaVersion: contract.SchemaVersion1,
				Status:        StatusError,
				Error:         fmt.Sprintf("--repo %q is not an accessible directory", opts.RepoDir),
				Timestamp:     now,
			}, ExitError
		}
		exists, err := gitwt.CommitExists(ctx, canonRepo, subjCommit)
		if err != nil {
			return VerifyResult{
				SchemaVersion: contract.SchemaVersion1,
				Status:        StatusError,
				Error:         fmt.Sprintf("check commit %q in --repo: %v", subjCommit, err),
				Timestamp:     now,
			}, ExitError
		}
		if !exists {
			return invalid("receipt.commit_not_in_repo", fmt.Sprintf("commit %q not found in repository %q", subjCommit, canonRepo))
		}
		repoVerified = true
	}

	predCopy := stmt.Predicate
	return VerifyResult{
		SchemaVersion: contract.SchemaVersion1,
		Status:        StatusValid,
		KeyID:         matchedKeyID,
		SubjectCommit: subjCommit,
		PredicateType: stmt.PredicateType,
		Predicate:     &predCopy,
		RepoVerified:  repoVerified,
		Timestamp:     now,
	}, ExitValid
}

// FindEnclosingGitRepo walks up from path (after canonicalizing symlinks, including
// dangling symlinks) and returns the enclosing git repository root if path sits
// inside one, or "" if it resides outside any git working tree.
func FindEnclosingGitRepo(p string) (string, error) {
	canon, err := contract.CanonicalPath(p)
	if err != nil {
		return "", err
	}
	cur := canon
	for {
		dotGit := filepath.Join(cur, ".git")
		if _, err := os.Lstat(dotGit); err == nil {
			return cur, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", nil
		}
		cur = parent
	}
}

func writeFileSyncExclusive(absPath string, content []byte, fileMode, dirMode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(absPath), dirMode); err != nil {
		return err
	}
	f, err := os.OpenFile(absPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("file already exists (refusing to overwrite)")
		}
		return err
	}
	if err := f.Chmod(fileMode); err != nil {
		_ = f.Close()
		_ = os.Remove(absPath)
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		_ = os.Remove(absPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(absPath)
		return err
	}
	return f.Close()
}

// FormatKeyPairHuman renders a KeyPairResult for terminal display.
func FormatKeyPairHuman(res KeyPairResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Keygen:      %s (%s)\n", res.Status, res.Algorithm)
	fmt.Fprintf(&b, "Key ID:      %s\n", res.KeyID)
	fmt.Fprintf(&b, "Private key: %s (mode 0600)\n", res.PrivateKeyPath)
	fmt.Fprintf(&b, "Public key:  %s (mode 0644)\n", res.PublicKeyPath)
	return b.String()
}

// FormatVerifyHuman renders a VerifyResult for terminal display.
func FormatVerifyHuman(res VerifyResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Receipt:     %s\n", res.Status)
	if res.KeyID != "" {
		fmt.Fprintf(&b, "Key ID:      %s\n", res.KeyID)
	}
	if res.SubjectCommit != "" {
		fmt.Fprintf(&b, "Commit:      %s\n", res.SubjectCommit)
	}
	if res.Predicate != nil {
		fmt.Fprintf(&b, "Contract:    %s [%s]\n", res.Predicate.ContractName, shortHex(res.Predicate.ContractSHA256))
		fmt.Fprintf(&b, "Mode:        %s\n", res.Predicate.Mode)
		fmt.Fprintf(&b, "Base SHA:    %s\n", res.Predicate.BaseSHA)
		fmt.Fprintf(&b, "Diff SHA:    %s\n", res.Predicate.DiffSHA256)
		fmt.Fprintf(&b, "Promoted At: %s\n", res.Predicate.PromotedAt)
		if res.Predicate.CanaryVerifiedAt != "" {
			fmt.Fprintf(&b, "Canary At:   %s\n", res.Predicate.CanaryVerifiedAt)
		}
		fmt.Fprintf(&b, "Gates:       pass=%d fail=%d error=%d\n",
			res.Predicate.GatesSummary.Pass, res.Predicate.GatesSummary.Fail, res.Predicate.GatesSummary.Error)
	}
	if res.RepoVerified {
		b.WriteString("Repo Check:  commit present\n")
	}
	if res.Reason != "" {
		fmt.Fprintf(&b, "Reason:      %s\n", res.Reason)
	}
	if res.Error != "" {
		fmt.Fprintf(&b, "Error:       %s\n", res.Error)
	}
	return b.String()
}

func shortHex(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
