package attest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dakoro/trammel/internal/gates"
	"github.com/dakoro/trammel/internal/report"
)

func initGitRepoWithCommit(t *testing.T, content string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-b", "main")
	run("config", "user.email", "test@trammel.local")
	run("config", "user.name", "Trammel Test")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "a.txt")
	run("commit", "-m", "initial")
	return dir, run("rev-parse", "HEAD")
}

func TestKeygenSignVerifyTamperAndRepoChecks(t *testing.T) {
	ctx := context.Background()
	hostDir := t.TempDir()
	privPath := filepath.Join(hostDir, "keys", "signing.pem")
	pubPath := filepath.Join(hostDir, "keys", "signing.pub.pem")

	kp, err := GenerateKeyPair(privPath, pubPath)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if len(kp.KeyID) != 16 {
		t.Fatalf("expected 16-hex keyid, got %q", kp.KeyID)
	}
	privInfo, err := os.Stat(privPath)
	if err != nil || privInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected private key mode 0600, got %v err=%v", privInfo.Mode().Perm(), err)
	}
	pubInfo, err := os.Stat(pubPath)
	if err != nil || pubInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected public key mode 0644, got %v err=%v", pubInfo.Mode().Perm(), err)
	}

	// Refuse overwrite on second GenerateKeyPair call.
	if _, err := GenerateKeyPair(privPath, pubPath); err == nil {
		t.Fatalf("expected overwrite refusal on existing key paths")
	}

	// Verify strict PAE format.
	pae := PAE(DSSEPayloadType, []byte(`{"ok":true}`))
	wantPAE := "DSSEv1 28 application/vnd.in-toto+json 11 {\"ok\":true}"
	if string(pae) != wantPAE {
		t.Fatalf("PAE mismatch:\ngot:  %q\nwant: %q", string(pae), wantPAE)
	}

	repoDir, commitSHA := initGitRepoWithCommit(t, "v1\n")

	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey: %v", err)
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}

	verdict := &report.Verdict{
		Gates: []gates.Result{
			{Name: "scope", Status: gates.StatusPass},
			{Name: "static", Status: gates.StatusPass},
			{Name: "held_out", Status: gates.StatusPass, Summary: "SECRET_HELD_OUT_NEVER_IN_RECEIPT"},
		},
	}

	stmt, err := BuildPromoteStatement(PromotePredicate{
		TrammelVersion:   "0.4.1",
		PromotionID:      "promo-123",
		PromotedAt:       "2026-12-29T17:00:00Z",
		ContractName:     "demo",
		ContractSHA256:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		BaseSHA:          "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		NewSHA:           commitSHA,
		DiffSHA256:       "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		Mode:             "commit",
		CanaryVerifiedAt: "2026-12-29T16:50:00Z",
		GatesSummary:     BuildGatesSummary(verdict),
	})
	if err != nil {
		t.Fatalf("BuildPromoteStatement: %v", err)
	}

	env, err := SignStatement(stmt, priv)
	if err != nil {
		t.Fatalf("SignStatement: %v", err)
	}

	receiptPath := filepath.Join(hostDir, "receipts", "promo.intoto.json")
	if err := WriteReceipt(receiptPath, env); err != nil {
		t.Fatalf("WriteReceipt: %v", err)
	}
	rInfo, err := os.Stat(receiptPath)
	if err != nil || rInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected receipt mode 0600, got %v err=%v", rInfo.Mode().Perm(), err)
	}

	// Ensure no held_out secret string leaked into the receipt payload.
	rawReceipt, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	decodedPayload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(decodedPayload), "SECRET_HELD_OUT") {
		t.Fatalf("receipt payload leaked held_out details: %s", string(decodedPayload))
	}

	// 1. Valid verification with repo + expect-commit + expect-contract-sha.
	res, code := VerifyReceipt(ctx, receiptPath, pubPath, VerifyOptions{
		RepoDir:           repoDir,
		ExpectCommit:      commitSHA,
		ExpectContractSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	})
	if code != ExitValid || res.Status != StatusValid || !res.RepoVerified {
		t.Fatalf("expected valid receipt, got code=%d res=%+v", code, res)
	}
	if res.Predicate == nil || res.Predicate.GatesSummary.Pass != 3 || res.Predicate.CanaryVerifiedAt != "2026-12-29T16:50:00Z" {
		t.Fatalf("unexpected verified predicate: %+v", res.Predicate)
	}

	// 2. Single-byte tamper in payload must be rejected with exit 1.
	{
		tamperedPayload := append([]byte(nil), decodedPayload...)
		tamperedPayload[len(tamperedPayload)-2] ^= 0x01
		badEnv := env
		badEnv.Payload = base64.StdEncoding.EncodeToString(tamperedPayload)
		badBytes, _ := json.Marshal(badEnv)
		_, code := VerifyEnvelopeBytes(ctx, badBytes, pub, VerifyOptions{})
		if code != ExitInvalid {
			t.Fatalf("expected ExitInvalid (1) on 1-byte payload tamper, got %d", code)
		}
	}

	// 3. Single-byte tamper in signature must be rejected with exit 1.
	{
		sigBytes, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
		if err != nil {
			t.Fatal(err)
		}
		sigBytes[0] ^= 0x80
		badEnv := env
		badEnv.Signatures = []DSSESignature{{
			KeyID: env.Signatures[0].KeyID,
			Sig:   base64.StdEncoding.EncodeToString(sigBytes),
		}}
		badBytes, _ := json.Marshal(badEnv)
		_, code := VerifyEnvelopeBytes(ctx, badBytes, pub, VerifyOptions{})
		if code != ExitInvalid {
			t.Fatalf("expected ExitInvalid (1) on 1-byte signature tamper, got %d", code)
		}
	}

	// 4. Commit absent from another git repo -> ExitInvalid (1).
	{
		otherRepo, _ := initGitRepoWithCommit(t, "different-repo-v2\n")
		res, code := VerifyEnvelopeBytes(ctx, rawReceipt, pub, VerifyOptions{RepoDir: otherRepo})
		if code != ExitInvalid || res.Reason != "receipt.commit_not_in_repo" {
			t.Fatalf("expected receipt.commit_not_in_repo (1), got code=%d res=%+v", code, res)
		}
	}

	// 5. Wrong public key -> ExitInvalid (1).
	{
		_, otherPubPath := filepath.Join(hostDir, "other.pem"), filepath.Join(hostDir, "other.pub.pem")
		if _, err := GenerateKeyPair(filepath.Join(hostDir, "other.pem"), otherPubPath); err != nil {
			t.Fatal(err)
		}
		_, code := VerifyReceipt(ctx, receiptPath, otherPubPath, VerifyOptions{})
		if code != ExitInvalid {
			t.Fatalf("expected ExitInvalid (1) with wrong public key, got %d", code)
		}
	}

	// 6. Missing receipt or invalid PEM -> ExitError (2).
	if _, code := VerifyReceipt(ctx, filepath.Join(hostDir, "nope.json"), pubPath, VerifyOptions{}); code != ExitError {
		t.Fatalf("expected ExitError (2) on missing receipt, got %d", code)
	}

	// 7. FindEnclosingGitRepo detects direct path and dangling symlink into repo.
	if root, err := FindEnclosingGitRepo(filepath.Join(repoDir, "sub", "key.pem")); err != nil || root == "" {
		t.Fatalf("expected FindEnclosingGitRepo to detect path inside repo, got root=%q err=%v", root, err)
	}
	dangling := filepath.Join(hostDir, "dangling.pem")
	if err := os.Symlink(filepath.Join(repoDir, "future_key.pem"), dangling); err != nil {
		t.Fatal(err)
	}
	if root, err := FindEnclosingGitRepo(dangling); err != nil || root == "" {
		t.Fatalf("expected FindEnclosingGitRepo to detect dangling symlink into repo, got root=%q err=%v", root, err)
	}
	if root, err := FindEnclosingGitRepo(filepath.Join(hostDir, "safe.pem")); err != nil || root != "" {
		t.Fatalf("expected safe host path outside repo, got root=%q err=%v", root, err)
	}
}
