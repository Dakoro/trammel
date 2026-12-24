package ablation

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dakoro/trammel/internal/contract"
	"github.com/dakoro/trammel/internal/gitwt"
	"github.com/dakoro/trammel/internal/report"
)

// BlindItem represents one positional <condition:replicate:ref_or_diff> input.
type BlindItem struct {
	Condition string
	Replicate int
	RefOrDiff string
}

// ParseBlindItem parses a positional <condition:replicate:ref_or_diff> argument.
func ParseBlindItem(raw string) (BlindItem, error) {
	parts := strings.SplitN(raw, ":", 3)
	if len(parts) != 3 {
		return BlindItem{}, fmt.Errorf("invalid blind-diff input %q: expected <condition:replicate:ref_or_diff>", raw)
	}
	cond := strings.TrimSpace(parts[0])
	if cond == "" {
		return BlindItem{}, fmt.Errorf("invalid blind-diff input %q: empty condition", raw)
	}
	rep, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || rep < 1 {
		return BlindItem{}, fmt.Errorf("invalid blind-diff input %q: replicate must be an integer >= 1", raw)
	}
	refOrDiff := strings.TrimSpace(parts[2])
	if refOrDiff == "" {
		return BlindItem{}, fmt.Errorf("invalid blind-diff input %q: empty ref_or_diff", raw)
	}
	return BlindItem{
		Condition: cond,
		Replicate: rep,
		RefOrDiff: refOrDiff,
	}, nil
}

// ManifestEntry maps one anonymized candidate file back to its condition and replicate.
type ManifestEntry struct {
	CandidateID string `json:"candidate_id"`
	DiffFile    string `json:"diff_file"`
	DiffSHA256  string `json:"diff_sha256"`
	Condition   string `json:"condition"`
	Replicate   int    `json:"replicate"`
	Source      string `json:"source"`
}

// Manifest is the host-side secret mapping produced by `trammel blind-diff`
// and consumed by `trammel score`.
type Manifest struct {
	SchemaVersion int             `json:"schema_version"`
	CreatedAt     string          `json:"created_at"`
	Repo          string          `json:"repo"`
	BaseRef       string          `json:"base_ref"`
	BaseSHA       string          `json:"base_sha"`
	OutDir        string          `json:"out_dir"`
	Seed          int64           `json:"seed"`
	Entries       []ManifestEntry `json:"entries"`
}

// BlindDiffOptions configures an anonymized diff bundle generation run.
type BlindDiffOptions struct {
	RepoDir      string
	BaseRef      string
	OutDir       string
	ManifestPath string
	Seed         int64
	SeedSet      bool
	Items        []BlindItem
}

// BlindDiffResult is the safe public summary emitted by `trammel blind-diff`
// (it never reveals the secret condition/replicate mapping).
type BlindDiffResult struct {
	SchemaVersion int      `json:"schema_version"`
	BaseRef       string   `json:"base_ref"`
	BaseSHA       string   `json:"base_sha"`
	OutDir        string   `json:"out_dir"`
	ManifestPath  string   `json:"manifest_path"`
	Count         int      `json:"count"`
	CandidateIDs  []string `json:"candidate_ids"`
	Timestamp     string   `json:"timestamp"`
}

// RunBlindDiff extracts, anonymizes, shuffles, and writes blinded diffs into opts.OutDir,
// recording the secret mapping in opts.ManifestPath (strictly outside both repo and out).
func RunBlindDiff(ctx context.Context, opts BlindDiffOptions) (BlindDiffResult, error) {
	if strings.TrimSpace(opts.RepoDir) == "" {
		return BlindDiffResult{}, fmt.Errorf("--repo is required")
	}
	if strings.TrimSpace(opts.BaseRef) == "" {
		return BlindDiffResult{}, fmt.Errorf("--base is required")
	}
	if strings.TrimSpace(opts.OutDir) == "" {
		return BlindDiffResult{}, fmt.Errorf("--out is required")
	}
	if strings.TrimSpace(opts.ManifestPath) == "" {
		return BlindDiffResult{}, fmt.Errorf("--manifest is required")
	}
	if len(opts.Items) == 0 {
		return BlindDiffResult{}, fmt.Errorf("at least one <condition:replicate:ref_or_diff> input is required")
	}

	canonRepo, err := contract.CanonicalPath(opts.RepoDir)
	if err != nil {
		return BlindDiffResult{}, fmt.Errorf("resolve --repo: %w", err)
	}
	canonOut, err := contract.CanonicalPath(opts.OutDir)
	if err != nil {
		return BlindDiffResult{}, fmt.Errorf("resolve --out: %w", err)
	}
	canonManifest, err := contract.CanonicalPath(opts.ManifestPath)
	if err != nil {
		return BlindDiffResult{}, fmt.Errorf("resolve --manifest: %w", err)
	}

	if contract.IsPathWithin(canonRepo, canonManifest) || contract.IsPathWithin(canonManifest, canonRepo) {
		return BlindDiffResult{}, fmt.Errorf("security violation: --manifest (%q) must reside outside --repo (%q)", opts.ManifestPath, canonRepo)
	}
	if contract.IsPathWithin(canonOut, canonManifest) || contract.IsPathWithin(canonManifest, canonOut) {
		return BlindDiffResult{}, fmt.Errorf("security violation: --manifest (%q) must reside outside --out (%q)", opts.ManifestPath, canonOut)
	}

	// Reject duplicate (condition, replicate) pairs.
	seenPairs := make(map[string]struct{}, len(opts.Items))
	for _, it := range opts.Items {
		key := fmt.Sprintf("%s:%d", it.Condition, it.Replicate)
		if _, dup := seenPairs[key]; dup {
			return BlindDiffResult{}, fmt.Errorf("duplicate condition:replicate %q", key)
		}
		seenPairs[key] = struct{}{}
	}

	baseSHA, err := gitwt.ResolveRef(ctx, canonRepo, opts.BaseRef)
	if err != nil {
		return BlindDiffResult{}, err
	}

	type preparedItem struct {
		item       BlindItem
		anonymized []byte
		sha256     string
	}
	prepared := make([]preparedItem, len(opts.Items))
	for i, it := range opts.Items {
		raw, err := loadDiffForItem(ctx, canonRepo, baseSHA, it.RefOrDiff)
		if err != nil {
			return BlindDiffResult{}, fmt.Errorf("input %s:%d (%q): %w", it.Condition, it.Replicate, it.RefOrDiff, err)
		}
		anon := AnonymizeDiff(raw)
		prepared[i] = preparedItem{
			item:       it,
			anonymized: anon,
			sha256:     report.DiffSHA256(anon),
		}
	}

	seed := opts.Seed
	if !opts.SeedSet {
		seed, err = cryptoSeedInt64()
		if err != nil {
			return BlindDiffResult{}, fmt.Errorf("generate cryptographic seed: %w", err)
		}
	}

	rng := mathrand.New(mathrand.NewPCG(uint64(seed), uint64(seed)^0x9e3779b97f4a7c15))
	perm := rng.Perm(len(prepared))

	if err := os.MkdirAll(canonOut, 0o755); err != nil {
		return BlindDiffResult{}, fmt.Errorf("create --out directory %q: %w", canonOut, err)
	}
	if err := os.MkdirAll(filepath.Dir(canonManifest), 0o755); err != nil {
		return BlindDiffResult{}, fmt.Errorf("create --manifest parent dir: %w", err)
	}

	width := 2
	if nDigits := len(strconv.Itoa(len(prepared))); nDigits > width {
		width = nDigits
	}

	entries := make([]ManifestEntry, len(prepared))
	candIDs := make([]string, len(prepared))

	for pos, origIdx := range perm {
		p := prepared[origIdx]
		candID := fmt.Sprintf("cand-%0*d", width, pos+1)
		diffFile := candID + ".diff"
		dst := filepath.Join(canonOut, diffFile)

		if err := os.WriteFile(dst, p.anonymized, 0o644); err != nil {
			return BlindDiffResult{}, fmt.Errorf("write blinded diff %q: %w", dst, err)
		}

		candIDs[pos] = candID
		entries[pos] = ManifestEntry{
			CandidateID: candID,
			DiffFile:    diffFile,
			DiffSHA256:  p.sha256,
			Condition:   p.item.Condition,
			Replicate:   p.item.Replicate,
			Source:      p.item.RefOrDiff,
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	manifest := Manifest{
		SchemaVersion: contract.SchemaVersion1,
		CreatedAt:     now,
		Repo:          canonRepo,
		BaseRef:       opts.BaseRef,
		BaseSHA:       baseSHA,
		OutDir:        canonOut,
		Seed:          seed,
		Entries:       entries,
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return BlindDiffResult{}, fmt.Errorf("marshal manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')
	if err := os.WriteFile(canonManifest, manifestBytes, 0o600); err != nil {
		return BlindDiffResult{}, fmt.Errorf("write manifest %q: %w", canonManifest, err)
	}

	return BlindDiffResult{
		SchemaVersion: contract.SchemaVersion1,
		BaseRef:       opts.BaseRef,
		BaseSHA:       baseSHA,
		OutDir:        canonOut,
		ManifestPath:  canonManifest,
		Count:         len(entries),
		CandidateIDs:  candIDs,
		Timestamp:     now,
	}, nil
}

func loadDiffForItem(ctx context.Context, repoDir, baseSHA, refOrDiff string) ([]byte, error) {
	if info, err := os.Stat(refOrDiff); err == nil && !info.IsDir() {
		return gitwt.ExtractDiffFromFile(refOrDiff, nil)
	}
	return gitwt.ExtractDiffFromBranch(ctx, repoDir, baseSHA, refOrDiff)
}

func cryptoSeedInt64() (int64, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, err
	}
	return int64(binary.LittleEndian.Uint64(buf[:])), nil
}

// AnonymizeDiff strips identifying metadata headers from a unified diff or
// git format-patch / git show output (commit hashes, authors, branch names,
// format-patch envelopes/comments/footers, git index blob hashes, and file
// header timestamps) while preserving all unified diff hunks verbatim.
func AnonymizeDiff(raw []byte) []byte {
	normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	// Trim single trailing empty element produced by trailing newline.
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	start := -1
	for i, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			start = i
			break
		}
	}
	if start < 0 {
		for i := 0; i+1 < len(lines); i++ {
			if strings.HasPrefix(lines[i], "--- ") && strings.HasPrefix(lines[i+1], "+++ ") {
				start = i
				break
			}
		}
	}
	if start < 0 {
		return nil
	}

	out := make([]string, 0, len(lines)-start)
	inHunk := false
	inBinary := false
	oldRem := 0
	newRem := 0

	for i := start; i < len(lines); i++ {
		line := lines[i]

		if inHunk {
			if strings.HasPrefix(line, "@@ ") {
				if o, n, ok := parseHunkHeader(line); ok {
					oldRem, newRem = o, n
					out = append(out, stripHunkContextLabel(line))
					continue
				}
			}
			if oldRem > 0 || newRem > 0 {
				if strings.HasPrefix(line, `\ No newline at end of file`) {
					out = append(out, line)
					continue
				}
				if strings.HasPrefix(line, "+") {
					out = append(out, line)
					if newRem > 0 {
						newRem--
					}
					continue
				}
				if strings.HasPrefix(line, "-") {
					out = append(out, line)
					if oldRem > 0 {
						oldRem--
					}
					continue
				}
				if strings.HasPrefix(line, " ") || line == "" {
					out = append(out, line)
					if oldRem > 0 {
						oldRem--
					}
					if newRem > 0 {
						newRem--
					}
					continue
				}
			}
			inHunk = false
		}

		if inBinary {
			if strings.HasPrefix(line, "diff --git ") {
				inBinary = false
			} else if line == "-- " {
				// format-patch trailing signature.
				break
			} else {
				out = append(out, line)
				continue
			}
		}

		// Outside hunks: drop identifying git/format-patch metadata lines.
		if line == "-- " {
			// Standard git format-patch footer ("-- \n<git version>").
			break
		}
		if strings.HasPrefix(line, "index ") {
			// Strip git blob hashes ("index <old>..<new> [mode]").
			continue
		}
		if strings.HasPrefix(line, "From ") ||
			strings.HasPrefix(line, "From:") ||
			strings.HasPrefix(line, "Author:") ||
			strings.HasPrefix(line, "AuthorDate:") ||
			strings.HasPrefix(line, "Commit:") ||
			strings.HasPrefix(line, "CommitDate:") ||
			strings.HasPrefix(line, "Date:") ||
			strings.HasPrefix(line, "Subject:") ||
			strings.HasPrefix(line, "commit ") {
			continue
		}

		switch {
		case strings.HasPrefix(line, "diff --git "):
			out = append(out, line)
		case strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "+++ "):
			if tabIdx := strings.IndexByte(line, '\t'); tabIdx >= 0 {
				line = line[:tabIdx]
			}
			out = append(out, line)
		case strings.HasPrefix(line, "@@ "):
			if o, n, ok := parseHunkHeader(line); ok {
				inHunk = true
				oldRem, newRem = o, n
				out = append(out, stripHunkContextLabel(line))
			}
		case line == "GIT binary patch":
			inBinary = true
			out = append(out, line)
		case strings.HasPrefix(line, "old mode "),
			strings.HasPrefix(line, "new mode "),
			strings.HasPrefix(line, "deleted file mode "),
			strings.HasPrefix(line, "new file mode "),
			strings.HasPrefix(line, "copy from "),
			strings.HasPrefix(line, "copy to "),
			strings.HasPrefix(line, "rename from "),
			strings.HasPrefix(line, "rename to "),
			strings.HasPrefix(line, "similarity index "),
			strings.HasPrefix(line, "dissimilarity index "),
			strings.HasPrefix(line, "Binary files "):
			out = append(out, line)
		}
	}

	if len(out) == 0 {
		return nil
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// stripHunkContextLabel keeps the exact @@ -a,b +c,d @@ header while preserving line context.
func stripHunkContextLabel(line string) string {
	return line
}

func parseHunkHeader(line string) (int, int, bool) {
	if !strings.HasPrefix(line, "@@ ") {
		return 0, 0, false
	}
	end := strings.Index(line[3:], " @@")
	if end < 0 {
		return 0, 0, false
	}
	parts := strings.Fields(line[3 : 3+end])
	if len(parts) < 2 {
		return 0, 0, false
	}
	oldC, ok1 := parseRangeCount(parts[0], '-')
	newC, ok2 := parseRangeCount(parts[1], '+')
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return oldC, newC, true
}

func parseRangeCount(tok string, sign byte) (int, bool) {
	if len(tok) < 2 || tok[0] != sign {
		return 0, false
	}
	rest := tok[1:]
	if comma := strings.IndexByte(rest, ','); comma >= 0 {
		n, err := strconv.Atoi(rest[comma+1:])
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}
	if _, err := strconv.Atoi(rest); err != nil {
		return 0, false
	}
	return 1, true
}

// FormatBlindDiffHuman renders the safe public summary of `trammel blind-diff`.
func FormatBlindDiffHuman(res BlindDiffResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Blinded diffs written: %d\n", res.Count)
	fmt.Fprintf(&b, "Base:                  %s (%s)\n", res.BaseRef, shortHash(res.BaseSHA))
	fmt.Fprintf(&b, "Output dir:            %s\n", res.OutDir)
	fmt.Fprintf(&b, "Manifest:              %s (secret mapping, mode 0600)\n", res.ManifestPath)
	fmt.Fprintf(&b, "Candidates:            %s\n", strings.Join(res.CandidateIDs, ", "))
	return b.String()
}

func shortHash(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
