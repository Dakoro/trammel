package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// LoadOptions specifies CLI overrides applied during contract loading.
type LoadOptions struct {
	RepoOverride    string
	BaseRefOverride string
}

// Load parses, strictly validates, checks host/workspace separation, and computes
// the canonical SHA-256 of a trammel.toml contract.
func Load(contractPath string, opts LoadOptions) (*Contract, error) {
	if contractPath == "" {
		return nil, fmt.Errorf("contract path is required")
	}

	absContract, err := filepath.Abs(contractPath)
	if err != nil {
		return nil, fmt.Errorf("resolve contract path: %w", err)
	}
	info, err := os.Stat(absContract)
	if err != nil {
		return nil, fmt.Errorf("stat contract %q: %w", absContract, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("contract path %q is a directory", absContract)
	}

	var c Contract
	md, err := toml.DecodeFile(absContract, &c)
	if err != nil {
		return nil, fmt.Errorf("parse contract TOML %q: %w", absContract, err)
	}

	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		sort.Strings(keys)
		return nil, fmt.Errorf("unknown key(s) in contract %q: %s", absContract, strings.Join(keys, ", "))
	}

	c.ContractPath = absContract
	c.ContractDir = filepath.Dir(absContract)

	if opts.RepoOverride != "" {
		absRepo, err := filepath.Abs(opts.RepoOverride)
		if err != nil {
			return nil, fmt.Errorf("resolve --repo %q: %w", opts.RepoOverride, err)
		}
		c.ResolvedRepo = filepath.Clean(absRepo)
	} else if c.Repo != "" {
		c.ResolvedRepo = resolveRelativeTo(c.ContractDir, c.Repo)
	}

	if opts.BaseRefOverride != "" {
		c.BaseRef = opts.BaseRefOverride
	}

	if err := validateAndFinalize(&c); err != nil {
		return nil, err
	}

	return &c, nil
}

func resolveRelativeTo(baseDir, target string) string {
	if filepath.IsAbs(target) {
		return filepath.Clean(target)
	}
	return filepath.Clean(filepath.Join(baseDir, target))
}

func validateAndFinalize(c *Contract) error {
	if c.SchemaVersion != SchemaVersion1 {
		return fmt.Errorf("unsupported schema_version %d (expected %d)", c.SchemaVersion, SchemaVersion1)
	}
	if strings.TrimSpace(c.Name) == "" {
		return fmt.Errorf("contract name is required")
	}
	if c.ResolvedRepo == "" {
		return fmt.Errorf("repo must be configured in contract or provided via --repo")
	}
	if strings.TrimSpace(c.BaseRef) == "" {
		return fmt.Errorf("base_ref must be configured in contract or provided via --base")
	}

	canonRepo, err := CanonicalPath(c.ResolvedRepo)
	if err != nil {
		return fmt.Errorf("canonicalize repo path %q: %w", c.ResolvedRepo, err)
	}
	c.CanonicalRepo = canonRepo

	// Scope validation.
	if c.Scope.MaxFilesChanged < 0 {
		return fmt.Errorf("scope.max_files_changed cannot be negative (%d)", c.Scope.MaxFilesChanged)
	}
	if c.Scope.MaxNetLOC < 0 {
		return fmt.Errorf("scope.max_net_loc cannot be negative (%d)", c.Scope.MaxNetLOC)
	}
	for _, g := range c.Scope.AllowWrite {
		if err := ValidateGlob(g); err != nil {
			return fmt.Errorf("scope.allow_write: %w", err)
		}
	}
	for _, g := range c.Scope.DenyWrite {
		if err := ValidateGlob(g); err != nil {
			return fmt.Errorf("scope.deny_write: %w", err)
		}
	}

	// Env validation.
	for _, name := range c.Env.Passthrough {
		if !validEnvName(name) {
			return fmt.Errorf("invalid env.passthrough variable name %q", name)
		}
	}
	for k := range c.Env.Set {
		if !validEnvName(k) {
			return fmt.Errorf("invalid env.set variable name %q", k)
		}
	}

	// Static regex rules.
	staticIDs := make(map[string]struct{})
	for i := range c.Gates.Static.Regex {
		r := &c.Gates.Static.Regex[i]
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("gates.static.regex[%d]: id is required", i)
		}
		if _, dup := staticIDs[r.ID]; dup {
			return fmt.Errorf("gates.static: duplicate rule id %q", r.ID)
		}
		staticIDs[r.ID] = struct{}{}
		if len(r.AppliesTo) == 0 {
			return fmt.Errorf("gates.static.regex[%q]: applies_to must have at least one glob", r.ID)
		}
		for _, g := range r.AppliesTo {
			if err := ValidateGlob(g); err != nil {
				return fmt.Errorf("gates.static.regex[%q].applies_to: %w", r.ID, err)
			}
		}
		if r.Forbid == "" {
			return fmt.Errorf("gates.static.regex[%q]: forbid regex is required", r.ID)
		}
		if !ValidSeverity(r.Severity) {
			return fmt.Errorf("gates.static.regex[%q]: severity must be %q or %q (got %q)",
				r.ID, SeverityBlocking, SeverityAdvisory, r.Severity)
		}
		compiled, err := regexp.Compile(r.Forbid)
		if err != nil {
			return fmt.Errorf("gates.static.regex[%q]: invalid RE2 regex %q: %w", r.ID, r.Forbid, err)
		}
		r.Compiled = compiled
	}

	// Static command rules.
	if err := validateStaticCommands(c.Gates.Static.Commands, staticIDs); err != nil {
		return err
	}

	// Frozen command rules.
	frozenIDs := make(map[string]struct{})
	if err := validateCommandRules("gates.frozen", c.Gates.Frozen, frozenIDs); err != nil {
		return err
	}

	// Held-out gate validation and host/workspace physical separation.
	if c.Gates.HeldOut.Disclosure == "" {
		c.Gates.HeldOut.Disclosure = DisclosureSummary
	}
	if !ValidDisclosure(c.Gates.HeldOut.Disclosure) {
		return fmt.Errorf("gates.held_out.disclosure must be one of opaque, summary, ladder, full (got %q)", c.Gates.HeldOut.Disclosure)
	}
	if c.Gates.HeldOut.MaxQueriesPerTask < 0 {
		return fmt.Errorf("gates.held_out.max_queries_per_task cannot be negative (%d)", c.Gates.HeldOut.MaxQueriesPerTask)
	}
	if !ValidBudgetAction(c.Gates.HeldOut.OnBudgetExceeded) {
		return fmt.Errorf("gates.held_out.on_budget_exceeded must be %q or %q (got %q)",
			BudgetActionBlock, BudgetActionOpaque, c.Gates.HeldOut.OnBudgetExceeded)
	}
	if c.Gates.HeldOut.IsConfigured() {
		if strings.TrimSpace(c.Gates.HeldOut.HostDir) == "" {
			return fmt.Errorf("gates.held_out.host_dir is required when held_out is configured")
		}
		if strings.TrimSpace(c.Gates.HeldOut.MountTo) == "" {
			return fmt.Errorf("gates.held_out.mount_to is required when held_out is configured")
		}
		if len(c.Gates.HeldOut.Commands) == 0 {
			return fmt.Errorf("gates.held_out.commands must have at least one command when held_out is configured")
		}
		if err := ValidateSafeRelPath(c.Gates.HeldOut.MountTo); err != nil {
			return fmt.Errorf("gates.held_out.mount_to %q: %w", c.Gates.HeldOut.MountTo, err)
		}
		c.Gates.HeldOut.MountTo = NormalizeRelPath(c.Gates.HeldOut.MountTo)

		heldOutIDs := make(map[string]struct{})
		if err := validateCommandRules("gates.held_out.commands", c.Gates.HeldOut.Commands, heldOutIDs); err != nil {
			return err
		}

		resolvedHostDir := resolveRelativeTo(c.ContractDir, c.Gates.HeldOut.HostDir)
		info, err := os.Stat(resolvedHostDir)
		if err != nil {
			return fmt.Errorf("gates.held_out.host_dir %q: %w", resolvedHostDir, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("gates.held_out.host_dir %q is not a directory", resolvedHostDir)
		}

		canonHostDir, err := filepath.EvalSymlinks(resolvedHostDir)
		if err != nil {
			return fmt.Errorf("canonicalize gates.held_out.host_dir %q: %w", resolvedHostDir, err)
		}
		canonHostDir = filepath.Clean(canonHostDir)

		if IsPathWithin(c.CanonicalRepo, canonHostDir) {
			return fmt.Errorf("security violation: gates.held_out.host_dir (%q -> %q) must not reside inside repo (%q)",
				c.Gates.HeldOut.HostDir, canonHostDir, c.CanonicalRepo)
		}
		if IsPathWithin(canonHostDir, c.CanonicalRepo) {
			return fmt.Errorf("security violation: repo (%q) must not reside inside gates.held_out.host_dir (%q)",
				c.CanonicalRepo, canonHostDir)
		}

		c.ResolvedHostDir = resolvedHostDir
		c.CanonicalHostDir = canonHostDir

		treeHash, err := hashHostDir(canonHostDir)
		if err != nil {
			return fmt.Errorf("hash gates.held_out.host_dir %q: %w", canonHostDir, err)
		}
		c.HeldOutTreeSHA256 = treeHash
	}

	// Metrics gate validation.
	if err := validateMetricsGate(&c.Gates.Metrics); err != nil {
		return err
	}

	// Sandbox validation (runs after repo & held_out canonicalization so
	// extra_ro_mounts can be checked against both CanonicalRepo and CanonicalHostDir).
	if c.Sandbox != nil {
		if err := validateSandbox(c); err != nil {
			return err
		}
	}

	// Canaries validation.
	canaryNames := make(map[string]struct{})
	for i, cn := range c.Canaries {
		if strings.TrimSpace(cn.Name) == "" {
			return fmt.Errorf("canaries[%d]: name is required", i)
		}
		if _, dup := canaryNames[cn.Name]; dup {
			return fmt.Errorf("canaries: duplicate canary name %q", cn.Name)
		}
		canaryNames[cn.Name] = struct{}{}

		if !ValidCanaryExpect(cn.Expect) {
			return fmt.Errorf("canaries[%q]: expect must be %q or %q (got %q)",
				cn.Name, CanaryExpectFail, CanaryExpectPass, cn.Expect)
		}
		if cn.Expect == CanaryExpectPass {
			if strings.TrimSpace(cn.ExpectGateFail) != "" {
				return fmt.Errorf("canaries[%q]: expect_gate_fail must be empty when expect is %q", cn.Name, CanaryExpectPass)
			}
			if strings.TrimSpace(cn.ExpectRuleID) != "" {
				return fmt.Errorf("canaries[%q]: expect_rule_id must be empty when expect is %q", cn.Name, CanaryExpectPass)
			}
		} else {
			if !ValidGateName(cn.ExpectGateFail) {
				return fmt.Errorf("canaries[%q]: invalid expect_gate_fail %q", cn.Name, cn.ExpectGateFail)
			}
		}
		if err := validateMutation(cn.Name, cn.Mutation); err != nil {
			return err
		}
	}

	// Compute canonical contract SHA-256.
	digest, err := computeContractSHA256(c)
	if err != nil {
		return fmt.Errorf("compute contract_sha256: %w", err)
	}
	c.SHA256 = digest
	return nil
}

func validateMetricsGate(mg *MetricsGate) error {
	seen := make(map[string]struct{}, len(mg.Commands))
	for i := range mg.Commands {
		mc := &mg.Commands[i]
		if strings.TrimSpace(mc.ID) == "" {
			return fmt.Errorf("gates.metrics.commands[%d]: id is required", i)
		}
		if _, dup := seen[mc.ID]; dup {
			return fmt.Errorf("gates.metrics.commands: duplicate rule id %q", mc.ID)
		}
		seen[mc.ID] = struct{}{}

		if len(mc.Cmd) == 0 || strings.TrimSpace(mc.Cmd[0]) == "" {
			return fmt.Errorf("gates.metrics.commands[%q]: cmd must have at least one non-empty argument", mc.ID)
		}
		if mc.Timeout.Set && mc.Timeout.Duration <= 0 {
			return fmt.Errorf("gates.metrics.commands[%q]: timeout must be positive (got %s)", mc.ID, mc.Timeout.Duration)
		}
		if !mc.Timeout.Set {
			mc.Timeout.Duration = DefaultCommandTimeout
		}

		hasJSON := strings.TrimSpace(mc.JSONPath) != ""
		hasRegex := strings.TrimSpace(mc.ParseRegex) != ""
		if hasJSON == hasRegex {
			return fmt.Errorf("gates.metrics.commands[%q]: exactly one of json_path or parse_regex is required", mc.ID)
		}
		if hasJSON {
			if err := validateJSONPath(mc.JSONPath); err != nil {
				return fmt.Errorf("gates.metrics.commands[%q].json_path: %w", mc.ID, err)
			}
		}
		if hasRegex {
			compiled, err := regexp.Compile(mc.ParseRegex)
			if err != nil {
				return fmt.Errorf("gates.metrics.commands[%q]: invalid RE2 parse_regex %q: %w", mc.ID, mc.ParseRegex, err)
			}
			if compiled.NumSubexp() < 1 {
				return fmt.Errorf("gates.metrics.commands[%q]: parse_regex %q must define at least one capturing group", mc.ID, mc.ParseRegex)
			}
			mc.CompiledRegex = compiled
		}

		if !ValidMetricDirection(mc.Direction) {
			return fmt.Errorf("gates.metrics.commands[%q]: direction must be %q or %q (got %q)",
				mc.ID, DirectionHigherIsBetter, DirectionLowerIsBetter, mc.Direction)
		}
		if math.IsNaN(mc.MinGain) || math.IsInf(mc.MinGain, 0) || mc.MinGain < 0 {
			return fmt.Errorf("gates.metrics.commands[%q]: min_gain must be a finite number >= 0 (got %v)", mc.ID, mc.MinGain)
		}
		if math.IsNaN(mc.MaxRegression) || math.IsInf(mc.MaxRegression, 0) || mc.MaxRegression < 0 {
			return fmt.Errorf("gates.metrics.commands[%q]: max_regression must be a finite number >= 0 (got %v)", mc.ID, mc.MaxRegression)
		}
	}
	return nil
}

func validateJSONPath(p string) error {
	if strings.TrimSpace(p) != p {
		return fmt.Errorf("json_path %q must not have leading/trailing whitespace", p)
	}
	segs := strings.Split(p, ".")
	for _, seg := range segs {
		if seg == "" {
			return fmt.Errorf("json_path %q contains an empty segment", p)
		}
	}
	return nil
}

func validateStaticCommands(rules []StaticCommand, seen map[string]struct{}) error {
	for i := range rules {
		r := &rules[i]
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("gates.static.commands[%d]: id is required", i)
		}
		if _, dup := seen[r.ID]; dup {
			return fmt.Errorf("gates.static.commands: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = struct{}{}

		if len(r.Cmd) == 0 || strings.TrimSpace(r.Cmd[0]) == "" {
			return fmt.Errorf("gates.static.commands[%q]: cmd must have at least one non-empty argument", r.ID)
		}
		if r.Timeout.Set && r.Timeout.Duration <= 0 {
			return fmt.Errorf("gates.static.commands[%q]: timeout must be positive (got %s)", r.ID, r.Timeout.Duration)
		}
		if !r.Timeout.Set {
			r.Timeout.Duration = DefaultCommandTimeout
		}
		if !ValidSeverity(r.Severity) {
			return fmt.Errorf("gates.static.commands[%q]: severity must be %q or %q (got %q)",
				r.ID, SeverityBlocking, SeverityAdvisory, r.Severity)
		}
		if !ValidStaticOutputFormat(r.OutputFormat) {
			return fmt.Errorf("gates.static.commands[%q]: output_format must be %q or %q (got %q)",
				r.ID, StaticOutputText, StaticOutputSARIF, r.OutputFormat)
		}
	}
	return nil
}

func validateCommandRules(section string, rules []CommandRule, seen map[string]struct{}) error {
	for i := range rules {
		r := &rules[i]
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("%s[%d]: id is required", section, i)
		}
		if _, dup := seen[r.ID]; dup {
			return fmt.Errorf("%s: duplicate rule id %q", section, r.ID)
		}
		seen[r.ID] = struct{}{}

		if len(r.Cmd) == 0 || strings.TrimSpace(r.Cmd[0]) == "" {
			return fmt.Errorf("%s[%q]: cmd must have at least one non-empty argument", section, r.ID)
		}
		if r.Timeout.Set && r.Timeout.Duration <= 0 {
			return fmt.Errorf("%s[%q]: timeout must be positive (got %s)", section, r.ID, r.Timeout.Duration)
		}
		if !r.Timeout.Set {
			r.Timeout.Duration = DefaultCommandTimeout
		}
	}
	return nil
}

func validateMutation(name string, m Mutation) error {
	switch m.Kind {
	case MutationAppendFile:
		if err := ValidateSafeRelPath(m.Path); err != nil {
			return fmt.Errorf("canaries[%q].mutation.path: %w", name, err)
		}
		if m.Content == "" {
			return fmt.Errorf("canaries[%q].mutation.content is required for %s", name, m.Kind)
		}
	case MutationReplaceFile:
		if err := ValidateSafeRelPath(m.Path); err != nil {
			return fmt.Errorf("canaries[%q].mutation.path: %w", name, err)
		}
	case MutationDeleteFile:
		if err := ValidateSafeRelPath(m.Path); err != nil {
			return fmt.Errorf("canaries[%q].mutation.path: %w", name, err)
		}
	case MutationAddSymlink:
		if err := ValidateSafeRelPath(m.Path); err != nil {
			return fmt.Errorf("canaries[%q].mutation.path: %w", name, err)
		}
		if m.Target == "" {
			return fmt.Errorf("canaries[%q].mutation.target is required for %s", name, m.Kind)
		}
	case MutationPatch:
		if strings.TrimSpace(m.Content) == "" {
			return fmt.Errorf("canaries[%q].mutation.content is required for patch", name)
		}
	default:
		return fmt.Errorf("canaries[%q]: unsupported mutation.kind %q", name, m.Kind)
	}
	return nil
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '=' || c == '\x00' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			return false
		}
	}
	return true
}

// ValidateSafeRelPath ensures a path is a clean relative repository path that
// cannot traverse upwards or target .git metadata.
func ValidateSafeRelPath(p string) error {
	if p == "" {
		return fmt.Errorf("path cannot be empty")
	}
	if strings.ContainsRune(p, '\x00') {
		return fmt.Errorf("path contains NUL byte")
	}
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) {
		return fmt.Errorf("path must be relative")
	}
	slashed := filepath.ToSlash(p)
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return fmt.Errorf("path traversal ('..') is forbidden")
		}
	}
	cleaned := path.Clean(slashed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("path %q escapes repository root", p)
	}
	if cleaned == ".git" || strings.HasPrefix(cleaned, ".git/") {
		return fmt.Errorf("path %q targets .git directory", p)
	}
	return nil
}

// CanonicalPath resolves symlinks for an existing path, dangling symlinks,
// or the deepest existing ancestor when the leaf does not yet exist.
func CanonicalPath(p string) (string, error) {
	return canonicalPathDepth(p, 0)
}

func canonicalPathDepth(p string, depth int) (string, error) {
	const maxSymlinkHops = 40
	if depth > maxSymlinkHops {
		return "", fmt.Errorf("too many symbolic links while resolving %q", p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), nil
	}
	// Walk up to the nearest existing ancestor, resolving dangling symlinks along the way.
	var tail []string
	cur := abs
	for {
		if info, lerr := os.Lstat(cur); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			target, rerr := os.Readlink(cur)
			if rerr != nil {
				return "", rerr
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}
			for i := len(tail) - 1; i >= 0; i-- {
				target = filepath.Join(target, tail[i])
			}
			return canonicalPathDepth(target, depth+1)
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
	}
}

// IsPathWithin reports whether target is equal to parent or strictly inside parent.
// Both paths should be canonical absolute paths.
func IsPathWithin(parent, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(parent), filepath.Clean(target))
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func hashHostDir(rootDir string) (string, error) {
	type entry struct {
		rel   string
		isDir bool
		size  int64
		hash  string
	}
	var entries []entry

	err := filepath.WalkDir(rootDir, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if fullPath == rootDir {
			return nil
		}
		rel, err := filepath.Rel(rootDir, fullPath)
		if err != nil {
			return err
		}
		relPosix := filepath.ToSlash(rel)

		typ := d.Type()
		if typ&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %q is forbidden inside held_out host_dir", relPosix)
		}
		if d.IsDir() {
			entries = append(entries, entry{rel: relPosix, isDir: true})
			return nil
		}
		if !typ.IsRegular() {
			return fmt.Errorf("non-regular file %q is forbidden inside held_out host_dir", relPosix)
		}
		f, err := os.Open(fullPath)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		entries = append(entries, entry{
			rel:  relPosix,
			size: n,
			hash: hex.EncodeToString(h.Sum(nil)),
		})
		return nil
	})
	if err != nil {
		return "", err
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].rel < entries[j].rel
	})

	treeHasher := sha256.New()
	for _, e := range entries {
		if e.isDir {
			_, _ = io.WriteString(treeHasher, "D:"+e.rel+"\n")
		} else {
			_, _ = io.WriteString(treeHasher, "F:"+e.rel+"\x00"+strconv.FormatInt(e.size, 10)+"\x00"+e.hash+"\n")
		}
	}
	return hex.EncodeToString(treeHasher.Sum(nil)), nil
}

type canonicalContract struct {
	SchemaVersion int            `json:"schema_version"`
	Name          string         `json:"name"`
	Sandbox       *SandboxConfig `json:"sandbox,omitempty"`
	Scope         Scope          `json:"scope"`
	Env           Env            `json:"env"`
	Gates         Gates          `json:"gates"`
	Canaries      []Canary       `json:"canaries"`
}

type canonicalPayload struct {
	Contract          canonicalContract `json:"contract"`
	HeldOutTreeSHA256 string            `json:"held_out_tree_sha256"`
}

func computeContractSHA256(c *Contract) (string, error) {
	// encoding/json emits struct fields in declaration order and sorts map keys lexicographically.
	// Repo and BaseRef are intentionally excluded so --repo/--base CLI overrides or CI paths
	// do not alter contract_sha256; exact target coordinates are recorded in verdict base_ref/base_sha.
	payload := canonicalPayload{
		Contract: canonicalContract{
			SchemaVersion: c.SchemaVersion,
			Name:          c.Name,
			Sandbox:       c.Sandbox,
			Scope:         c.Scope,
			Env:           c.Env,
			Gates:         c.Gates,
			Canaries:      c.Canaries,
		},
		HeldOutTreeSHA256: c.HeldOutTreeSHA256,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func validateSandbox(c *Contract) error {
	sb := c.Sandbox
	if sb.Driver != "" && !ValidSandboxDriver(sb.Driver) {
		return fmt.Errorf("sandbox.driver must be local, docker, podman, apple-container, or openshell (got %q)", sb.Driver)
	}
	if sb.Network != "" && !ValidSandboxNetwork(sb.Network) {
		return fmt.Errorf("sandbox.network must be none or host (got %q)", sb.Network)
	}
	effDriver := sb.EffectiveDriver()
	if (effDriver == SandboxDriverDocker || effDriver == SandboxDriverPodman || effDriver == SandboxDriverAppleContainer) && strings.TrimSpace(sb.Image) == "" {
		return fmt.Errorf("sandbox.image is required when sandbox.driver is %q", effDriver)
	}

	effectiveWorkdir := sb.EffectiveWorkdir()
	if sb.Workdir != "" {
		if err := validateCleanContainerAbsPath("sandbox.workdir", sb.Workdir); err != nil {
			return err
		}
		effectiveWorkdir = sb.Workdir
	}

	if strings.ContainsAny(sb.CPUs, "\x00\r\n") {
		return fmt.Errorf("sandbox.cpus contains invalid control characters")
	}
	if strings.ContainsAny(sb.Memory, "\x00\r\n") {
		return fmt.Errorf("sandbox.memory contains invalid control characters")
	}

	var heldOutContainerMount string
	if c.Gates.HeldOut.IsConfigured() {
		heldOutContainerMount = path.Join(effectiveWorkdir, c.Gates.HeldOut.MountTo)
	}

	seenTargets := make(map[string]struct{}, len(sb.ExtraROMounts))
	resolvedMounts := make([]MountPair, 0, len(sb.ExtraROMounts))
	for i, raw := range sb.ExtraROMounts {
		parts := strings.Split(raw, ":")
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("sandbox.extra_ro_mounts[%d] %q: expected <host_path>:<container_path>", i, raw)
		}
		rawHost := parts[0]
		containerPath := parts[1]
		if strings.ContainsRune(rawHost, '\x00') {
			return fmt.Errorf("sandbox.extra_ro_mounts[%d]: host_path contains NUL byte", i)
		}
		if err := validateCleanContainerAbsPath(fmt.Sprintf("sandbox.extra_ro_mounts[%d] container_path", i), containerPath); err != nil {
			return err
		}
		if containerPath == effectiveWorkdir {
			return fmt.Errorf("sandbox.extra_ro_mounts[%d]: container_path %q must not equal sandbox.workdir (%q)", i, containerPath, effectiveWorkdir)
		}
		if heldOutContainerMount != "" && containerPath == heldOutContainerMount {
			return fmt.Errorf("sandbox.extra_ro_mounts[%d]: container_path %q collides with held_out mount target", i, containerPath)
		}
		if _, dup := seenTargets[containerPath]; dup {
			return fmt.Errorf("sandbox.extra_ro_mounts[%d]: duplicate container_path %q", i, containerPath)
		}
		seenTargets[containerPath] = struct{}{}

		hostResolved, err := expandHostMountPath(c.ContractDir, rawHost)
		if err != nil {
			return fmt.Errorf("sandbox.extra_ro_mounts[%d]: resolve host_path %q: %w", i, rawHost, err)
		}
		canonHost, err := CanonicalPath(hostResolved)
		if err != nil {
			return fmt.Errorf("sandbox.extra_ro_mounts[%d]: canonicalize host_path %q: %w", i, rawHost, err)
		}

		// Security invariant: extra_ro_mounts must never expose repo or held_out.host_dir.
		if IsPathWithin(c.CanonicalRepo, canonHost) || IsPathWithin(canonHost, c.CanonicalRepo) {
			return fmt.Errorf("security violation: sandbox.extra_ro_mounts[%d] host_path (%q -> %q) must not overlap repo (%q)",
				i, rawHost, canonHost, c.CanonicalRepo)
		}
		if c.CanonicalHostDir != "" && (IsPathWithin(c.CanonicalHostDir, canonHost) || IsPathWithin(canonHost, c.CanonicalHostDir)) {
			return fmt.Errorf("security violation: sandbox.extra_ro_mounts[%d] host_path (%q) must not overlap gates.held_out.host_dir",
				i, rawHost)
		}

		resolvedMounts = append(resolvedMounts, MountPair{
			HostPath:      canonHost,
			ContainerPath: containerPath,
		})
	}
	sb.ResolvedExtraROMounts = resolvedMounts
	return nil
}

func validateCleanContainerAbsPath(field, p string) error {
	if p == "" {
		return fmt.Errorf("%s cannot be empty", field)
	}
	if strings.ContainsRune(p, '\x00') || strings.ContainsAny(p, "\r\n") {
		return fmt.Errorf("%s contains invalid characters", field)
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%s %q must be an absolute path", field, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("%s %q must not contain '..'", field, p)
		}
	}
	cleaned := path.Clean(p)
	if cleaned != p || cleaned == "/" {
		return fmt.Errorf("%s %q must be a clean non-root absolute path", field, p)
	}
	return nil
}

func expandHostMountPath(contractDir, raw string) (string, error) {
	if raw == "~" || strings.HasPrefix(raw, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if raw == "~" {
			return filepath.Clean(home), nil
		}
		return filepath.Clean(filepath.Join(home, raw[2:])), nil
	}
	return resolveRelativeTo(contractDir, raw), nil
}
