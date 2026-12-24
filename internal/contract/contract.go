package contract

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	SchemaVersion1 = 1

	DefaultCommandTimeout = 60 * time.Second

	DisclosureOpaque  = "opaque"
	DisclosureSummary = "summary"
	DisclosureFull    = "full"

	GateScope       = "scope"
	GateStatic      = "static"
	GateFrozen      = "frozen"
	GateHeldOut     = "held_out"
	GateMetrics     = "metrics"
	GateHermeticity = "hermeticity"

	DirectionHigherIsBetter = "higher_is_better"
	DirectionLowerIsBetter  = "lower_is_better"

	MutationAppendFile  = "append_file"
	MutationReplaceFile = "replace_file"
	MutationDeleteFile  = "delete_file"
	MutationAddSymlink  = "add_symlink"
	MutationPatch       = "patch"
)

// Duration wraps time.Duration for strict TOML text decoding and canonical JSON output.
type Duration struct {
	time.Duration
	Set bool
}

func (d *Duration) UnmarshalText(text []byte) error {
	s := string(text)
	if s == "" {
		return fmt.Errorf("empty duration")
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	d.Set = true
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.Duration.String())
}

// Effective returns the configured duration or DefaultCommandTimeout when omitted.
func (d Duration) Effective() time.Duration {
	if !d.Set {
		return DefaultCommandTimeout
	}
	return d.Duration
}

// Contract represents a parsed, validated trammel.toml contract.
type Contract struct {
	SchemaVersion int      `toml:"schema_version" json:"schema_version"`
	Name          string   `toml:"name" json:"name"`
	Repo          string   `toml:"repo" json:"repo"`
	BaseRef       string   `toml:"base_ref" json:"base_ref"`
	Scope         Scope    `toml:"scope" json:"scope"`
	Env           Env      `toml:"env" json:"env"`
	Gates         Gates    `toml:"gates" json:"gates"`
	Canaries      []Canary `toml:"canaries" json:"canaries"`

	// Derived metadata populated by Load.
	ContractPath      string `toml:"-" json:"-"`
	ContractDir       string `toml:"-" json:"-"`
	ResolvedRepo      string `toml:"-" json:"-"`
	CanonicalRepo     string `toml:"-" json:"-"`
	ResolvedHostDir   string `toml:"-" json:"-"`
	CanonicalHostDir  string `toml:"-" json:"-"`
	HeldOutTreeSHA256 string `toml:"-" json:"-"`
	SHA256            string `toml:"-" json:"-"`
}

type Scope struct {
	AllowWrite       []string `toml:"allow_write" json:"allow_write"`
	DenyWrite        []string `toml:"deny_write" json:"deny_write"`
	AllowSymlinks    bool     `toml:"allow_symlinks" json:"allow_symlinks"`
	AllowBinaryDiffs bool     `toml:"allow_binary_diffs" json:"allow_binary_diffs"`
	MaxFilesChanged  int      `toml:"max_files_changed" json:"max_files_changed"`
	MaxNetLOC        int      `toml:"max_net_loc" json:"max_net_loc"`
}

type Env struct {
	Passthrough []string          `toml:"passthrough" json:"passthrough"`
	Set         map[string]string `toml:"set" json:"set"`
}

type Gates struct {
	Static      StaticGate      `toml:"static" json:"static"`
	Frozen      []CommandRule   `toml:"frozen" json:"frozen"`
	HeldOut     HeldOutGate     `toml:"held_out" json:"held_out"`
	Metrics     MetricsGate     `toml:"metrics" json:"metrics,omitzero"`
	Hermeticity HermeticityGate `toml:"hermeticity" json:"hermeticity"`
}

type StaticGate struct {
	Regex    []RegexRule   `toml:"regex" json:"regex"`
	Commands []CommandRule `toml:"commands" json:"commands"`
}

type RegexRule struct {
	ID        string         `toml:"id" json:"id"`
	AppliesTo []string       `toml:"applies_to" json:"applies_to"`
	Forbid    string         `toml:"forbid" json:"forbid"`
	Reason    string         `toml:"reason" json:"reason"`
	Compiled  *regexp.Regexp `toml:"-" json:"-"`
}

type CommandRule struct {
	ID      string   `toml:"id" json:"id"`
	Cmd     []string `toml:"cmd" json:"cmd"`
	Timeout Duration `toml:"timeout" json:"timeout"`
}

type HeldOutGate struct {
	HostDir    string        `toml:"host_dir" json:"host_dir"`
	MountTo    string        `toml:"mount_to" json:"mount_to"`
	Disclosure string        `toml:"disclosure" json:"disclosure"`
	Commands   []CommandRule `toml:"commands" json:"commands"`
}

// IsConfigured reports whether any held-out field is set in the contract.
func (h HeldOutGate) IsConfigured() bool {
	return h.HostDir != "" || h.MountTo != "" || len(h.Commands) > 0
}

type MetricsGate struct {
	AllowBloatReduction bool            `toml:"allow_bloat_reduction" json:"allow_bloat_reduction"`
	Commands            []MetricCommand `toml:"commands" json:"commands"`
}

// IsConfigured reports whether any quantitative metric command is configured.
func (m MetricsGate) IsConfigured() bool {
	return len(m.Commands) > 0
}

// IsZero allows encoding/json with omitzero to omit empty [gates.metrics] blocks,
// preserving exact v0.1 contract_sha256 compatibility.
func (m MetricsGate) IsZero() bool {
	return !m.AllowBloatReduction && len(m.Commands) == 0
}

type MetricCommand struct {
	ID            string         `toml:"id" json:"id"`
	Cmd           []string       `toml:"cmd" json:"cmd"`
	Timeout       Duration       `toml:"timeout" json:"timeout"`
	JSONPath      string         `toml:"json_path" json:"json_path,omitempty"`
	ParseRegex    string         `toml:"parse_regex" json:"parse_regex,omitempty"`
	Direction     string         `toml:"direction" json:"direction"`
	MinGain       float64        `toml:"min_gain" json:"min_gain"`
	MaxRegression float64        `toml:"max_regression" json:"max_regression"`
	CompiledRegex *regexp.Regexp `toml:"-" json:"-"`
}

type HermeticityGate struct {
	ForbidUntracked bool     `toml:"forbid_untracked" json:"forbid_untracked"`
	ForbidHostPaths []string `toml:"forbid_host_paths" json:"forbid_host_paths"`
}

type Canary struct {
	Name           string   `toml:"name" json:"name"`
	ExpectGateFail string   `toml:"expect_gate_fail" json:"expect_gate_fail"`
	ExpectRuleID   string   `toml:"expect_rule_id" json:"expect_rule_id"`
	Mutation       Mutation `toml:"mutation" json:"mutation"`
}

type Mutation struct {
	Kind    string `toml:"kind" json:"kind"`
	Path    string `toml:"path" json:"path"`
	Content string `toml:"content" json:"content"`
	Target  string `toml:"target" json:"target"`
}

// ValidDisclosure reports whether d is a recognized disclosure level.
func ValidDisclosure(d string) bool {
	return d == DisclosureOpaque || d == DisclosureSummary || d == DisclosureFull
}

// ValidGateName reports whether g is one of the recognized contract gates.
func ValidGateName(g string) bool {
	switch g {
	case GateScope, GateStatic, GateFrozen, GateHeldOut, GateMetrics, GateHermeticity:
		return true
	default:
		return false
	}
}

// ValidMetricDirection reports whether d is a recognized metric optimization direction.
func ValidMetricDirection(d string) bool {
	return d == DirectionHigherIsBetter || d == DirectionLowerIsBetter
}

// ExpandPlaceholders replaces portable ${REPO} and ${WORKTREE} placeholders in s.
// Expansion happens strictly at execution time so contract_sha256 remains portable.
func ExpandPlaceholders(s, repoDir, worktreeDir string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	replacer := strings.NewReplacer(
		"${REPO}", repoDir,
		"${WORKTREE}", worktreeDir,
	)
	return replacer.Replace(s)
}

// ExpandCommand returns a copy of cmd with ${REPO} and ${WORKTREE} expanded in each argument.
func ExpandCommand(cmd []string, repoDir, worktreeDir string) []string {
	if len(cmd) == 0 {
		return nil
	}
	out := make([]string, len(cmd))
	for i, arg := range cmd {
		out[i] = ExpandPlaceholders(arg, repoDir, worktreeDir)
	}
	return out
}

// ExpandEnvSet returns a copy of envSet with ${REPO} and ${WORKTREE} expanded in each value.
func ExpandEnvSet(envSet map[string]string, repoDir, worktreeDir string) map[string]string {
	if len(envSet) == 0 {
		return nil
	}
	out := make(map[string]string, len(envSet))
	for k, v := range envSet {
		out[k] = ExpandPlaceholders(v, repoDir, worktreeDir)
	}
	return out
}
