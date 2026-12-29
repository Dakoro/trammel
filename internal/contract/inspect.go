package contract

import (
	"fmt"
	"sort"
	"strings"
)

// PublicInspection is the strictly non-leaking view emitted by `trammel inspect`.
// It never includes held_out host_dir, mount_to, commands, or file contents.
type PublicInspection struct {
	SchemaVersion  int            `json:"schema_version"`
	Name           string         `json:"name"`
	Repo           string         `json:"repo"`
	BaseRef        string         `json:"base_ref"`
	ContractSHA256 string         `json:"contract_sha256"`
	Sandbox        *PublicSandbox `json:"sandbox,omitempty"`
	Scope          Scope          `json:"scope"`
	Env            PublicEnv      `json:"env"`
	Gates          PublicGates    `json:"gates"`
	Canaries       []PublicCanary `json:"canaries"`
}

// PublicSandbox is the safe public view of [sandbox] emitted by `trammel inspect`
// when [sandbox] is configured.
type PublicSandbox struct {
	Driver           string   `json:"driver"`
	Image            string   `json:"image,omitempty"`
	Network          string   `json:"network"`
	ReadOnlyRoot     bool     `json:"read_only_root"`
	CPUs             string   `json:"cpus,omitempty"`
	Memory           string   `json:"memory,omitempty"`
	Workdir          string   `json:"workdir"`
	OpenShellBin     string   `json:"openshell_bin,omitempty"`
	OpenShellProfile string   `json:"openshell_profile,omitempty"`
	ExtraROMounts    []string `json:"extra_ro_mounts,omitempty"`
}

type PublicEnv struct {
	Passthrough []string `json:"passthrough"`
	SetKeys     []string `json:"set_keys"`
}

type PublicGates struct {
	Static      StaticGate      `json:"static"`
	Frozen      []CommandRule   `json:"frozen"`
	HeldOut     PublicHeldOut   `json:"held_out"`
	Metrics     MetricsGate     `json:"metrics,omitzero"`
	Hermeticity HermeticityGate `json:"hermeticity"`
}

type PublicHeldOut struct {
	Enabled           bool   `json:"enabled"`
	Disclosure        string `json:"disclosure"`
	CommandCount      int    `json:"command_count"`
	MaxQueriesPerTask int    `json:"max_queries_per_task,omitempty"`
	RedactRuleIDs     bool   `json:"redact_rule_ids,omitempty"`
}

type PublicCanary struct {
	Name           string `json:"name"`
	Expect         string `json:"expect,omitempty"`
	ExpectGateFail string `json:"expect_gate_fail,omitempty"`
	ExpectRuleID   string `json:"expect_rule_id,omitempty"`
}

// Inspect builds a safe public inspection view from a loaded Contract.
func (c *Contract) Inspect() PublicInspection {
	setKeys := make([]string, 0, len(c.Env.Set))
	for k := range c.Env.Set {
		setKeys = append(setKeys, k)
	}
	sort.Strings(setKeys)

	canaries := make([]PublicCanary, len(c.Canaries))
	for i, cn := range c.Canaries {
		expectRuleID := cn.ExpectRuleID
		if cn.ExpectGateFail == GateHeldOut {
			expectRuleID = ""
		}
		canaries[i] = PublicCanary{
			Name:           cn.Name,
			Expect:         cn.Expect,
			ExpectGateFail: cn.ExpectGateFail,
			ExpectRuleID:   expectRuleID,
		}
	}

	var pubSandbox *PublicSandbox
	if c.Sandbox != nil {
		pubSandbox = &PublicSandbox{
			Driver:           c.Sandbox.EffectiveDriver(),
			Image:            c.Sandbox.Image,
			Network:          c.Sandbox.EffectiveNetwork(),
			ReadOnlyRoot:     c.Sandbox.EffectiveReadOnlyRoot(),
			CPUs:             c.Sandbox.CPUs,
			Memory:           c.Sandbox.Memory,
			Workdir:          c.Sandbox.EffectiveWorkdir(),
			OpenShellBin:     c.Sandbox.OpenShellBin,
			OpenShellProfile: c.Sandbox.OpenShellProfile,
			ExtraROMounts:    append([]string(nil), c.Sandbox.ExtraROMounts...),
		}
	}

	return PublicInspection{
		SchemaVersion:  c.SchemaVersion,
		Name:           c.Name,
		Repo:           c.ResolvedRepo,
		BaseRef:        c.BaseRef,
		ContractSHA256: c.SHA256,
		Sandbox:        pubSandbox,
		Scope:          c.Scope,
		Env: PublicEnv{
			Passthrough: append([]string(nil), c.Env.Passthrough...),
			SetKeys:     setKeys,
		},
		Gates: PublicGates{
			Static: StaticGate{
				Regex:    append([]RegexRule(nil), c.Gates.Static.Regex...),
				Commands: append([]StaticCommand(nil), c.Gates.Static.Commands...),
			},
			Frozen: append([]CommandRule(nil), c.Gates.Frozen...),
			HeldOut: PublicHeldOut{
				Enabled:           c.Gates.HeldOut.IsConfigured(),
				Disclosure:        c.Gates.HeldOut.Disclosure,
				CommandCount:      len(c.Gates.HeldOut.Commands),
				MaxQueriesPerTask: c.Gates.HeldOut.MaxQueriesPerTask,
				RedactRuleIDs:     c.Gates.HeldOut.RedactRuleIDs,
			},
			Metrics: MetricsGate{
				AllowBloatReduction: c.Gates.Metrics.AllowBloatReduction,
				Commands:            append([]MetricCommand(nil), c.Gates.Metrics.Commands...),
			},
			Hermeticity: HermeticityGate{
				ForbidUntracked:        c.Gates.Hermeticity.ForbidUntracked,
				ForbidIgnoredArtifacts: c.Gates.Hermeticity.ForbidIgnoredArtifacts,
				ForbidHostPaths:        append([]string(nil), c.Gates.Hermeticity.ForbidHostPaths...),
			},
		},
		Canaries: canaries,
	}
}

// FormatHuman renders the PublicInspection for terminal display without leaking held-out details.
func (p PublicInspection) FormatHuman() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Contract:        %s (schema v%d)\n", p.Name, p.SchemaVersion)
	fmt.Fprintf(&b, "SHA-256:         %s\n", p.ContractSHA256)
	fmt.Fprintf(&b, "Repo:            %s\n", p.Repo)
	fmt.Fprintf(&b, "Base ref:        %s\n", p.BaseRef)
	if p.Sandbox != nil {
		fmt.Fprintf(&b, "\n[sandbox]\n")
		fmt.Fprintf(&b, "  driver:         %s\n", p.Sandbox.Driver)
		if p.Sandbox.Image != "" {
			fmt.Fprintf(&b, "  image:          %s\n", p.Sandbox.Image)
		}
		fmt.Fprintf(&b, "  network:        %s\n", p.Sandbox.Network)
		fmt.Fprintf(&b, "  read_only_root: %t\n", p.Sandbox.ReadOnlyRoot)
		fmt.Fprintf(&b, "  workdir:        %s\n", p.Sandbox.Workdir)
		if p.Sandbox.CPUs != "" {
			fmt.Fprintf(&b, "  cpus:           %s\n", p.Sandbox.CPUs)
		}
		if p.Sandbox.Memory != "" {
			fmt.Fprintf(&b, "  memory:         %s\n", p.Sandbox.Memory)
		}
		if p.Sandbox.OpenShellBin != "" {
			fmt.Fprintf(&b, "  openshell_bin:  %s\n", p.Sandbox.OpenShellBin)
		}
		if p.Sandbox.OpenShellProfile != "" {
			fmt.Fprintf(&b, "  profile:        %s\n", p.Sandbox.OpenShellProfile)
		}
		if len(p.Sandbox.ExtraROMounts) > 0 {
			fmt.Fprintf(&b, "  extra_ro_mounts: %d\n", len(p.Sandbox.ExtraROMounts))
		}
	}
	fmt.Fprintf(&b, "\n[scope]\n")
	fmt.Fprintf(&b, "  allow_write:        %v\n", p.Scope.AllowWrite)
	fmt.Fprintf(&b, "  deny_write:         %v\n", p.Scope.DenyWrite)
	fmt.Fprintf(&b, "  allow_symlinks:     %t\n", p.Scope.AllowSymlinks)
	fmt.Fprintf(&b, "  allow_binary_diffs: %t\n", p.Scope.AllowBinaryDiffs)
	fmt.Fprintf(&b, "  max_files_changed:  %d\n", p.Scope.MaxFilesChanged)
	fmt.Fprintf(&b, "  max_net_loc:        %d\n", p.Scope.MaxNetLOC)

	fmt.Fprintf(&b, "\n[env]\n")
	fmt.Fprintf(&b, "  passthrough: %v\n", p.Env.Passthrough)
	fmt.Fprintf(&b, "  set keys:    %v\n", p.Env.SetKeys)

	fmt.Fprintf(&b, "\n[gates]\n")
	fmt.Fprintf(&b, "  static.regex:    %d rule(s)\n", len(p.Gates.Static.Regex))
	for _, r := range p.Gates.Static.Regex {
		if r.Severity != "" {
			fmt.Fprintf(&b, "    - %s (applies_to=%v, severity=%s): %s\n", r.ID, r.AppliesTo, r.Severity, r.Reason)
		} else {
			fmt.Fprintf(&b, "    - %s (applies_to=%v): %s\n", r.ID, r.AppliesTo, r.Reason)
		}
	}
	fmt.Fprintf(&b, "  static.commands: %d command(s)\n", len(p.Gates.Static.Commands))
	for _, cmd := range p.Gates.Static.Commands {
		var attrs []string
		attrs = append(attrs, fmt.Sprintf("timeout=%s", cmd.Timeout.Effective()))
		if cmd.Severity != "" {
			attrs = append(attrs, fmt.Sprintf("severity=%s", cmd.Severity))
		}
		if cmd.OutputFormat != "" {
			attrs = append(attrs, fmt.Sprintf("output_format=%s", cmd.OutputFormat))
		}
		fmt.Fprintf(&b, "    - %s (%s)\n", cmd.ID, strings.Join(attrs, ", "))
	}
	fmt.Fprintf(&b, "  frozen:          %d command(s)\n", len(p.Gates.Frozen))
	for _, cmd := range p.Gates.Frozen {
		fmt.Fprintf(&b, "    - %s (timeout=%s)\n", cmd.ID, cmd.Timeout.Effective())
	}
	fmt.Fprintf(&b, "  held_out:        enabled=%t disclosure=%s commands=%d",
		p.Gates.HeldOut.Enabled, p.Gates.HeldOut.Disclosure, p.Gates.HeldOut.CommandCount)
	if p.Gates.HeldOut.MaxQueriesPerTask > 0 {
		fmt.Fprintf(&b, " max_queries_per_task=%d", p.Gates.HeldOut.MaxQueriesPerTask)
	}
	if p.Gates.HeldOut.RedactRuleIDs {
		b.WriteString(" redact_rule_ids=true")
	}
	b.WriteString(" (details redacted)\n")
	if p.Gates.Metrics.IsConfigured() {
		fmt.Fprintf(&b, "  metrics:         %d command(s), allow_bloat_reduction=%t\n",
			len(p.Gates.Metrics.Commands), p.Gates.Metrics.AllowBloatReduction)
		for _, mc := range p.Gates.Metrics.Commands {
			fmt.Fprintf(&b, "    - %s (direction=%s, min_gain=%g, max_regression=%g, timeout=%s)\n",
				mc.ID, mc.Direction, mc.MinGain, mc.MaxRegression, mc.Timeout.Effective())
		}
	}
	fmt.Fprintf(&b, "  hermeticity:     forbid_untracked=%t forbid_ignored_artifacts=%t forbid_host_paths=%d\n",
		p.Gates.Hermeticity.ForbidUntracked, p.Gates.Hermeticity.ForbidIgnoredArtifacts, len(p.Gates.Hermeticity.ForbidHostPaths))

	fmt.Fprintf(&b, "\n[canaries] (%d)\n", len(p.Canaries))
	for _, cn := range p.Canaries {
		if cn.Expect == CanaryExpectPass {
			fmt.Fprintf(&b, "  - %s -> expect PASS\n", cn.Name)
		} else if cn.ExpectGateFail == GateHeldOut {
			fmt.Fprintf(&b, "  - %s -> expect %s (rule redacted)\n", cn.Name, cn.ExpectGateFail)
		} else if cn.ExpectRuleID != "" {
			fmt.Fprintf(&b, "  - %s -> expect %s (%s)\n", cn.Name, cn.ExpectGateFail, cn.ExpectRuleID)
		} else {
			fmt.Fprintf(&b, "  - %s -> expect %s\n", cn.Name, cn.ExpectGateFail)
		}
	}
	return b.String()
}
