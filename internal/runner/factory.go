package runner

import (
	"context"
	"fmt"
	"strings"

	"github.com/dakoro/trammel/internal/contract"
)

// NewForContract resolves the effective sandbox driver (CLI override > contract
// [sandbox].driver > "local"), enforces isolated contract constraints (such as
// forbidding ${REPO}), constructs the Runner, and runs mandatory preflight checks.
// It fails closed and never silently falls back to LocalRunner.
func NewForContract(ctx context.Context, c *contract.Contract, sandboxOverride string) (Runner, error) {
	if c == nil {
		return nil, fmt.Errorf("contract is required to create runner")
	}

	driver := contract.SandboxDriverLocal
	if c.Sandbox != nil {
		driver = c.Sandbox.EffectiveDriver()
	}
	if strings.TrimSpace(sandboxOverride) != "" {
		if !contract.ValidSandboxDriver(sandboxOverride) {
			return nil, fmt.Errorf("--sandbox must be local, docker, podman, apple-container, or openshell (got %q)", sandboxOverride)
		}
		driver = sandboxOverride
	}

	if driver == contract.SandboxDriverLocal {
		return NewLocalRunner(), nil
	}

	// Enforce fail-closed rejection of ${REPO} across the contract in isolated mode.
	if err := ValidateIsolatedContract(c); err != nil {
		return nil, err
	}

	var extraMounts []MountSpec
	if c.Sandbox != nil {
		for _, m := range c.Sandbox.ResolvedExtraROMounts {
			extraMounts = append(extraMounts, MountSpec{
				HostPath:      m.HostPath,
				ContainerPath: m.ContainerPath,
				ReadOnly:      true,
			})
		}
	}

	switch driver {
	case contract.SandboxDriverDocker:
		if c.Sandbox == nil || strings.TrimSpace(c.Sandbox.Image) == "" {
			return nil, fmt.Errorf("docker sandbox requires [sandbox].image in contract")
		}
		dr, err := NewDockerRunner(DockerConfig{
			Image:         c.Sandbox.Image,
			Network:       c.Sandbox.EffectiveNetwork(),
			ReadOnlyRoot:  c.Sandbox.EffectiveReadOnlyRoot(),
			CPUs:          c.Sandbox.CPUs,
			Memory:        c.Sandbox.Memory,
			Workdir:       c.Sandbox.EffectiveWorkdir(),
			ExtraROMounts: extraMounts,
		})
		if err != nil {
			return nil, err
		}
		if err := dr.Preflight(ctx); err != nil {
			return nil, err
		}
		return dr, nil

	case contract.SandboxDriverPodman:
		if c.Sandbox == nil || strings.TrimSpace(c.Sandbox.Image) == "" {
			return nil, fmt.Errorf("podman sandbox requires [sandbox].image in contract")
		}
		pr, err := NewPodmanRunner(PodmanConfig{
			Image:         c.Sandbox.Image,
			Network:       c.Sandbox.EffectiveNetwork(),
			ReadOnlyRoot:  c.Sandbox.EffectiveReadOnlyRoot(),
			CPUs:          c.Sandbox.CPUs,
			Memory:        c.Sandbox.Memory,
			Workdir:       c.Sandbox.EffectiveWorkdir(),
			ExtraROMounts: extraMounts,
		})
		if err != nil {
			return nil, err
		}
		if err := pr.Preflight(ctx); err != nil {
			return nil, err
		}
		return pr, nil

	case contract.SandboxDriverAppleContainer:
		if c.Sandbox == nil || strings.TrimSpace(c.Sandbox.Image) == "" {
			return nil, fmt.Errorf("apple-container sandbox requires [sandbox].image in contract")
		}
		ar, err := NewAppleContainerRunner(AppleContainerConfig{
			Image:         c.Sandbox.Image,
			Network:       c.Sandbox.EffectiveNetwork(),
			CPUs:          c.Sandbox.CPUs,
			Memory:        c.Sandbox.Memory,
			Workdir:       c.Sandbox.EffectiveWorkdir(),
			ExtraROMounts: extraMounts,
		})
		if err != nil {
			return nil, err
		}
		if err := ar.Preflight(ctx); err != nil {
			return nil, err
		}
		return ar, nil

	case contract.SandboxDriverOpenShell:
		var bin, profile, image, network, workdir string
		if c.Sandbox != nil {
			bin = c.Sandbox.EffectiveOpenShellBin()
			profile = c.Sandbox.OpenShellProfile
			image = c.Sandbox.Image
			network = c.Sandbox.EffectiveNetwork()
			workdir = c.Sandbox.EffectiveWorkdir()
		}
		osr, err := NewOpenShellRunner(OpenShellConfig{
			Bin:           bin,
			Profile:       profile,
			Image:         image,
			Network:       network,
			Workdir:       workdir,
			ExtraROMounts: extraMounts,
		})
		if err != nil {
			return nil, err
		}
		if err := osr.Preflight(ctx); err != nil {
			return nil, err
		}
		return osr, nil

	default:
		return nil, fmt.Errorf("unsupported sandbox driver %q", driver)
	}
}

// ValidateIsolatedContract rejects any ${REPO} placeholder in env.set or gate
// commands when running in an isolated sandbox (host repo is never mounted).
func ValidateIsolatedContract(c *contract.Contract) error {
	if c == nil {
		return nil
	}
	for k, v := range c.Env.Set {
		if contract.HasRepoPlaceholder(v) {
			return fmt.Errorf("security violation: placeholder ${REPO} is forbidden in env.set[%q] in isolated sandbox mode", k)
		}
	}
	for _, r := range c.Gates.Static.Commands {
		for _, arg := range r.Cmd {
			if contract.HasRepoPlaceholder(arg) {
				return fmt.Errorf("security violation: placeholder ${REPO} is forbidden in gates.static.commands[%q] in isolated sandbox mode", r.ID)
			}
		}
	}
	for _, r := range c.Gates.Frozen {
		for _, arg := range r.Cmd {
			if contract.HasRepoPlaceholder(arg) {
				return fmt.Errorf("security violation: placeholder ${REPO} is forbidden in gates.frozen[%q] in isolated sandbox mode", r.ID)
			}
		}
	}
	for _, r := range c.Gates.HeldOut.Commands {
		for _, arg := range r.Cmd {
			if contract.HasRepoPlaceholder(arg) {
				// Never leak held_out rule ID or command content in error message.
				return fmt.Errorf("security violation: placeholder ${REPO} is forbidden in gates.held_out in isolated sandbox mode")
			}
		}
	}
	for _, r := range c.Gates.Metrics.Commands {
		for _, arg := range r.Cmd {
			if contract.HasRepoPlaceholder(arg) {
				return fmt.Errorf("security violation: placeholder ${REPO} is forbidden in gates.metrics.commands[%q] in isolated sandbox mode", r.ID)
			}
		}
	}
	return nil
}
