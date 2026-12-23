package gates

import (
	"context"
	"fmt"
	"time"

	"github.com/dakoro/trammel/internal/contract"
)

// FrozenGate executes the contract's immutable test/check commands in the worktree.
type FrozenGate struct{}

func (g *FrozenGate) Name() string { return contract.GateFrozen }

func (g *FrozenGate) Run(ctx context.Context, ec EvalContext) (Result, error) {
	start := time.Now()
	res := Result{
		Name:   g.Name(),
		Status: StatusPass,
	}

	rules := ec.Contract.Gates.Frozen
	if len(rules) == 0 {
		res.Status = StatusSkipped
		res.DurationMS = time.Since(start).Milliseconds()
		res.Summary = "no frozen commands configured"
		return res, nil
	}

	for _, cmdRule := range rules {
		outcome, finding, err := runCommandRule(ctx, ec, cmdRule)
		if err != nil {
			return res, err
		}
		res.Commands = append(res.Commands, outcome)
		if finding != nil {
			res.Findings = append(res.Findings, *finding)
			if !ec.KeepGoing {
				break
			}
		}
	}

	res.DurationMS = time.Since(start).Milliseconds()
	if len(res.Findings) > 0 {
		res.Status = StatusFail
		if len(res.Commands) < len(rules) {
			res.Summary = fmt.Sprintf("%d failed (%d/%d frozen command(s) executed; stopped fail-fast)",
				len(res.Findings), len(res.Commands), len(rules))
		} else {
			res.Summary = fmt.Sprintf("%d/%d frozen command(s) failed", len(res.Findings), len(rules))
		}
	} else {
		res.Summary = fmt.Sprintf("%d/%d frozen command(s) passed", len(rules), len(rules))
	}
	return res, nil
}
