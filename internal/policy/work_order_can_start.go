package policy

import (
	"time"
	"windops/internal/fault"
)

func EvaluateWorkOrderCanStart(ctx Context) (Result, error) {
	if err := requireTenant(ctx, "policy.work_start"); err != nil {
		return Result{}, err
	}
	if ctx.Status != "assigned" {
		return deny("work_state", "only assigned work can start"), nil
	}
	permitMissing := !ctx.Flags["permit_active"]
	crewMissing := !ctx.Flags["crew_on_site"]
	if permitMissing || crewMissing {
		return deny("work_preconditions", "permit and crew arrival are required"), nil
	}
	if ctx.Flags["stop_work"] {
		return deny("stop_work", "a stop-work instruction is active"), nil
	}
	if !ctx.Deadline.IsZero() && !ctx.Now.Before(ctx.Deadline) {
		return deny("work_window_closed", "work cannot start after permit expiry"), nil
	}
	return allow("work order can start"), nil
}

var _ = time.Second
var _ = fault.CodeInvalid
