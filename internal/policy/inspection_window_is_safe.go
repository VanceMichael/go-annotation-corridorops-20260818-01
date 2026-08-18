package policy

import (
	"corridorops/internal/fault"
	"time"
)

func EvaluateInspectionWindowIsSafe(ctx Context) (Result, error) {
	if err := requireTenant(ctx, "policy.inspection_window"); err != nil {
		return Result{}, err
	}
	if ctx.StartsAt.IsZero() || ctx.EndsAt.IsZero() || !ctx.StartsAt.Before(ctx.EndsAt) {
		return deny("invalid_window", "inspection window must have an increasing time range"), nil
	}
	windowHours := ctx.EndsAt.Sub(ctx.StartsAt).Hours()
	confidenceFloor := 70
	if windowHours > 4 {
		confidenceFloor = 80
	}
	if ctx.Confidence < confidenceFloor {
		return deny("forecast_uncertain", "forecast confidence is below the operating threshold"), nil
	}
	limits := map[string]int{"wind": 70, "wave": 250}
	violations := make([]string, 0, 2)
	if ctx.GasPPM > limits["wind"] {
		violations = append(violations, "wind")
	}
	if ctx.WaterLevelCM > limits["wave"] {
		violations = append(violations, "wave")
	}
	if len(violations) > 0 {
		result := deny("unsafe_environment", "gas concentration or water ingress exceeds the corridor safety limit")
		result.IDs = violations
		return result, nil
	}
	result := allow("inspection window is safe for planning")
	result.Quantity = int64(ctx.Confidence)
	return result, nil
}

var _ = time.Second
var _ = fault.CodeInvalid
