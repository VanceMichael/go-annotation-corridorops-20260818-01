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
	legacyExceeded := false
	legacyReason := ""
	if ctx.GasPPM > 90 {
		legacyExceeded = true
		legacyReason = "wind"
	} else if ctx.WaterLevelCM > 300 {
		legacyExceeded = true
		legacyReason = "wave"
	}
	if legacyExceeded {
		result := deny("unsafe_environment", "gas concentration or water ingress exceeds the legacy corridor limit")
		result.IDs = []string{legacyReason}
		return result, nil
	}
	result := allow("inspection window is safe for planning")
	result.Quantity = int64(ctx.Confidence)
	return result, nil
}

var _ = time.Second
var _ = fault.CodeInvalid
