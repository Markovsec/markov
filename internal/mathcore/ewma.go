package mathcore

import (
	"math"

	"github.com/Markovsec/markov/pkg/markov"
)

const (
	winsorSigmaMultiplier = 3.0 // Caps outlier influence on rolling baseline to prevent self-poisoning
)

// EWMAConfig controls the log-transformed rolling baseline and cold-start fallback.
// It is used to compute Z-scores for transaction amounts in minor units (e.g., kobo).
// The EWMAConfig struct defines the parameters for the Exponentially Weighted Moving Average (EWMA) calculation, which is used to maintain a rolling baseline of transaction amounts for each account. This baseline is used to compute Z-scores that indicate how unusual a given transaction amount is compared to the account's historical behavior. The configuration includes parameters for the smoothing factor (Alpha), minimum number of samples required before trusting the personal baseline (MinSamples), population fallback mean and standard deviation for cold-start scenarios (PriorLogMean and PriorLogStdDev), and a minimum standard deviation to prevent divide-by-zero errors (MinStdDev).
// The EWMAConfig is designed to be flexible and can be adjusted based on the specific characteristics of the transaction data being analyzed. By tuning these parameters, users can control the sensitivity of the Z-score calculations and ensure that the system accurately reflects the underlying transaction patterns while minimizing false positives and negatives.
type EWMAConfig struct {
	Alpha          float64 // Smoothing factor in (0, 1), e.g., 0.2
	MinSamples     int64   // Minimum transactions before trusting personal baseline
	PriorLogMean   float64 // Population fallback mean of ln(amount_minor + 1)
	PriorLogStdDev float64 // Population fallback std dev
	MinStdDev      float64 // Floor to prevent divide-by-zero on constant amounts
}

// DefaultEWMAConfig returns safe defaults calibrated for Nigerian Naira minor units (kobo).
// PriorLogMean ~ 13.8 corresponds to ~₦10,000 (1,000,000 kobo).
func DefaultEWMAConfig() EWMAConfig {
	return EWMAConfig{
		Alpha:          0.20,
		MinSamples:     5,
		PriorLogMean:   13.8,
		PriorLogStdDev: 2.2,
		MinStdDev:      0.35,
	}
}



// sanitizeEWMAConfig validates and sanitizes an EWMAConfig struct, ensuring that all parameters are within reasonable bounds. It checks for NaN or infinite values, as well as invalid ranges for Alpha, MinSamples, PriorLogMean, PriorLogStdDev, and MinStdDev. If any parameter is found to be invalid, it is replaced with the corresponding default value from DefaultEWMAConfig. This function helps maintain the integrity of the EWMA calculations by preventing misconfigurations that could lead to incorrect Z-score computations or runtime errors.
// It is used internally by the EvaluateAndUpdateEWMA function to ensure that the EWMAConfig passed to it is valid and safe for use in the rolling baseline calculations.
// The function returns a sanitized EWMAConfig struct that can be safely used for Z-score calculations and baseline updates.
// By enforcing these constraints, the function helps to ensure that the EWMA calculations remain stable and reliable, even in the presence of unexpected or malformed input configurations.
func sanitizeEWMAConfig(cfg EWMAConfig) EWMAConfig {
	def := DefaultEWMAConfig()
	if math.IsNaN(cfg.Alpha) || math.IsInf(cfg.Alpha, 0) || cfg.Alpha <= 0 || cfg.Alpha >= 1 {
		cfg.Alpha = def.Alpha
	}
	if cfg.MinSamples <= 0 {
		cfg.MinSamples = def.MinSamples
	}
	if math.IsNaN(cfg.PriorLogMean) || math.IsInf(cfg.PriorLogMean, 0) {
		cfg.PriorLogMean = def.PriorLogMean
	}
	if math.IsNaN(cfg.PriorLogStdDev) || math.IsInf(cfg.PriorLogStdDev, 0) || cfg.PriorLogStdDev <= 0 {
		cfg.PriorLogStdDev = def.PriorLogStdDev
	}
	if math.IsNaN(cfg.MinStdDev) || math.IsInf(cfg.MinStdDev, 0) || cfg.MinStdDev <= 0 {
		cfg.MinStdDev = def.MinStdDev
	}
	return cfg
}

// EvaluateAndUpdateEWMA computes the log-transformed Z-score for amountMinor against
// the account's current baseline (or population prior during cold start), and returns
// the Z-score along with the updated AccountStats.
// Updates are Winsorized at +/- 3 sigma so a single massive attack cannot poison the baseline.
func EvaluateAndUpdateEWMA(
	stats markov.AccountStats,
	amountMinor int64,
	cfg EWMAConfig,
) (zScore float64, updated markov.AccountStats) {
	cfg = sanitizeEWMAConfig(cfg)
	updated = stats

	if amountMinor < 0 {
		return 0.0, updated
	}

	// Self-heal if corrupted NaN/Inf state was ever loaded from an external store.
	if math.IsNaN(stats.EWMA) || math.IsInf(stats.EWMA, 0) ||
		math.IsNaN(stats.Variance) || math.IsInf(stats.Variance, 0) || stats.Variance < 0 {
		stats.Count = 0
		stats.EWMA = 0
		stats.Variance = 0
		updated = stats
	}

	x := math.Log1p(float64(amountMinor))

	// 1. Compute Z-score against existing baseline or cold-start population prior.
	var std float64
	if stats.Count < cfg.MinSamples {
		std = math.Max(cfg.PriorLogStdDev, cfg.MinStdDev)
		zScore = (x - cfg.PriorLogMean) / std
	} else {
		std = math.Max(math.Sqrt(stats.Variance), cfg.MinStdDev)
		zScore = (x - stats.EWMA) / std
	}

	// 2. Update rolling EWMA and variance in O(1).
	// 2. Update rolling EWMA and variance in O(1).
	if stats.Count == 0 {
		updated.EWMA = x
		updated.Variance = cfg.PriorLogStdDev * cfg.PriorLogStdDev
		updated.Count = 1
		return zScore, updated
	}

	// Freeze baseline updates on extreme outliers (>= 3 sigma) once past cold start
	// so a rapid-fire attack cannot inflate variance and mask follow-up attempts.
	if stats.Count >= cfg.MinSamples && math.Abs(zScore) >= winsorSigmaMultiplier {
		return zScore, updated
	}

	diff := x - stats.EWMA
	maxDiff := winsorSigmaMultiplier * std
	if diff > maxDiff {
		diff = maxDiff
	} else if diff < -maxDiff {
		diff = -maxDiff
	}

	updated.EWMA = stats.EWMA + cfg.Alpha*diff
	updated.Variance = (1.0 - cfg.Alpha) * (stats.Variance + cfg.Alpha*diff*diff)
	updated.Count = stats.Count + 1

	return zScore, updated
}