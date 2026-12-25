package store

import (
	"math"
	"math/bits"
)

const (
	hllPrecision = 10                // 2^10 = 1024 registers = 1 KB fixed memory per bucket
	hllRegisters = 1 << hllPrecision // 1024
	maxHLLRho    = uint8(64 - hllPrecision + 1)
	hllAlphaM    = 0.7213 / (1.0 + 1.079/float64(hllRegisters))
)

// Precomputed 2^(-r) lookup table to avoid math.Pow calls on the hot path.
var pow2Neg [65]float64

func init() {
	for i := range pow2Neg {
		pow2Neg[i] = math.Pow(2, -float64(i))
	}
}

// hllSketch is a fixed-memory (~1 KB) HyperLogLog cardinality estimator.
// Uses Linear Counting for small cardinalities (1–2,500) so CGNAT /24 and
// mule-sink thresholds (e.g., 5–50 unique entities) stay highly accurate.
// Zero-value hllSketch is immediately valid and provides O(1) Add and O(1) Count.
type hllSketch struct {
	regs     [hllRegisters]uint8
	nonZeros uint16
	sumDelta float64 // Cumulative reduction from initial sum (1024.0) for O(1) Count()
}

// Add inserts an entity hash into the sketch in O(1) time.
func (h *hllSketch) Add(entity string) {
	if h == nil || entity == "" {
		return
	}
	hv := mixHash64(fnv1a64(entity))
	idx := hv >> (64 - hllPrecision)

	// Count leading zeros in the remaining (64 - hllPrecision) bits + 1.
	w := hv << hllPrecision
	rho := uint8(bits.LeadingZeros64(w) + 1)
	if rho > maxHLLRho {
		rho = maxHLLRho
	}

	old := h.regs[idx]
	if rho > old {
		if old == 0 {
			h.nonZeros++
		}
		h.sumDelta += pow2Neg[old] - pow2Neg[rho]
		h.regs[idx] = rho
	}
}

// Count returns the estimated number of distinct entities in O(1) time.
func (h *hllSketch) Count() int64 {
	if h == nil || h.nonZeros == 0 {
		return 0
	}

	zeros := hllRegisters - int(h.nonZeros)
	sum := float64(hllRegisters) - h.sumDelta
	if sum <= 0 {
		sum = pow2Neg[maxHLLRho]
	}

	est := hllAlphaM * float64(hllRegisters*hllRegisters) / sum

	// Small-range Linear Counting correction (high accuracy for low thresholds).
	if est <= 2.5*float64(hllRegisters) && zeros > 0 {
		est = float64(hllRegisters) * math.Log(float64(hllRegisters)/float64(zeros))
	}

	if est < 0 || math.IsNaN(est) || math.IsInf(est, 0) {
		return 0
	}
	return int64(math.Round(est))
}

// Merge unions another hllSketch into h in place.
func (h *hllSketch) Merge(other *hllSketch) {
	if h == nil || other == nil || other.nonZeros == 0 {
		return
	}
	for i := 0; i < hllRegisters; i++ {
		rho := other.regs[i]
		if rho > maxHLLRho {
			rho = maxHLLRho
		}
		old := h.regs[i]
		if rho > old {
			if old == 0 {
				h.nonZeros++
			}
			h.sumDelta += pow2Neg[old] - pow2Neg[rho]
			h.regs[i] = rho
		}
	}
}

// Reset zeroes all registers and cached counters in place for bucket reuse.
func (h *hllSketch) Reset() {
	if h == nil {
		return
	}
	clear(h.regs[:])
	h.nonZeros = 0
	h.sumDelta = 0
}

// fnv1a64 computes an allocation-free 64-bit FNV-1a hash of s.
func fnv1a64(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

// mixHash64 applies a SplitMix64 finalizer for uniform bit avalanche across HLL registers.
func mixHash64(z uint64) uint64 {
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}
