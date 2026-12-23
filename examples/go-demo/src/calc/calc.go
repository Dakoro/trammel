package calc

// Add returns the sum of two integers.
func Add(a, b int) int {
	return a + b
}

// Clamp restricts v to the inclusive range [lo, hi].
// If lo > hi, the bounds are normalized automatically.
func Clamp(v, lo, hi int) int {
	if lo > hi {
		lo, hi = hi, lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
