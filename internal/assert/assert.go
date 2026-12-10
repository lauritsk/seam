// Package assert stops the program when an internal invariant is broken.
//
// seam uses assertions only for programmer errors: conditions that cannot be false if the
// code is correct. A broken invariant means later results could be wrong, and crashing is
// safer than reporting a security verdict built on bad data. Problems caused by the outside
// world, such as network failures or invalid input, are returned as errors instead.
package assert

// True panics with message if condition is false.
func True(condition bool, message string) {
	if !condition {
		panic("assertion failed: " + message)
	}
}
