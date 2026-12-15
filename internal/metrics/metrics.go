package metrics

import "time"

// Recorder captures edge proxy telemetry without coupling callers to a specific
// metrics backend.
type Recorder interface {
	ObserveRequest(method string, statusCode int, cacheStatus string, duration time.Duration)
	ObserveUpstream(target string, statusCode int, duration time.Duration, err error)
	ObserveSecurityBlock(rule string)
}

// Noop is a zero-overhead Recorder used when metrics are disabled.
type Noop struct{}

// ObserveRequest is a no-op.
func (Noop) ObserveRequest(string, int, string, time.Duration) {}

// ObserveUpstream is a no-op.
func (Noop) ObserveUpstream(string, int, time.Duration, error) {}

// ObserveSecurityBlock is a no-op.
func (Noop) ObserveSecurityBlock(string) {}
