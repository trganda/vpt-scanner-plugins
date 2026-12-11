package main

import (
	"context"
	"strings"

	"github.com/trganda/vpt-scanner-plugins/sdk"
)

// capabilityNoop is the capability string this example advertises. It is
// deliberately absent from sdk.Capabilities(): a manifest-free example must
// never be schedulable as a real capability.
const capabilityNoop = "noop"

// zeroFindings is the fixed, target-free result payload. It contains only the
// aggregate count and an empty finding list; a real tool must never copy a
// target, parameter, credential, or request body into its raw result.
const zeroFindings = `{"count":0,"findings":[]}`

// scanner is the stateless example implementation. Its value type makes
// concurrent ExecuteStream calls independent: every call keeps its own
// sequence counter.
type scanner struct{}

var _ sdk.Scanner = scanner{}

func (scanner) Capability(context.Context) (string, error) { return capabilityNoop, nil }

// Prepare ignores the auth token: this example has no tool to prepare and must
// never print, store, or forward the credential it receives.
func (scanner) Prepare(context.Context, string) error { return nil }

func (s scanner) Execute(ctx context.Context, t sdk.Target) (sdk.Result, error) {
	return s.ExecuteStream(ctx, t, nil)
}

func (scanner) ExecuteStream(ctx context.Context, t sdk.Target, sink sdk.EventSink) (sdk.Result, error) {
	if strings.TrimSpace(t.Host) == "" {
		return sdk.Result{}, sdk.NewExecutionError("invalid_target", "noop: empty target host", false, nil)
	}
	if err := ctx.Err(); err != nil {
		return sdk.Result{}, err
	}

	sequence := int64(0)
	emit := func(level, typ, message string, fields map[string]string) error {
		sequence++
		if sink == nil {
			return nil
		}
		event := sdk.NewEvent(level, typ, message, fields)
		event.Sequence = sequence
		return sink(event)
	}

	if err := emit("info", "scan_started", "noop scan started", nil); err != nil {
		return sdk.Result{}, err
	}
	if err := emit("info", "scan_completed", "noop scan completed", map[string]string{"count": "0"}); err != nil {
		return sdk.Result{}, err
	}

	return sdk.Result{Capability: capabilityNoop, RawJSON: []byte(zeroFindings)}, nil
}
