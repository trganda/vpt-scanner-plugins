# noop — example-only scanner plugin

> **Example only. Do not deploy this plugin to a VPT node.** It reports zero
> findings by design and is not a scanner. It is absent from the Makefile
> `build` target and from the release workflow, and its capability is not
> registered in `sdk.Capabilities()`.
>
> Loading evidence for this example is limited to a **go-plugin client
> process-level load** (a real client dispenses the built binary over gRPC and
> runs one scan). There is no host end-to-end coverage here: the VPT host lives
> in another repository.

This module is a minimal reference implementation for plugin authors. It shows
the manifest-free `sdk.Serve` shape described in
[`docs/plugin-sdk.md`](../docs/plugin-sdk.md): one `sdk.Scanner` value, the
standard progress-event contract, and an opaque JSON result.

## What it demonstrates

- **Registration**: `main` calls `sdk.Serve(scanner{})`; the SDK installs the
  go-plugin handshake (`ProtocolVersion: 1`, cookie
  `VPT_SCAN_PLUGIN=vpt-scanner-plugin`) and dispenses the scanner under
  `sdk.PluginName`.
- **Capability**: `Capability()` returns `"noop"`, deliberately not a member of
  `sdk.Capabilities()`. The example must never be schedulable as a real
  capability.
- **Events**: exactly two `ExecuteStream` events per call, with a per-call
  sequence starting at 1 — `info/scan_started` (no fields) then
  `info/scan_completed` (`count=0`). Event fields carry only `count`; targets,
  parameters, credentials, and request/response bodies are never included.
- **Result**: `{"count":0,"findings":[]}`, with no target echo.
- **Side effects**: none. The scanner does not read the environment, write
  files, or open network connections, and it ignores the `Prepare` auth token.
- **Errors**: an empty or blank target returns
  `sdk.NewExecutionError("invalid_target", ...)` with `Retryable: false`; a
  canceled context is returned unchanged. Failures are never masked and never
  retried.

## Why there is no manifest

A contract manifest requires a registered capability. This example has none, so
`Describe` and `Check` return gRPC `codes.Unimplemented`, and contract-bearing
`Execute`/`ExecuteContract` calls fail with `codes.FailedPrecondition`
("manifest unavailable" once pins are supplied). That is expected for a
manifest-free plugin and is asserted by the tests.

Renaming the binary does not make it usable as a real capability either: the
VPT host validates the dispensed plugin's reported capability against the
capability it expects and fails closed on a mismatch. Do not add `"noop"` to the
SDK capability registry or to the release matrix to work around this.

## Run it

```bash
# Unit and process-level tests (process-level load needs a go build)
(cd noop && GOWORK=off go test -race ./...)
(cd noop && GOWORK=off go test -race -short ./...)   # skips the go-plugin load

# Compile-check the plugin binary
(cd noop && GOWORK=off CGO_ENABLED=0 go build -trimpath .)
```

Expected test output: a passing suite, including the process-level load spec
(`noop plugin process`).

Running the binary directly is expected to fail — go-plugin guards against it:

```bash
(cd noop && GOWORK=off go run .)
```

```
This binary is a plugin. These are not meant to be executed directly.
Please execute the program that consumes these plugins, which will
load any plugins automatically
exit status 1
```

The non-zero exit is the handshake guard, not a bug: the plugin only serves when
a go-plugin host starts it with the magic cookie and reads the handshake from
stdout.

## Dependencies

The only runtime dependency is the SDK (`replace ../sdk`, because this module
ships from the same commit as the host). `github.com/hashicorp/go-plugin` is a
**test-only** direct dependency, pinned to the same v1.8.0 as the SDK; it is used
to load the built binary exactly like a host would. This module's `go.sum`
introduces no module absent from `sdk/go.sum`.
