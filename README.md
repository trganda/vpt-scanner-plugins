# VPT Scanner Plugins

Public runtime scanner plugins and the shared go-plugin gRPC SDK for VPT.

## Modules

- `sdk`: host/plugin protocol and HashiCorp go-plugin wrappers.
- `portscan`: naabu-backed TCP port scanner (`portscan`).
- `subfinder`: subfinder-backed enumeration (`subdomain`).
- `httpprobe`: httpx-backed HTTP probing (`httpprobe`).
- `nuclei`: nuclei-backed vulnerability scanning (`vuln`).
- `katana`: Katana-backed in-scope web crawling (`katana`).
- `cloudlist`: Cloudlist-backed, domain-scoped cloud asset discovery (`cloudlist`).
- `noop`: example-only manifest-free plugin that always reports zero findings. It is tested but never built for release and must not be deployed to a VPT node.

## Protocol

The SDK retains go-plugin handshake `ProtocolVersion: 1`: `ExecuteStream` is an
additive gRPC method and therefore does not require a handshake bump.
`ScanPlugin.ExecuteStream` is the canonical scan operation: it delivers
structured, bounded progress events followed by one terminal result. Events
contain a per-call sequence, level, type, safe message, string fields, and UTC
timestamp; plugin stdout/stderr, credentials, parameters, and request/response
bodies are never captured. `Execute` remains available as a compatibility
operation.

Capability contracts are additive to that protocol. The dependency-free
`sdk/contract` package validates and canonicalizes versioned manifests, governed
parameters, and typed orchestration outputs. Contract-aware plugins use
`ServeWithManifest`; existing `Scanner` implementations and plugins using
`Serve` remain source compatible and continue to execute legacy requests with
their historical permissive parameters and Raw-only responses. `Describe` and
contract-bearing execution are optional interfaces exposed by the SDK client.
The `--print-manifest` helper emits the same canonical bytes returned by
`Describe` without initializing a scanner tool. Hosts can query the SDK's
canonical capability registry through `sdk.Capabilities()` and validate one
value through `sdk.SupportsCapability(value)`; the `sdk/contract` package
exposes the typed equivalents. `sdk.LookupCapability` and
`contract.LookupCapability` add immutable capability-to-module metadata without
changing the capability list's stable order or copy semantics.

The additive protocol also includes optional `Check` health discovery and
structured execution error details without changing `sdk.Scanner`. Unsupported
checks return `Unimplemented`; cancellation and deadline status codes remain
unchanged. `Describe` has additive build identity, feature, and runtime
requirement fields. The `sdk/release` package strictly parses, validates, and
canonicalizes schema-v1 release descriptors that bind those identities to
source commits and artifact digests. Handshake protocol and manifest schema
versions both remain 1. Scoped descriptors contain exactly their tagged plugin;
aggregate descriptors contain all capabilities and both Linux architectures.
Release builds supply discovery identity through
`sdk.ManifestOptions.BuildMetadata`.
Published releases include canonical `release.json` as a SLSA-attested subject;
the workflow probes every amd64 artifact and compares its live `Describe`
identity with the descriptor before upload.

## Cloudlist and Katana

`katana` accepts one `url/v1` target and emits discovered `url/v1` values. Its
standard (non-headless) crawler supports step-level depth, page cap, traversal
strategy, retries, delay, rate/concurrency limits, request/total timeouts,
known-files discovery, exact-host or registrable-domain scope, query/similarity
deduplication, redirect control, JavaScript parsing, and extension filtering.
`katana.urls` may fan out only to the `vuln` capability.

`cloudlist` accepts one `domain/v1` target and emits only public DNS names equal
to that domain or under it. It requires `VPT_NODE_CLOUDLIST_PROVIDER_CONFIG` to
point to a mounted Cloudlist provider configuration; credentials stay in that
node-level configuration (or its referenced environment variables), never in
workflow parameters. Private addresses and cloud assets outside the target
domain are intentionally excluded.

## Releases

Plugins can be released independently using `plugin-<capability>-vX.Y.Z` tags,
or together using a `vX.Y.Z` tag. GitHub Actions publishes Linux amd64/arm64
binaries, canonical contract manifests, and SLSA provenance. Bundle releases
publish all supported capability artifacts; scoped tags publish only the named
capability.

```bash
make generate
make test
make build
```
