package main

import (
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"strings"
	"sync"

	goplugin "github.com/hashicorp/go-plugin"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/trganda/vpt-scanner-plugins/sdk"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const validDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func decodeRaw(raw []byte) map[string]any {
	var payload map[string]any
	Expect(json.Unmarshal(raw, &payload)).To(Succeed())
	return payload
}

var _ = Describe("noop scanner", func() {
	It("registers one scanner in the SDK plugin map and handshake", func() {
		impls := sdk.PluginMap(scanner{})
		raw, ok := impls[sdk.PluginName]
		Expect(ok).To(BeTrue(), "plugin map lacks %q", sdk.PluginName)
		plugin, ok := raw.(*sdk.ScannerPlugin)
		Expect(ok).To(BeTrue(), "plugin map holds %T, want *sdk.ScannerPlugin", raw)
		_, ok = plugin.Impl.(sdk.Scanner)
		Expect(ok).To(BeTrue(), "plugin impl is %T, want sdk.Scanner", plugin.Impl)
		Expect(sdk.Handshake.ProtocolVersion).To(Equal(uint(1)))
		Expect(sdk.Handshake.MagicCookieKey).To(Equal("VPT_SCAN_PLUGIN"))
		Expect(sdk.Handshake.MagicCookieValue).To(Equal("vpt-scanner-plugin"))
		capability, err := scanner{}.Capability(context.Background())
		Expect(err).NotTo(HaveOccurred())
		Expect(capability).To(Equal(capabilityNoop))
	})

	It("reports zero findings with the fixed two-event sequence", func() {
		var events []sdk.Event
		res, err := scanner{}.ExecuteStream(context.Background(), sdk.Target{Host: "example.com"}, func(event sdk.Event) error {
			events = append(events, event)
			return nil
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(res.Capability).To(Equal(capabilityNoop))
		Expect(res.StartedAtUnixNano).To(BeZero())
		Expect(res.FinishedAtUnixNano).To(BeZero())

		payload := decodeRaw(res.RawJSON)
		Expect(payload).To(HaveLen(2))
		Expect(payload).To(HaveKeyWithValue("count", BeNumerically("==", 0)))
		Expect(payload["findings"]).To(BeEmpty())

		Expect(events).To(HaveLen(2))
		Expect(events[0].Level).To(Equal("info"))
		Expect(events[0].Type).To(Equal("scan_started"))
		Expect(events[0].Sequence).To(Equal(int64(1)))
		Expect(events[0].Fields).To(BeNil())
		Expect(events[1].Level).To(Equal("info"))
		Expect(events[1].Type).To(Equal("scan_completed"))
		Expect(events[1].Sequence).To(Equal(int64(2)))
		Expect(events[1].Fields).To(Equal(map[string]string{"count": "0"}))
	})

	It("never echoes the target in the result, events, or errors", func() {
		const secret = "secret.example"
		var events []sdk.Event
		res, err := scanner{}.ExecuteStream(context.Background(), sdk.Target{Host: secret}, func(event sdk.Event) error {
			events = append(events, event)
			return nil
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(string(res.RawJSON)).NotTo(ContainSubstring(secret))
		Expect(events).To(HaveLen(2))
		for _, event := range events {
			Expect(event.Message).NotTo(ContainSubstring(secret))
			for key, value := range event.Fields {
				Expect(key).NotTo(ContainSubstring(secret))
				Expect(value).NotTo(ContainSubstring(secret))
			}
		}
	})

	It("rejects an empty or blank target without emitting events", func() {
		for _, host := range []string{"", "   "} {
			var events []sdk.Event
			_, err := scanner{}.ExecuteStream(context.Background(), sdk.Target{Host: host}, func(event sdk.Event) error {
				events = append(events, event)
				return nil
			})
			executionError, ok := sdk.AsExecutionError(err)
			Expect(ok).To(BeTrue(), "host %q returned %v, want *sdk.ExecutionError", host, err)
			Expect(executionError.Code).To(Equal("invalid_target"))
			Expect(executionError.Retryable).To(BeFalse())
			Expect(executionError.Details).To(BeNil())
			Expect(executionError.Message).To(Equal("noop: empty target host"))
			Expect(events).To(BeEmpty())
		}
	})

	It("returns a pre-canceled context as is", func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var events []sdk.Event
		_, err := scanner{}.ExecuteStream(ctx, sdk.Target{Host: "example.com"}, func(event sdk.Event) error {
			events = append(events, event)
			return nil
		})
		Expect(errors.Is(err, context.Canceled)).To(BeTrue(), "error is %v, want context.Canceled", err)
		Expect(events).To(BeEmpty())
	})

	It("stops sending events when the sink fails", func() {
		sinkErr := errors.New("sink rejected the event")
		var events []sdk.Event
		_, err := scanner{}.ExecuteStream(context.Background(), sdk.Target{Host: "example.com"}, func(event sdk.Event) error {
			events = append(events, event)
			return sinkErr
		})
		Expect(errors.Is(err, sinkErr)).To(BeTrue(), "error is %v, want the sink error", err)
		Expect(events).To(HaveLen(1))
	})

	It("supports the nil-sink Execute compatibility path", func() {
		res, err := scanner{}.Execute(context.Background(), sdk.Target{Host: "example.com"})
		Expect(err).NotTo(HaveOccurred())
		Expect(string(res.RawJSON)).To(Equal(zeroFindings))
	})

	It("keeps per-call sequences independent across concurrent calls", func() {
		const calls = 10
		results := make([][]int64, calls)
		var wg sync.WaitGroup
		for i := range calls {
			wg.Add(1)
			go func() {
				defer GinkgoRecover()
				defer wg.Done()
				_, err := scanner{}.ExecuteStream(context.Background(), sdk.Target{Host: "example.com"}, func(event sdk.Event) error {
					results[i] = append(results[i], event.Sequence)
					return nil
				})
				Expect(err).NotTo(HaveOccurred())
			}()
		}
		wg.Wait()
		for i, sequences := range results {
			Expect(sequences).To(Equal([]int64{1, 2}), "call %d", i)
		}
	})

	It("stays out of the schedulable capability set and the contract API", func() {
		Expect(sdk.SupportsCapability(capabilityNoop)).To(BeFalse(), "%q must not be registered in the SDK capability set", capabilityNoop)

		conn, _ := goplugin.TestPluginGRPCConn(GinkgoTB(), false, sdk.PluginMap(scanner{}))
		DeferCleanup(func() { conn.Close() })
		raw, err := conn.Dispense(sdk.PluginName)
		Expect(err).NotTo(HaveOccurred())
		ctx := context.Background()

		_, err = raw.(sdk.Describer).Describe(ctx)
		Expect(status.Code(err)).To(Equal(codes.Unimplemented), "Describe returned %v", err)
		_, err = raw.(sdk.Checker).Check(ctx)
		Expect(status.Code(err)).To(Equal(codes.Unimplemented), "Check returned %v", err)

		executor := raw.(sdk.ContractExecutor)
		_, err = executor.ExecuteContract(ctx, sdk.ContractRequest{Target: sdk.Target{Host: "example.com"}})
		Expect(status.Code(err)).To(Equal(codes.FailedPrecondition))
		Expect(err.Error()).To(ContainSubstring("contract pins are required"))
		_, err = executor.ExecuteContract(ctx, sdk.ContractRequest{Target: sdk.Target{Host: "example.com"}, ContractID: "vpt/noop/v1", ContractDigest: validDigest})
		Expect(status.Code(err)).To(Equal(codes.FailedPrecondition))
		Expect(err.Error()).To(ContainSubstring("manifest unavailable"))
	})

	It("imports nothing outside the zero-side-effect allowlist", func() {
		allowed := map[string]bool{"context": true, "strings": true, "github.com/trganda/vpt-scanner-plugins/sdk": true}
		for _, file := range []string{"scanner.go", "main.go"} {
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
			Expect(err).NotTo(HaveOccurred(), "parse %s", file)
			for _, spec := range parsed.Imports {
				path := strings.Trim(spec.Path.Value, `"`)
				Expect(allowed).To(HaveKey(path), "%s imports %q, which is outside the zero-side-effect allowlist", file, path)
			}
		}
	})
})
