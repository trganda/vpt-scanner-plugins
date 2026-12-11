package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	hclog "github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/trganda/vpt-scanner-plugins/sdk"
)

// The process-level spec is the only evidence that the example loads the way a
// go-plugin host loads it. It is not a host end-to-end test — the VPT host
// lives in another repository.
var _ = Describe("noop plugin process", func() {
	It("is dispensed and executed by a go-plugin client", func() {
		if testing.Short() {
			Skip("process-level plugin load requires a go build")
		}

		binary := filepath.Join(GinkgoT().TempDir(), "noop")
		build := exec.Command("go", "build", "-trimpath", "-o", binary, ".")
		build.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
		out, err := build.CombinedOutput()
		Expect(err).NotTo(HaveOccurred(), "build plugin:\n%s", out)

		client := goplugin.NewClient(&goplugin.ClientConfig{
			HandshakeConfig:  sdk.Handshake,
			Plugins:          sdk.PluginMap(nil),
			Cmd:              exec.Command(binary),
			AllowedProtocols: []goplugin.Protocol{goplugin.ProtocolGRPC},
			Logger:           hclog.NewNullLogger(),
			StartTimeout:     15 * time.Second,
		})
		DeferCleanup(client.Kill)

		conn, err := client.Client()
		Expect(err).NotTo(HaveOccurred())
		raw, err := conn.Dispense(sdk.PluginName)
		Expect(err).NotTo(HaveOccurred())
		scanned, ok := raw.(sdk.Scanner)
		Expect(ok).To(BeTrue(), "dispensed %T, want sdk.Scanner", raw)

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		DeferCleanup(cancel)
		capability, err := scanned.Capability(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(capability).To(Equal(capabilityNoop))

		var events []sdk.Event
		result, err := scanned.ExecuteStream(ctx, sdk.Target{Host: "example.com"}, func(event sdk.Event) error {
			events = append(events, event)
			return nil
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.Capability).To(Equal(capabilityNoop))
		payload := decodeRaw(result.RawJSON)
		Expect(payload).To(HaveKeyWithValue("count", BeNumerically("==", 0)))
		Expect(payload["findings"]).To(BeEmpty())
		Expect(events).To(HaveLen(2))
		Expect(events[0].Type).To(Equal("scan_started"))
		Expect(events[1].Type).To(Equal("scan_completed"))
	})
})
