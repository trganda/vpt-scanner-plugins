// Command noop is an example-only VPT scanner plugin. It demonstrates the
// manifest-free sdk.Serve shape, emits the standard two-event progress
// sequence, and always reports zero findings without touching the target.
//
// It is never published or deployed: it is absent from the Makefile build list
// and from the release workflow, and its capability is not registered in
// sdk.Capabilities(). Launching it directly prints go-plugin's handshake guard
// message because it is meant to be started by a go-plugin host.
package main

import "github.com/trganda/vpt-scanner-plugins/sdk"

func main() {
	sdk.Serve(scanner{})
}
