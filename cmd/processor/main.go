//go:build wasm

package main

import (
	ocsfvalidate "github.com/conduitio/conduit-processor-ocsf-validate"
	sdk "github.com/conduitio/conduit-processor-sdk"
)

func main() {
	sdk.Run(ocsfvalidate.NewProcessor())
}
