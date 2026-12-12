//go:build testhooks && linux

package main

import (
	"coffer/internal/hw"
	"coffer/internal/hw/platform"
	"coffer/internal/ipc"
	"coffer/internal/tpm2"
)

// testTPMSelection is the Linux TPM selection with every TPM operation on
// a fresh connection to the swtpm Unix socket sock (COFFER_TEST_TPM_SOCKET;
// swtpm --server type=unixio). The dial is ipc.Dial, a local Unix socket
// (R16: no network transport).
func testTPMSelection(dir, sock string) hw.Selection {
	return platform.SelectTPM(dir, func() (*tpm2.TPM, func(), error) {
		c, err := ipc.Dial(sock)
		if err != nil {
			return nil, nil, err
		}
		tp := tpm2.New(tpm2.NewStreamTransport(c))
		return tp, func() { _ = tp.Close() }, nil
	})
}
