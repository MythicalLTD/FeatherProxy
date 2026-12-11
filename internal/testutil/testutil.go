// Package testutil builds topologies for tests.
package testutil

import "golang.zx2c4.com/wireguard/wgctrl/wgtypes"

// Key returns a fresh WireGuard key pair as (private, public).
func Key() (string, string) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		panic(err)
	}
	return k.String(), k.PublicKey().String()
}
