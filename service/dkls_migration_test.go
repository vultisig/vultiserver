package service

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"slices"
	"testing"

	"github.com/vultisig/mobile-tss-lib/tss"
)

// newKeyshare returns a keyshare whose local UI equals xi: with no other party in Ks,
// the Lagrange coefficient is 1.
func newKeyshare(t *testing.T, xi *big.Int) string {
	t.Helper()
	var state tss.LocalState
	state.ECDSALocalData.Xi = xi
	state.ECDSALocalData.ShareID = big.NewInt(1)
	state.ECDSALocalData.Ks = []*big.Int{big.NewInt(1)}
	state.EDDSALocalData.Xi = xi
	state.EDDSALocalData.ShareID = big.NewInt(1)
	state.EDDSALocalData.Ks = []*big.Int{big.NewInt(1)}
	buf, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	return string(buf)
}

func TestLocalUIPaddingKeepsValue(t *testing.T) {
	// Sizes in bytes. Anything below 32 has leading zero bytes that the local UI leaves out.
	for _, size := range []uint{32, 31, 30, 1} {
		xi := new(big.Int).Lsh(big.NewInt(5), (size-1)*8)
		xi.Add(xi, big.NewInt(2))
		want := xi.FillBytes(make([]byte, 32))
		keyshare := newKeyshare(t, xi)

		localUIEcdsa, err := tss.GetLocalUIEcdsa(keyshare)
		if err != nil {
			t.Fatal(err)
		}
		got, err := hex.DecodeString(leftPadWithZeros(localUIEcdsa, 64))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("ecdsa, %d bytes: got %x, want %x", size, got, want)
		}

		localUIEddsa, err := tss.GetLocalUIEddsa(keyshare)
		if err != nil {
			t.Fatal(err)
		}
		got, err = hex.DecodeString(rightPadWithZeros(localUIEddsa, 64))
		if err != nil {
			t.Fatal(err)
		}
		slices.Reverse(got) // little-endian
		if !bytes.Equal(got, want) {
			t.Errorf("eddsa, %d bytes: got %x, want %x", size, got, want)
		}
	}
}
