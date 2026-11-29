package service

import (
	"encoding/hex"
	"fmt"

	mldsaSession "github.com/vultisig/go-wrappers/mldsa"
)

// mldsaKeygenLevel is the ML-DSA parameter set for new post-quantum keys.
// The joining party has to pass the level that the initiator encoded in the
// setup message, so it must match the clients (vultisig-sdk mldsaLevel).
const mldsaKeygenLevel = mldsaSession.MlDsa65

// FIPS 204 public key sizes, in bytes, for each ML-DSA parameter set.
var mldsaLevelByPublicKeySize = map[int]mldsaSession.SecurityLevel{
	1312: mldsaSession.MlDsa44,
	1952: mldsaSession.MlDsa65,
	2592: mldsaSession.MlDsa87,
}

// mldsaLevelForPublicKey returns the ML-DSA level of an existing key share,
// derived from its hex public key. A key share only signs at the level it was
// generated with, so vaults created before ML-DSA-65 keep signing at 44.
func mldsaLevelForPublicKey(publicKeyHex string) (mldsaSession.SecurityLevel, error) {
	publicKey, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return 0, fmt.Errorf("invalid MLDSA public key: %w", err)
	}
	level, ok := mldsaLevelByPublicKeySize[len(publicKey)]
	if !ok {
		return 0, fmt.Errorf("unsupported MLDSA public key size: %d bytes", len(publicKey))
	}
	return level, nil
}
