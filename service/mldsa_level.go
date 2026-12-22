package service

import (
	"fmt"

	vaultType "github.com/vultisig/commondata/go/vultisig/vault/v1"
	mldsaSession "github.com/vultisig/go-wrappers/mldsa"
)

// mldsaKeygenLevel is the ML-DSA parameter set for new post-quantum keys.
// The joining party has to pass the level that the initiator encoded in the
// setup message, so it must match the clients (vultisig-sdk mldsaLevel).
const mldsaKeygenLevel = mldsaSession.MlDsa65

// vaultMldsaPublicKey returns the vault's ML-DSA identifier. New keys are
// stored in the MLDSA65 field. The MLDSA44 field holds keys of older vaults,
// including ML-DSA-65 keys generated before the MLDSA65 field existed.
func vaultMldsaPublicKey(vault *vaultType.Vault) string {
	if vault.GetPublicKeyMldsa65() != "" {
		return vault.GetPublicKeyMldsa65()
	}
	return vault.GetPublicKeyMldsa44()
}

// setVaultMldsaPublicKey records a newly generated ML-DSA-65 key, leaving the
// legacy MLDSA44 field empty.
func setVaultMldsaPublicKey(vault *vaultType.Vault, publicKey string) {
	vault.PublicKeyMldsa65 = publicKey
	vault.PublicKeyMldsa44 = ""
}

// FIPS 204 public key sizes, in bytes, for each ML-DSA parameter set.
var mldsaLevelByPublicKeySize = map[int]mldsaSession.SecurityLevel{
	1312: mldsaSession.MlDsa44,
	1952: mldsaSession.MlDsa65,
	2592: mldsaSession.MlDsa87,
}

// mldsaLevelForPublicKey returns the ML-DSA level of a raw public key.
func mldsaLevelForPublicKey(publicKey []byte) (mldsaSession.SecurityLevel, error) {
	level, ok := mldsaLevelByPublicKeySize[len(publicKey)]
	if !ok {
		return 0, fmt.Errorf("unsupported MLDSA public key size: %d bytes", len(publicKey))
	}
	return level, nil
}

// mldsaLevelForKeyshare returns the ML-DSA level a key share signs at. A key
// share only signs at the level it was generated with, so vaults created
// before ML-DSA-65 keep signing at 44. The level comes from the key share's
// own public key: the vault's stored ML-DSA identifier is the raw key for
// POST /mldsa vaults but SHA256(raw key) for batch keygen and import vaults.
func mldsaLevelForKeyshare(w MPCKeyshareWrapper, share Handle) (mldsaSession.SecurityLevel, error) {
	publicKey, err := w.KeysharePublicKey(share)
	if err != nil {
		return 0, fmt.Errorf("failed to read MLDSA keyshare public key: %w", err)
	}
	return mldsaLevelForPublicKey(publicKey)
}
