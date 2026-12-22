package service

import (
	"testing"

	vaultType "github.com/vultisig/commondata/go/vultisig/vault/v1"
	mldsaSession "github.com/vultisig/go-wrappers/mldsa"
)

func TestMldsaLevelForPublicKey(t *testing.T) {
	cases := []struct {
		name    string
		size    int
		want    mldsaSession.SecurityLevel
		wantErr bool
	}{
		{name: "ML-DSA-44", size: 1312, want: mldsaSession.MlDsa44},
		{name: "ML-DSA-65", size: 1952, want: mldsaSession.MlDsa65},
		{name: "ML-DSA-87", size: 2592, want: mldsaSession.MlDsa87},
		{name: "empty", size: 0, wantErr: true},
		{name: "SHA-256 digest", size: 32, wantErr: true},
		{name: "ECDSA-sized key", size: 33, wantErr: true},
		{name: "truncated ML-DSA-65 key", size: 1951, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mldsaLevelForPublicKey(make([]byte, tc.size))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got level %d", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got level %d, want %d", got, tc.want)
			}
		})
	}
}

func TestMldsaKeygenLevelIsMlDsa65(t *testing.T) {
	if mldsaKeygenLevel != mldsaSession.MlDsa65 {
		t.Fatalf("new MLDSA keys must use ML-DSA-65, got %d", mldsaKeygenLevel)
	}
}

func TestVaultMldsaPublicKey(t *testing.T) {
	cases := []struct {
		vault *vaultType.Vault
		want  string
	}{
		{vault: &vaultType.Vault{}, want: ""},
		{vault: &vaultType.Vault{PublicKeyMldsa44: "old"}, want: "old"},
		{vault: &vaultType.Vault{PublicKeyMldsa65: "new"}, want: "new"},
		{vault: &vaultType.Vault{PublicKeyMldsa44: "old", PublicKeyMldsa65: "new"}, want: "new"},
	}
	for _, tc := range cases {
		if got := vaultMldsaPublicKey(tc.vault); got != tc.want {
			t.Fatalf("got %q, want %q", got, tc.want)
		}
	}
}

func TestSetVaultMldsaPublicKey(t *testing.T) {
	vault := &vaultType.Vault{PublicKeyMldsa44: "old"}
	setVaultMldsaPublicKey(vault, "new")
	if vault.PublicKeyMldsa65 != "new" || vault.PublicKeyMldsa44 != "" {
		t.Fatalf("got mldsa65 %q, mldsa44 %q", vault.PublicKeyMldsa65, vault.PublicKeyMldsa44)
	}
}
