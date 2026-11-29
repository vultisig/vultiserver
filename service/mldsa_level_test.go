package service

import (
	"strings"
	"testing"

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
		{name: "ECDSA-sized key", size: 33, wantErr: true},
		{name: "truncated ML-DSA-65 key", size: 1951, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mldsaLevelForPublicKey(strings.Repeat("ab", tc.size))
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

func TestMldsaLevelForPublicKeyRejectsInvalidHex(t *testing.T) {
	if _, err := mldsaLevelForPublicKey("zz"); err == nil {
		t.Fatal("expected an error for invalid hex")
	}
}

func TestMldsaKeygenLevelIsMlDsa65(t *testing.T) {
	if mldsaKeygenLevel != mldsaSession.MlDsa65 {
		t.Fatalf("new MLDSA keys must use ML-DSA-65, got %d", mldsaKeygenLevel)
	}
}
