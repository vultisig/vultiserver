package service

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	mldsaSession "github.com/vultisig/go-wrappers/mldsa"
)

// These tests run real two-party ML-DSA sessions through MPCWrapperImp. The
// "client" party builds the setup message at the client's level, as the SDK
// does, and the "server" party joins with the level VultiServer picks.

const (
	mldsaTestClient = "client"
	mldsaTestServer = "server"
)

var mldsaTestParties = []string{mldsaTestClient, mldsaTestServer}

func mldsaTestPartyIDs() []byte {
	return []byte(strings.Join(mldsaTestParties, "\x00"))
}

type mldsaTestSession struct {
	id     string
	handle Handle
}

// runMldsaRounds relays messages between the sessions until every one has
// finished, then returns each session's finish result in party order.
func runMldsaRounds[T any](
	sessions []mldsaTestSession,
	output func(Handle) ([]byte, error),
	receiver func(Handle, []byte, int) (string, error),
	input func(Handle, []byte) (bool, error),
	finish func(Handle) (T, error),
) ([]T, error) {
	results := make(map[string]T, len(sessions))
	for round := 0; len(results) < len(sessions); round++ {
		if round > 1000 {
			return nil, fmt.Errorf("MLDSA session did not finish")
		}
		queue := map[string][][]byte{}
		for _, s := range sessions {
			for {
				msg, err := output(s.handle)
				if err != nil {
					return nil, err
				}
				if len(msg) == 0 {
					break
				}
				for idx := range sessions {
					to, err := receiver(s.handle, msg, idx)
					if err != nil {
						return nil, err
					}
					if to == "" {
						break
					}
					queue[to] = append(queue[to], msg)
				}
			}
		}
		for _, s := range sessions {
			for _, msg := range queue[s.id] {
				finished, err := input(s.handle, msg)
				if err != nil {
					return nil, err
				}
				if finished {
					result, err := finish(s.handle)
					if err != nil {
						return nil, err
					}
					results[s.id] = result
				}
			}
		}
	}
	ordered := make([]T, 0, len(sessions))
	for _, s := range sessions {
		ordered = append(ordered, results[s.id])
	}
	return ordered, nil
}

func runMldsaKeygen(t *testing.T, clientLevel, serverLevel mldsaSession.SecurityLevel) []Handle {
	t.Helper()
	w := NewMPCWrapperImp(true, true)
	setup, err := w.KeygenSetupMsgNew(clientLevel, 2, nil, mldsaTestPartyIDs())
	if err != nil {
		t.Fatalf("keygen setup: %v", err)
	}
	levels := map[string]mldsaSession.SecurityLevel{
		mldsaTestClient: clientLevel,
		mldsaTestServer: serverLevel,
	}
	sessions := make([]mldsaTestSession, 0, len(mldsaTestParties))
	for _, id := range mldsaTestParties {
		h, err := w.KeygenSessionFromSetup(levels[id], setup, []byte(id))
		if err != nil {
			t.Fatalf("%s keygen session: %v", id, err)
		}
		sessions = append(sessions, mldsaTestSession{id: id, handle: h})
	}
	shares, err := runMldsaRounds(sessions,
		w.KeygenSessionOutputMessage,
		w.KeygenSessionMessageReceiver,
		w.KeygenSessionInputMessage,
		w.KeygenSessionFinish,
	)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return shares
}

// signMldsa signs as both parties, with the server choosing its level from
// the key share's public key. About a third of threshold ML-DSA attempts end
// in reject sampling and need a fresh session, so it retries as often as the
// go-wrappers sign tests do.
func signMldsa(t *testing.T, shares []Handle, clientLevel mldsaSession.SecurityLevel, message []byte) []byte {
	t.Helper()
	w := NewMPCWrapperImp(true, true)
	serverLevel, err := mldsaLevelForKeyshare(w, shares[1])
	if err != nil {
		t.Fatalf("server level: %v", err)
	}
	keyID, err := w.KeyshareKeyID(shares[0])
	if err != nil {
		t.Fatalf("key id: %v", err)
	}
	levels := map[string]mldsaSession.SecurityLevel{
		mldsaTestClient: clientLevel,
		mldsaTestServer: serverLevel,
	}
	var lastErr error
	for range 25 {
		setup, err := w.SignSetupMsgNew(clientLevel, keyID, []byte("m"), message, mldsaTestPartyIDs())
		if err != nil {
			t.Fatalf("sign setup: %v", err)
		}
		sessions := make([]mldsaTestSession, 0, len(mldsaTestParties))
		for i, id := range mldsaTestParties {
			h, err := w.SignSessionFromSetup(levels[id], setup, []byte(id), shares[i])
			if err != nil {
				t.Fatalf("%s sign session: %v", id, err)
			}
			sessions = append(sessions, mldsaTestSession{id: id, handle: h})
		}
		signatures, err := runMldsaRounds(sessions,
			w.SignSessionOutputMessage,
			func(h Handle, msg []byte, idx int) (string, error) {
				to, err := w.SignSessionMessageReceiver(h, msg, idx)
				return string(to), err
			},
			w.SignSessionInputMessage,
			w.SignSessionFinish,
		)
		for _, s := range sessions {
			_ = w.SignSessionFree(s.handle)
		}
		if err != nil {
			lastErr = err
			continue
		}
		if !strings.EqualFold(hex.EncodeToString(signatures[0]), hex.EncodeToString(signatures[1])) {
			t.Fatal("parties produced different signatures")
		}
		return signatures[0]
	}
	t.Fatalf("sign failed after retries: %v", lastErr)
	return nil
}

func TestMldsa65ClientKeygenAndKeysignWithServer(t *testing.T) {
	shares := runMldsaKeygen(t, mldsaSession.MlDsa65, mldsaKeygenLevel)
	w := NewMPCWrapperImp(true, true)
	for i, share := range shares {
		pk, err := w.KeysharePublicKey(share)
		if err != nil {
			t.Fatalf("public key: %v", err)
		}
		if len(pk) != 1952 {
			t.Fatalf("party %d: got %d-byte public key, want 1952 (ML-DSA-65)", i, len(pk))
		}
	}
	sig := signMldsa(t, shares, mldsaSession.MlDsa65, make([]byte, 32))
	if len(sig) != 3309 {
		t.Fatalf("got %d-byte signature, want 3309 (ML-DSA-65)", len(sig))
	}
}

func TestMldsa44VaultStillSigns(t *testing.T) {
	shares := runMldsaKeygen(t, mldsaSession.MlDsa44, mldsaSession.MlDsa44)
	sig := signMldsa(t, shares, mldsaSession.MlDsa44, make([]byte, 32))
	if len(sig) != 2420 {
		t.Fatalf("got %d-byte signature, want 2420 (ML-DSA-44)", len(sig))
	}
}

// runMldsaBatchKeygen runs ML-DSA keygen through MPCKeygenProtocol, the path
// batch keygen uses, and returns each party's PhaseResult in party order: the
// identifier and keyshare that get stored in the vault.
func runMldsaBatchKeygen(t *testing.T) []*PhaseResult {
	t.Helper()
	w := NewMPCWrapperImp(true, true)
	setup, err := w.KeygenSetupMsgNew(mldsaSession.MlDsa65, 2, nil, mldsaTestPartyIDs())
	if err != nil {
		t.Fatalf("keygen setup: %v", err)
	}
	protocols := make(map[string]*MPCKeygenProtocol, len(mldsaTestParties))
	for _, id := range mldsaTestParties {
		p, err := NewMPCKeygenProtocol("mldsa", "p-mldsa", setup, id, true, true)
		if err != nil {
			t.Fatalf("%s batch protocol: %v", id, err)
		}
		t.Cleanup(func() { _ = p.Free() })
		protocols[id] = p
	}
	for round := 0; !protocols[mldsaTestClient].IsFinished() || !protocols[mldsaTestServer].IsFinished(); round++ {
		if round > 1000 {
			t.Fatal("batch keygen did not finish")
		}
		for _, id := range mldsaTestParties {
			msgs, err := protocols[id].DrainOutbound(mldsaTestParties)
			if err != nil {
				t.Fatalf("%s drain: %v", id, err)
			}
			for _, msg := range msgs {
				if _, err := protocols[msg.To].ProcessInbound(id, msg.Body); err != nil {
					t.Fatalf("%s inbound: %v", msg.To, err)
				}
			}
		}
	}

	results := make([]*PhaseResult, 0, len(mldsaTestParties))
	for _, id := range mldsaTestParties {
		result, err := protocols[id].Result()
		if err != nil {
			t.Fatalf("%s result: %v", id, err)
		}
		if len(result.PublicKey) != 64 {
			t.Fatalf("%s: stored MLDSA identifier is %d hex chars, want a 32-byte SHA-256 digest", id, len(result.PublicKey))
		}
		results = append(results, result)
	}
	return results
}

// mldsaKeyshareFromStored loads a keyshare as stored in the vault (base64).
func mldsaKeyshareFromStored(t *testing.T, stored string) Handle {
	t.Helper()
	keyshare, err := base64.StdEncoding.DecodeString(stored)
	if err != nil {
		t.Fatalf("decode keyshare: %v", err)
	}
	share, err := NewMPCWrapperImp(true, true).KeyshareFromBytes(keyshare)
	if err != nil {
		t.Fatalf("keyshare from bytes: %v", err)
	}
	return share
}

// Batch keygen and import store SHA256(raw public key) as the vault's MLDSA
// identifier and keyshare key, so the signing level has to come from the key
// share itself. This runs keygen through MPCKeygenProtocol, reloads the stored
// keyshares, and signs with them.
func TestMldsa65BatchVaultSigns(t *testing.T) {
	results := runMldsaBatchKeygen(t)
	shares := make([]Handle, 0, len(results))
	for _, result := range results {
		shares = append(shares, mldsaKeyshareFromStored(t, result.Keyshare))
	}

	sig := signMldsa(t, shares, mldsaSession.MlDsa65, make([]byte, 32))
	if len(sig) != 3309 {
		t.Fatalf("got %d-byte signature, want 3309 (ML-DSA-65)", len(sig))
	}
}
