package service

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	v1 "github.com/vultisig/commondata/go/vultisig/keygen/v1"
	vaultType "github.com/vultisig/commondata/go/vultisig/vault/v1"
	mldsaSession "github.com/vultisig/go-wrappers/mldsa"
	"google.golang.org/protobuf/proto"

	"github.com/vultisig/vultiserver/common"
	"github.com/vultisig/vultiserver/config"
	"github.com/vultisig/vultiserver/internal/types"
	"github.com/vultisig/vultiserver/relay"
	"github.com/vultisig/vultiserver/storage"
)

// These tests sign through the server's production keysign path,
// ProcessDKLSKeysign: the server loads an encrypted vault backup from block
// storage, takes the vault's stored MLDSA identifier, looks up its keyshare,
// picks the level from that keyshare and joins the session over the relay.
// Block storage and the relay are in-memory fakes; the test plays the client.

const (
	mldsaTestHexEncryptionKey = "d6022efdbf1cd27b2feb179341b40a800f4fdda7cdfd91ca630f1f17ee0516f3"
	mldsaTestVaultPassword    = "password"
	mldsaTestBucket           = "vaults"
)

// mldsaFakeRelay serves the relay endpoints that ProcessDKLSKeysign uses.
type mldsaFakeRelay struct {
	mu       sync.Mutex
	setup    map[string]string          // session/messageID -> payload
	messages map[string][]relay.Message // session/messageID/party -> inbox
}

func newMldsaFakeRelay(t *testing.T) (*mldsaFakeRelay, string) {
	t.Helper()
	r := &mldsaFakeRelay{
		setup:    map[string]string{},
		messages: map[string][]relay.Message{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /{session}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("GET /start/{session}", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(mldsaTestParties)
	})
	mux.HandleFunc("POST /complete/{session}", func(w http.ResponseWriter, _ *http.Request) {})
	mux.HandleFunc("GET /setup-message/{session}", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		payload, ok := r.setup[req.PathValue("session")+"/"+req.Header.Get("message_id")]
		r.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, payload)
	})
	mux.HandleFunc("POST /message/{session}", func(w http.ResponseWriter, req *http.Request) {
		var msg relay.Message
		if err := json.NewDecoder(req.Body).Decode(&msg); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.post(req.PathValue("session"), req.Header.Get("message_id"), msg)
		w.WriteHeader(http.StatusAccepted)
	})
	mux.HandleFunc("GET /message/{session}/{party}", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		inbox := r.messages[mldsaInboxKey(req.PathValue("session"), req.Header.Get("message_id"), req.PathValue("party"))]
		msgs := append([]relay.Message{}, inbox...)
		r.mu.Unlock()
		_ = json.NewEncoder(w).Encode(msgs)
	})
	mux.HandleFunc("DELETE /message/{session}/{party}/{hash}", func(w http.ResponseWriter, req *http.Request) {
		key := mldsaInboxKey(req.PathValue("session"), req.Header.Get("message_id"), req.PathValue("party"))
		r.mu.Lock()
		defer r.mu.Unlock()
		kept := r.messages[key][:0]
		for _, msg := range r.messages[key] {
			if msg.Hash != req.PathValue("hash") {
				kept = append(kept, msg)
			}
		}
		r.messages[key] = kept
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return r, srv.URL
}

func mldsaInboxKey(session, messageID, party string) string {
	return session + "/" + messageID + "/" + party
}

func (r *mldsaFakeRelay) putSetup(session, messageID, payload string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.setup[session+"/"+messageID] = payload
}

func (r *mldsaFakeRelay) post(session, messageID string, msg relay.Message) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, to := range msg.To {
		key := mldsaInboxKey(session, messageID, to)
		r.messages[key] = append(r.messages[key], msg)
	}
}

// take removes and returns the messages waiting for party.
func (r *mldsaFakeRelay) take(session, messageID, party string) []relay.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := mldsaInboxKey(session, messageID, party)
	msgs := r.messages[key]
	delete(r.messages, key)
	return msgs
}

// newMldsaFakeBlockStorage serves one vault backup the way S3 GetObject does.
func newMldsaFakeBlockStorage(t *testing.T, fileName string, content []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != "/"+mldsaTestBucket+"/"+fileName {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(content)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// mldsaVaultBackup encrypts and encodes a vault the way the server stores it.
func mldsaVaultBackup(t *testing.T, vault *vaultType.Vault) []byte {
	t.Helper()
	vaultData, err := proto.Marshal(vault)
	if err != nil {
		t.Fatalf("marshal vault: %v", err)
	}
	vaultData, err = common.EncryptVault(mldsaTestVaultPassword, vaultData)
	if err != nil {
		t.Fatalf("encrypt vault: %v", err)
	}
	backup, err := proto.Marshal(&vaultType.VaultContainer{
		Version:     1,
		Vault:       base64.StdEncoding.EncodeToString(vaultData),
		IsEncrypted: true,
	})
	if err != nil {
		t.Fatalf("marshal vault backup: %v", err)
	}
	return []byte(base64.StdEncoding.EncodeToString(backup))
}

// mldsaTestEncrypt encodes a raw MPC message as the clients do:
// base64(AES-GCM(base64(raw))), keyed by SHA256 of the hex encryption key.
func mldsaTestEncrypt(raw []byte) (string, error) {
	passwd, err := hex.DecodeString(mldsaTestHexEncryptionKey)
	if err != nil {
		return "", err
	}
	key := sha256.Sum256(passwd)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(base64.StdEncoding.EncodeToString(raw)), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func mldsaTestDecrypt(body string) ([]byte, error) {
	sealed, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, err
	}
	plain, err := common.DecryptGCM(sealed, mldsaTestHexEncryptionKey)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(string(plain))
}

// runMldsaTestClient plays the client side of a sign session. The server's
// keysignWithRetry reuses the session and setup message on a failed attempt,
// so whenever the client's session has finished and the server sends more
// messages, the client starts a new session from the same setup; this keeps
// the server's retries from waiting out their timeout. Once serverDone is
// closed it applies the server's remaining messages and returns the signature
// of its last session, or nil if that session failed or didn't finish.
func runMldsaTestClient(ctx context.Context, serverDone <-chan struct{}, fr *mldsaFakeRelay, sessionID, messageID string, level mldsaSession.SecurityLevel, setup []byte, share Handle) ([]byte, error) {
	w := NewMPCWrapperImp(true, true)
	var (
		handle   Handle
		active   bool
		sig      []byte
		seq      int64
		attempts int
	)
	defer func() {
		if active {
			_ = w.SignSessionFree(handle)
		}
	}()
	start := func() error {
		attempts++
		if attempts > 10 { // the server makes 3 attempts per request
			return fmt.Errorf("too many client sign attempts")
		}
		h, err := w.SignSessionFromSetup(level, setup, []byte(mldsaTestClient), share)
		if err != nil {
			return fmt.Errorf("client sign session: %w", err)
		}
		handle, active, sig = h, true, nil
		return nil
	}
	finish := func() {
		result, err := w.SignSessionFinish(handle)
		if err == nil {
			sig = result
		}
		_ = w.SignSessionFree(handle)
		active = false
	}
	send := func() error {
		for {
			out, err := w.SignSessionOutputMessage(handle)
			if err != nil {
				return fmt.Errorf("client output: %w", err)
			}
			if len(out) == 0 {
				return nil
			}
			for idx := range mldsaTestParties {
				to, err := w.SignSessionMessageReceiver(handle, out, idx)
				if err != nil {
					return fmt.Errorf("client receiver: %w", err)
				}
				if len(to) == 0 {
					break
				}
				body, err := mldsaTestEncrypt(out)
				if err != nil {
					return fmt.Errorf("client encrypt: %w", err)
				}
				hash := md5.Sum([]byte(body))
				seq++
				fr.post(sessionID, messageID, relay.Message{
					SessionID:  sessionID,
					From:       mldsaTestClient,
					To:         []string{string(to)},
					Body:       body,
					Hash:       hex.EncodeToString(hash[:]),
					SequenceNo: seq,
				})
			}
		}
	}
	if err := start(); err != nil {
		return nil, err
	}
	if err := send(); err != nil {
		return nil, err
	}
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("client: %w", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
		// The server posts its messages before it returns, so once it has
		// returned this pass sees all of them and nothing more will come.
		serverReturned := false
		select {
		case <-serverDone:
			serverReturned = true
		default:
		}
		for _, msg := range fr.take(sessionID, messageID, mldsaTestClient) {
			raw, err := mldsaTestDecrypt(msg.Body)
			if err != nil {
				return nil, fmt.Errorf("client decrypt: %w", err)
			}
			if !active {
				if serverReturned {
					continue // left over from a finished attempt
				}
				if err := start(); err != nil {
					return nil, err
				}
				if err := send(); err != nil {
					return nil, err
				}
			}
			finished, err := w.SignSessionInputMessage(handle, raw)
			if err != nil {
				return nil, fmt.Errorf("client input: %w", err)
			}
			if err := send(); err != nil {
				return nil, err
			}
			if finished {
				finish()
			}
		}
		if serverReturned {
			return sig, nil
		}
	}
}

// signMldsaThroughServer stores vault as the server's vault backup and signs
// message with ProcessDKLSKeysign as the server and clientShare as the
// client. About a third of ML-DSA sign attempts end in reject sampling. The
// server's retries within one request reuse the setup and pick up the
// previous attempt's final-round messages, so they don't recover here; like
// a client, this retries the request with a new session.
func signMldsaThroughServer(t *testing.T, vault *vaultType.Vault, clientShare Handle, clientLevel mldsaSession.SecurityLevel, message []byte) []byte {
	t.Helper()
	fr, relayURL := newMldsaFakeRelay(t)
	var cfg config.Config
	cfg.Relay.Server = relayURL
	cfg.BlockStorage.Host = newMldsaFakeBlockStorage(t, vault.PublicKeyEcdsa+".bak", mldsaVaultBackup(t, vault))
	cfg.BlockStorage.Region = "us-east-1"
	cfg.BlockStorage.AccessKey = "test"
	cfg.BlockStorage.SecretKey = "test"
	cfg.BlockStorage.Bucket = mldsaTestBucket
	cfg.Server.VaultsFilePath = t.TempDir()
	blockStorage, err := storage.NewBlockStorage(cfg)
	if err != nil {
		t.Fatalf("block storage: %v", err)
	}
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	svc, err := NewDKLSTssService(cfg, blockStorage, nil, nil, nil)
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	svc.logger = logger

	w := NewMPCWrapperImp(true, true)
	keyID, err := w.KeyshareKeyID(clientShare)
	if err != nil {
		t.Fatalf("key id: %v", err)
	}
	messageHex := hex.EncodeToString(message)
	messageHash := md5.Sum([]byte(messageHex))
	messageID := hex.EncodeToString(messageHash[:])

	var lastErr error
	for attempt := range 20 {
		sessionID := fmt.Sprintf("mldsa-keysign-%d", attempt)
		setup, err := w.SignSetupMsgNew(clientLevel, keyID, []byte("m"), message, mldsaTestPartyIDs())
		if err != nil {
			t.Fatalf("sign setup: %v", err)
		}
		encryptedSetup, err := mldsaTestEncrypt(setup)
		if err != nil {
			t.Fatalf("encrypt setup: %v", err)
		}
		fr.putSetup(sessionID, messageID, encryptedSetup)

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		type clientResult struct {
			sig []byte
			err error
		}
		serverDone := make(chan struct{})
		clientDone := make(chan clientResult, 1)
		go func() {
			sig, err := runMldsaTestClient(ctx, serverDone, fr, sessionID, messageID, clientLevel, setup, clientShare)
			clientDone <- clientResult{sig, err}
		}()
		result, err := svc.ProcessDKLSKeysign(types.KeysignRequest{
			PublicKey:        vault.PublicKeyEcdsa,
			Messages:         []string{messageHex},
			SessionID:        sessionID,
			HexEncryptionKey: mldsaTestHexEncryptionKey,
			DerivePath:       "m",
			VaultPassword:    mldsaTestVaultPassword,
			Mldsa:            true,
		})
		close(serverDone)
		client := <-clientDone
		cancel()
		if client.err != nil {
			t.Fatalf("client: %v", client.err)
		}
		if err != nil {
			lastErr = err
			continue
		}
		sig, err := hex.DecodeString(result[messageHex].DerSignature)
		if err != nil {
			t.Fatalf("decode server signature: %v", err)
		}
		if !strings.EqualFold(hex.EncodeToString(sig), hex.EncodeToString(client.sig)) {
			t.Fatal("server and client produced different signatures")
		}
		return sig
	}
	t.Fatalf("server keysign failed after retries: %v", lastErr)
	return nil
}

// mldsaTestVault builds the server's vault with its MLDSA keyshare stored
// under identifier, as keygen stores it.
func mldsaTestVault(identifier, keyshare string) *vaultType.Vault {
	return &vaultType.Vault{
		Name:             "mldsa-test",
		PublicKeyEcdsa:   "02" + strings.Repeat("ab", 32),
		PublicKeyEddsa:   strings.Repeat("cd", 32),
		PublicKeyMldsa44: identifier,
		Signers:          mldsaTestParties,
		LocalPartyId:     mldsaTestServer,
		LibType:          v1.LibType_LIB_TYPE_DKLS,
		KeyShares: []*vaultType.Vault_KeyShare{
			{PublicKey: identifier, Keyshare: keyshare},
		},
	}
}

// mldsaStoredShare returns a keyshare's raw public key and its stored form.
func mldsaStoredShare(t *testing.T, share Handle) ([]byte, string) {
	t.Helper()
	w := NewMPCWrapperImp(true, true)
	pk, err := w.KeysharePublicKey(share)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	buf, err := w.KeyshareToBytes(share)
	if err != nil {
		t.Fatalf("keyshare to bytes: %v", err)
	}
	return pk, base64.StdEncoding.EncodeToString(buf)
}

func TestMldsaKeysignThroughServer(t *testing.T) {
	message := sha256.Sum256([]byte("mldsa keysign through the server"))

	t.Run("ML-DSA-65 batch vault", func(t *testing.T) {
		// Batch keygen and import store SHA256(raw public key) as the
		// identifier, so the level can't come from the identifier.
		results := runMldsaBatchKeygen(t)
		vault := mldsaTestVault(results[1].PublicKey, results[1].Keyshare)
		clientShare := mldsaKeyshareFromStored(t, results[0].Keyshare)
		sig := signMldsaThroughServer(t, vault, clientShare, mldsaSession.MlDsa65, message[:])
		if len(sig) != 3309 {
			t.Fatalf("got %d-byte signature, want 3309 (ML-DSA-65)", len(sig))
		}
	})

	t.Run("ML-DSA-44 batch vault", func(t *testing.T) {
		// A batch vault created before ML-DSA-65 keeps signing at 44.
		shares := runMldsaKeygen(t, mldsaSession.MlDsa44, mldsaSession.MlDsa44)
		pk, stored := mldsaStoredShare(t, shares[1])
		digest := sha256.Sum256(pk)
		vault := mldsaTestVault(hex.EncodeToString(digest[:]), stored)
		sig := signMldsaThroughServer(t, vault, shares[0], mldsaSession.MlDsa44, message[:])
		if len(sig) != 2420 {
			t.Fatalf("got %d-byte signature, want 2420 (ML-DSA-44)", len(sig))
		}
	})

	t.Run("ML-DSA-65 POST /mldsa vault", func(t *testing.T) {
		// POST /mldsa stores the raw public key as the identifier.
		shares := runMldsaKeygen(t, mldsaSession.MlDsa65, mldsaKeygenLevel)
		pk, stored := mldsaStoredShare(t, shares[1])
		vault := mldsaTestVault(hex.EncodeToString(pk), stored)
		sig := signMldsaThroughServer(t, vault, shares[0], mldsaSession.MlDsa65, message[:])
		if len(sig) != 3309 {
			t.Fatalf("got %d-byte signature, want 3309 (ML-DSA-65)", len(sig))
		}
	})
}
