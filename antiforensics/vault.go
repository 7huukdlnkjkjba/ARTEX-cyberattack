package antiforensics

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// Vault is a per-task memory-only key holder.
//
// Side effect of memory-only keys: the key is never persisted, so a process
// restart makes every ciphertext sealed by the previous process unrecoverable.
// That is intentional for short-lived task secrets; callers that need to read
// a ledger after restart must not use Vault for it.
//
// Destroy zeroizes the key and wipes the scratch buffers. It does NOT touch
// the global exploit-library/ archive: that directory is shared across tasks.
// Use DestroyTaskArchive for the current task's own exploits/ directory.
type Vault struct {
	mu        sync.Mutex
	key       []byte
	aead      cipher.AEAD
	destroyed bool
}

// NewVault creates a Vault with a fresh random AES-256 key held only in memory.
func NewVault() (*Vault, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("vault key generation: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		zeroize(key)
		return nil, fmt.Errorf("vault aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		zeroize(key)
		return nil, fmt.Errorf("vault gcm: %w", err)
	}
	return &Vault{key: key, aead: gcm}, nil
}

// Seal encrypts plaintext with AES-256-GCM. Output layout is nonce || ciphertext.
func (v *Vault) Seal(plaintext []byte) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.destroyed || v.aead == nil {
		return nil, errors.New("vault has been destroyed")
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("vault nonce: %w", err)
	}
	return v.aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Open decrypts ciphertext produced by Seal. It requires the same Vault
// instance (or at least the same in-memory key); a restarted process has a new
// random key and cannot open old ciphertext.
func (v *Vault) Open(ciphertext []byte) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.destroyed || v.aead == nil {
		return nil, errors.New("vault has been destroyed")
	}
	ns := v.aead.NonceSize()
	if len(ciphertext) < ns+v.aead.Overhead() {
		return nil, errors.New("vault ciphertext too short")
	}
	nonce, body := ciphertext[:ns], ciphertext[ns:]
	return v.aead.Open(nil, nonce, body, nil)
}

// zeroize overwrites b with zeros. The noinline directive plus KeepAlive after
// the loop keep the compiler from treating the stores as dead and removing
// them; runtime.KeepAlive alone does not write anything.
//
//go:noinline
func zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// Destroy zeroizes the master key and drops the AEAD reference. Terminal.
func (v *Vault) Destroy() Result {
	v.mu.Lock()
	defer v.mu.Unlock()
	r := Result{Technique: "Vault", Mode: "destroy"}
	if v.destroyed {
		r.Detail = "vault already destroyed"
		return r
	}
	zeroize(v.key)
	v.key = nil
	v.aead = nil
	v.destroyed = true
	r.Applied = true
	r.Detail = "AES-256 key zeroized in memory; key not persisted, restart loses access by design"
	r.Observable = "no key on disk or in DB; previously sealed data is unrecoverable after process exit"
	return r
}

// DestroyTaskArchive removes only the per-task exploits directory. It refuses
// the shared exploit-library/ directory so cross-task reuse is not broken.
func DestroyTaskArchive(taskExploitDir string) Result {
	r := Result{Technique: "Vault", Mode: "destroy-task-archive"}
	if strings.TrimSpace(taskExploitDir) == "" {
		r.Detail = "task archive path is required"
		return r
	}
	clean := filepath.Clean(taskExploitDir)
	if strings.Contains(strings.ToLower(clean), "exploit-library") {
		r.Detail = "refusing to erase shared exploit-library archive; pass the task's own exploits directory"
		return r
	}
	if err := os.RemoveAll(clean); err != nil {
		r.Detail = err.Error()
		return r
	}
	r.Applied = true
	r.Detail = "removed task archive " + clean
	return r
}
