package server

import (
	"fmt"

	"github.com/Autumn-27/artex/antiforensics"
)

// Vault returns the task's memory-only vault. It is created when the Task is
// loaded or created and destroyed when the task reaches a terminal status or
// is forgotten.
func (t *Task) Vault() *antiforensics.Vault {
	if t == nil {
		return nil
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.vault
}

// SealTaskData encrypts task-scoped data with the task's vault key.
func (t *Task) SealTaskData(plaintext []byte) ([]byte, error) {
	v := t.Vault()
	if v == nil {
		return nil, fmt.Errorf("task %s has no active vault (terminal or forgotten)", t.ID)
	}
	return v.Seal(plaintext)
}

// OpenTaskData decrypts data sealed by SealTaskData while the vault key is
// still in memory.
func (t *Task) OpenTaskData(ciphertext []byte) ([]byte, error) {
	v := t.Vault()
	if v == nil {
		return nil, fmt.Errorf("task %s has no active vault (terminal or forgotten)", t.ID)
	}
	return v.Open(ciphertext)
}

func (t *Task) destroyVault() {
	if t == nil {
		return
	}
	t.lifecycleMu.Lock()
	v := t.vault
	t.vault = nil
	t.lifecycleMu.Unlock()
	if v != nil {
		v.Destroy()
	}
}
