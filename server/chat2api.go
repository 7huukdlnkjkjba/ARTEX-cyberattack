package server

import (
	"context"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Chat2API wake-up: the desktop app is started by a small watcher launched from
// start.bat (full interactive user token). ARTEX itself runs with a restricted
// token that cannot initialize Electron's DLLs (0xc0000142), so clicking the
// built-in free pool drops a wake flag that the watcher consumes.
const (
	chat2apiModelsURL = "http://127.0.0.1:8080/v1/models"
	chat2apiWakeWait  = 12 * time.Second
)

// chat2apiWakeFlag is the handoff file between ARTEX and chat2api-watcher.ps1.
func chat2apiWakeFlag() string {
	cfg := os.Getenv("ARTEX_CONFIG")
	if cfg == "" {
		return ""
	}
	// ARTEX_CONFIG = <repo>\pentest-ai\config\config.json
	return filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(cfg))), "pentest-ai", "runtime", "logs", "chat2api.wake")
}

// chat2apiUp reports whether the Chat2API OpenAI-compatible proxy is answering.
func chat2apiUp() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, chat2apiModelsURL, nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// wakeChat2API requests a wake-up from the watcher and waits briefly for the
// proxy to come up. A timeout is logged, never returned as an API error: the
// operator may not have logged into a Chat2API provider account yet.
func wakeChat2API() (bool, error) {
	if chat2apiUp() {
		return false, nil
	}
	flag := chat2apiWakeFlag()
	if flag != "" {
		if err := os.MkdirAll(filepath.Dir(flag), 0755); err == nil {
			if err := os.WriteFile(flag, []byte("wake\n"), 0644); err != nil {
				log.Printf("[chat2api] 写入唤醒标记失败: %v", err)
			} else {
				log.Printf("[chat2api] 已发出唤醒请求 %s", flag)
			}
		}
	} else {
		log.Printf("[chat2api] ARTEX_CONFIG 未设置，无法定位唤醒标记")
	}
	deadline := time.Now().Add(chat2apiWakeWait)
	for time.Now().Before(deadline) {
		if chat2apiUp() {
			log.Printf("[chat2api] 代理已就绪 %s", chat2apiModelsURL)
			return true, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	log.Printf("[chat2api] 唤醒请求已发出，等待 Chat2API 登录供应商账号")
	return false, nil
}
