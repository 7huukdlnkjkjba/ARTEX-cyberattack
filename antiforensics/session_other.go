//go:build !windows && !linux

package antiforensics

import (
	"context"
	"fmt"
)

func (s *Session) deploy() error {
	return fmt.Errorf("antiforensics session: unsupported platform %q", s.Platform)
}

func (s *Session) run(ctx context.Context, exe string, args []string, opts RunOptions) ([]byte, []byte, int, error) {
	return nil, nil, -1, fmt.Errorf("antiforensics session: unsupported platform %q", s.Platform)
}
