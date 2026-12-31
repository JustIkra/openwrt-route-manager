package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func (p *Plan) WriteChecked(ctx context.Context, binary, target string) error {
	info, err := os.Lstat(target)
	if err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0111 != 0 {
			return errors.New("output must be a regular non-executable file")
		}
		for _, input := range p.inputs {
			src, err := os.Stat(input)
			if err != nil || os.SameFile(info, src) {
				return errors.New("cannot overwrite an input file")
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	// A directory-based sing-box setup may load every .json file on reload.
	tmp, err := os.CreateTemp(dir, ".route-manager-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(p.data); err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}

	checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(checkCtx, binary, "check", "-c", tmp.Name())
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		if checkCtx.Err() != nil {
			return checkCtx.Err()
		}
		if cmd.ProcessState == nil {
			return errors.New("cannot start sing-box, specify -sing-box PATH")
		}
		return fmt.Errorf("sing-box check failed (exit %d), keeping previous file", cmd.ProcessState.ExitCode())
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), target)
}
