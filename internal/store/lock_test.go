package store

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestLockProcess(t *testing.T) {
	if dir := os.Getenv("GATHER_TEST_LOCK"); dir != "" {
		f, err := Lock(dir)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		defer f.Close()
		fmt.Println("locked")
		os.Stdin.Read(make([]byte, 1))
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "private")
	child := func() *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLockProcess$")
		cmd.Env = append(os.Environ(), "GATHER_TEST_LOCK="+dir)
		return cmd
	}
	a := child()
	input, err := a.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := a.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Start(); err != nil {
		t.Fatal(err)
	}
	if line, _ := bufio.NewReader(output).ReadString('\n'); line != "locked\n" {
		t.Fatalf("holder: %q", line)
	}
	info, err := os.Stat(dir)
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
		t.Fatal(info, err)
	}
	mark := filepath.Join(dir, "gather.db")
	if err = os.WriteFile(mark, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := child().CombinedOutput(); err == nil || string(got) != "directory_busy\n" {
		t.Fatalf("contender: %s %v", got, err)
	}
	if got, err := os.ReadFile(mark); err != nil || string(got) != "original" {
		t.Fatal("state changed")
	}
	if err = a.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	a.Wait()
	if got, err := child().CombinedOutput(); err != nil {
		t.Fatalf("restart: %s %v", got, err)
	}
}

func TestDirectoryUnavailable(t *testing.T) {
	d := t.TempDir()
	if runtime.GOOS == "windows" {
		d = filepath.Join(d, "file")
		if err := os.WriteFile(d, nil, 0600); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.Chmod(d, 0500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(d, 0700)
	}
	if f, err := Lock(d); err != ErrDirectory {
		if f != nil {
			f.Close()
		}
		t.Fatal(err)
	}
}
