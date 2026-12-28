package custody

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh/agent"
)

type agentProcess struct {
	stdin io.Closer
	cmd   *exec.Cmd
	done  chan struct{}
}

func (w *Worker) controlSocket() string { return filepath.Join(w.home, "S.gpg-agent") }

func (w *Worker) watchAgent(ctx context.Context) error {
	// The process we start execs cat in GnuPG's reverse daemon mode.
	// Watch a live agent connection so the service sees the agent's exit.
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", w.controlSocket())
	if err != nil {
		return errors.New("watch serving GnuPG agent")
	}
	w.watch = conn
	w.done = make(chan struct{})
	go func() {
		defer close(w.done)
		_, _ = io.Copy(io.Discard, conn)
		_ = conn.Close()
	}()
	return nil
}

func (w *Worker) env() []string {
	return []string{"GNUPGHOME=" + w.home, "HOME=" + w.home, "PATH=" + os.Getenv("PATH"), "LC_ALL=C"}
}

func (w *Worker) launch(ctx context.Context, importing bool) (*agentProcess, error) {
	args := []string{"--no-options", "--homedir", w.home, "--disable-scdaemon",
		"--pinentry-program", "/bin/false", "--no-allow-external-cache", "--no-allow-mark-trusted",
		"--no-user-trustlist", "--browser-socket", "/dev/null"}
	if importing {
		args = append(args, "--allow-loopback-pinentry", "--extra-socket", "/dev/null")
	} else {
		args = append(args, "--batch", "--no-allow-loopback-pinentry",
			"--enable-ssh-support", "--allow-preset-passphrase",
			"--max-cache-ttl", "86400", "--max-cache-ttl-ssh", "86400")
	}
	// In reverse daemon mode GnuPG watches the process it execs. Closing
	// the pipe (including on abrupt service exit) makes cat exit.
	cmd := exec.Command("gpg-agent", append(args, "--daemon", "--", "/bin/cat")...)
	cmd.Env = w.env()
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, errors.New("open GnuPG lifetime pipe")
	}
	if err := cmd.Start(); err != nil {
		_ = in.Close()
		return nil, errors.New("start GnuPG agent")
	}
	p := &agentProcess{stdin: in, cmd: cmd, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	ready, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := w.assuan(ready, w.controlSocket(), "GETINFO pid"); err == nil {
			return p, nil
		}
		select {
		case <-p.done:
			return p, errors.New("GnuPG agent exited before startup")
		case <-ready.Done():
			return p, errors.New("GnuPG agent did not become ready")
		case <-tick.C:
		}
	}
}

func (p *agentProcess) stop(w *Worker) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if _, err := os.Lstat(w.controlSocket()); err == nil {
		// GnuPG may close this connection before emitting a final response.
		// Socket removal below is the completion check.
		_, _ = w.assuan(ctx, w.controlSocket(), "KILLAGENT")
	}
	_ = p.stdin.Close()
	select {
	case <-p.done:
	case <-ctx.Done():
		_ = p.cmd.Process.Kill()
		return errors.New("GnuPG lifetime process did not exit")
	}
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		_, control := os.Lstat(w.controlSocket())
		_, ssh := os.Lstat(w.SSHSocket)
		_, openpgp := os.Lstat(w.OpenPGPSocket)
		if errors.Is(control, os.ErrNotExist) && errors.Is(ssh, os.ErrNotExist) && errors.Is(openpgp, os.ErrNotExist) {
			return nil
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return errors.New("GnuPG sockets did not close")
		}
	}
}

func (w *Worker) command(ctx context.Context, program string, stdin []byte, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = w.env()
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd
}

func commandOutput(ctx context.Context, cmd *exec.Cmd, operation string) ([]byte, error) {
	out, err := cmd.Output()
	if err != nil {
		// GnuPG output may include key metadata and diagnostics from
		// untrusted packets. Keep it out of errors and telemetry.
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s: %w", operation, ctx.Err())
		}
		return nil, fmt.Errorf("%s failed", operation)
	}
	return out, nil
}

func (w *Worker) run(ctx context.Context, operation, program string, stdin []byte, args ...string) ([]byte, error) {
	return commandOutput(ctx, w.command(ctx, program, stdin, args...), operation)
}

func (w *Worker) gpgCommand(ctx context.Context, stdin []byte, args ...string) *exec.Cmd {
	flags := []string{"--no-options", "--batch", "--no-tty", "--no-autostart",
		"--no-auto-key-locate", "--no-auto-key-retrieve", "--no-auto-key-import"}
	return w.command(ctx, "gpg", stdin, append(flags, args...)...)
}

func (w *Worker) gpg(ctx context.Context, operation string, stdin []byte, args ...string) ([]byte, error) {
	return commandOutput(ctx, w.gpgCommand(ctx, stdin, args...), operation)
}

func (w *Worker) importBundle(ctx context.Context, bundle, passphrase []byte) error {
	r, pipe, err := os.Pipe()
	if err != nil {
		return errors.New("open GnuPG passphrase pipe")
	}
	defer func() { _ = r.Close() }()
	_, writeErr := pipe.Write(passphrase)
	closeErr := pipe.Close()
	if writeErr != nil || closeErr != nil {
		return errors.New("write GnuPG passphrase pipe")
	}
	cmd := w.gpgCommand(ctx, bundle, "--pinentry-mode", "loopback", "--passphrase-fd", "3", "--import")
	cmd.ExtraFiles = []*os.File{r}
	_, err = commandOutput(ctx, cmd, "import protected working subkeys")
	return err
}

func (w *Worker) assuan(ctx context.Context, socket, line string) ([]byte, error) {
	out, err := w.run(ctx, "contact private GnuPG agent", "gpg-connect-agent", nil,
		"--no-autostart", "--raw-socket", socket, line, "/bye")
	if err != nil {
		return nil, err
	}
	if !bytes.HasSuffix(bytes.TrimSpace(out), []byte("\nOK")) && string(bytes.TrimSpace(out)) != "OK" {
		return nil, errors.New("private GnuPG agent refused request")
	}
	return out, nil
}

func (w *Worker) verifyPassphrases(ctx context.Context, passphrase []byte) error {
	// GnuPG can import already-protected private data without checking the
	// supplied passphrase. Cache insertion also accepts any passphrase.
	for _, key := range w.Identity.byRole() {
		out, err := w.run(ctx, "verify working subkey passphrase", "gpg-connect-agent", passphrase,
			"--no-autostart", "--raw-socket", w.controlSocket(), "/definqfile PASSPHRASE /dev/stdin",
			"OPTION pinentry-mode=loopback", "PASSWD --verify "+key.Keygrip, "/bye")
		if err != nil || !bytes.HasPrefix(out, []byte("OK\n")) || !bytes.HasSuffix(out, []byte("\nOK\n")) ||
			!bytes.Contains(out, []byte("\nINQUIRE PASSPHRASE\n")) || bytes.Contains(out, []byte("\nERR ")) {
			return errors.New("worker passphrase did not unlock every working subkey")
		}
	}
	return nil
}

func (w *Worker) unlock(ctx context.Context, passphrase []byte) error {
	_, err := w.assuan(ctx, w.controlSocket(), "KEYATTR "+w.Identity.Authentication.Keygrip+" Use-for-ssh: true")
	if err != nil {
		return err
	}
	libexec, err := w.run(ctx, "locate GnuPG passphrase helper", "gpgconf", nil, "--list-dirs", "libexecdir")
	if err != nil {
		return err
	}
	dir := strings.TrimSpace(string(libexec))
	if !filepath.IsAbs(dir) {
		return errors.New("GnuPG returned an invalid libexec directory")
	}
	helper := filepath.Join(dir, "gpg-preset-passphrase")
	for role, subkey := range w.Identity.byRole() {
		args := []string{"--preset", subkey.Keygrip}
		if role != "a" {
			args = append([]string{"--restricted"}, args...)
		}
		if _, err := w.run(ctx, "prime GnuPG passphrase cache", helper, passphrase, args...); err != nil {
			return err
		}
		if role != "a" {
			response, err := w.assuan(ctx, w.OpenPGPSocket, "KEYINFO "+subkey.Keygrip)
			fields := strings.Fields(string(response))
			if err != nil || len(fields) < 9 || fields[0] != "S" || fields[1] != "KEYINFO" ||
				fields[2] != subkey.Keygrip || fields[6] != "1" || fields[7] != "P" {
				return errors.New("restricted GnuPG agent cache is unavailable")
			}
		}
	}
	return w.checkSSH(ctx)
}

func (w *Worker) checkSSH(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", w.SSHSocket)
	if err != nil {
		return errors.New("SSH agent socket is unavailable")
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return errors.New("set SSH agent startup deadline")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	client := agent.NewClient(conn)
	key := w.Identity.SSHPublicKey
	keys, err := client.List()
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Marshal(), key.Marshal()) {
		return errors.New("SSH agent must advertise exactly the pinned SSH key")
	}
	probe := []byte("signer worker startup check")
	sig, err := client.Sign(key, probe)
	if err != nil || key.Verify(probe, sig) != nil {
		return errors.New("SSH agent could not sign with the pinned key")
	}
	return nil
}
