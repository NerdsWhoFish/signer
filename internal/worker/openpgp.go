package worker

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/NerdsWhoFish/signer/internal/sshgate"
	"github.com/NerdsWhoFish/signer/internal/telemetry"
)

// OpenPGPBinding selects an operator-owned gpg-agent extra socket and the
// working keygrips a device may use. Keep the primary key offline.
type OpenPGPBinding struct {
	Socket     string
	Signing    string
	Decryption string
}

type openPGPWorker struct {
	socket string
	grips  map[string]string
}

func NewOpenPGP(bindings map[sshgate.Device]OpenPGPBinding) (sshgate.ServeAgent, error) {
	approved := make(map[sshgate.Device]openPGPWorker, len(bindings))
	for id, b := range bindings {
		if id.User == "" || id.Fingerprint == "" || !filepath.IsAbs(b.Socket) ||
			strings.ContainsRune(b.Socket, 0) || strings.EqualFold(b.Signing, b.Decryption) {
			return nil, errors.New("incomplete OpenPGP worker binding")
		}
		w := openPGPWorker{socket: b.Socket, grips: make(map[string]string, 2)}
		for command, grip := range map[string]string{"SIGKEY": b.Signing, "SETKEY": b.Decryption} {
			if grip == "" {
				continue
			}
			if !validOpenPGPHex(grip, 20) {
				return nil, errors.New("invalid OpenPGP keygrip")
			}
			w.grips[strings.ToUpper(grip)] = command
		}
		approved[id] = w
	}
	return func(ctx context.Context, id sshgate.Device, ep sshgate.Endpoint, stream io.ReadWriter) {
		if w, ok := approved[id]; ok && ep == sshgate.OpenPGP {
			w.serve(ctx, stream)
		} else {
			telemetry.Record(ctx, "worker.openpgp.policy", time.Now(), telemetry.BindingDenied)
		}
	}, nil
}

type openPGPSelection struct {
	command string
	grip    string
	hash    string
}

func (w openPGPWorker) serve(ctx context.Context, stream io.ReadWriter) {
	if c, ok := stream.(io.Closer); ok {
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()
	}
	client := newAssuanPeer(ctx, stream)
	if client.write("OK Signer OpenPGP agent\n") != nil {
		return
	}
	var selected openPGPSelection
	for {
		line, err := client.readLine()
		if err != nil || strings.ContainsRune(line, 0) {
			return
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "BYE" {
			_ = client.write("OK\n")
			return
		}
		reply, err := w.request(client, line, &selected)
		if err != nil {
			return
		}
		if reply.code != 0 {
			selected = openPGPSelection{}
		}
		if client.write(reply.wire()) != nil {
			return
		}
	}
}

// Record local refusals at their source. Backend replies can carry the same
// Assuan codes and are already recorded by exchange.
func refuseOpenPGP(ctx context.Context, code uint64, result telemetry.Result) assuanReply {
	telemetry.Record(ctx, "worker.openpgp.policy", time.Now(), result)
	return assuanReply{code: code}
}

func (w openPGPWorker) request(client assuanPeer, line string, selected *openPGPSelection) (assuanReply, error) {
	ctx := client.ctx
	command, arg, _ := strings.Cut(line, " ")
	switch command {
	case "RESET":
		if line == "RESET" {
			*selected = openPGPSelection{}
			return assuanReply{}, nil
		}
	case "GETINFO":
		switch line {
		case "GETINFO restricted":
			return assuanReply{}, nil
		case "GETINFO version":
			return w.exchange(ctx, assuanJob{command: "GETINFO version", kind: assuanVersion}), nil
		}
	case "OPTION":
		if line == "OPTION agent-awareness=2.1.0" {
			return assuanReply{}, nil
		}
		option, value, _ := strings.Cut(arg, "=")
		if line == "OPTION allow-pinentry-notify" ||
			((option == "ttyname" || option == "ttytype") && value != "" && !strings.ContainsAny(value, " \t")) {
			return refuseOpenPGP(ctx, assuanForbidden, telemetry.AgentOptionProbe), nil
		}
	case "SCD":
		if line == "SCD SERIALNO" {
			return refuseOpenPGP(ctx, assuanForbidden, telemetry.SmartcardProbe), nil
		}
	case "HAVEKEY":
		return w.haveKeys(ctx, arg), nil
	case "KEYINFO", "SIGKEY", "SETKEY":
		if !validOpenPGPHex(arg, 20) {
			break
		}
		grip := strings.ToUpper(arg)
		if role := w.grips[grip]; role == "" || (command != "KEYINFO" && role != command) {
			if command == "KEYINFO" {
				return refuseOpenPGP(ctx, assuanNoSecretKey, telemetry.KeyLookupMiss), nil
			}
			return refuseOpenPGP(ctx, assuanNoSecretKey, telemetry.KeyUnavailable), nil
		}
		if command == "KEYINFO" {
			return w.exchange(ctx, assuanJob{command: "KEYINFO " + grip, kind: assuanKeyInfo, grip: grip}), nil
		}
		*selected = openPGPSelection{command: command, grip: grip}
		return assuanReply{}, nil
	case "SETKEYDESC":
		// The worker is headless. Keep client-supplied descriptions out of it.
		if selected.grip != "" && arg != "" {
			return assuanReply{}, nil
		}
	case "SETHASH":
		if hash := openPGPHash(arg); selected.command == "SIGKEY" && hash != "" {
			selected.hash = hash
			return assuanReply{}, nil
		}
	case "PKSIGN", "PKDECRYPT":
		selection := *selected
		*selected = openPGPSelection{}
		return w.useKey(client, line, selection)
	}
	return refuseOpenPGP(ctx, assuanForbidden, telemetry.OperationDenied), nil
}

func (w openPGPWorker) haveKeys(ctx context.Context, arg string) assuanReply {
	var approved []string
	// The extra socket rejects --list. Stock GnuPG falls back to explicit
	// keygrips, which can include both the offline primary and working subkeys.
	if arg == "--list" || arg == "--list=1000" {
		return refuseOpenPGP(ctx, assuanForbidden, telemetry.KeyListProbe)
	}
	tokens := strings.Fields(arg)
	for _, token := range tokens {
		if !validOpenPGPHex(token, 20) {
			return refuseOpenPGP(ctx, assuanForbidden, telemetry.OperationDenied)
		}
		if grip := strings.ToUpper(token); w.grips[grip] != "" {
			approved = append(approved, grip)
		}
	}
	if len(approved) == 0 {
		if len(tokens) == 0 {
			return refuseOpenPGP(ctx, assuanNoSecretKey, telemetry.OperationDenied)
		}
		return refuseOpenPGP(ctx, assuanNoSecretKey, telemetry.KeyLookupMiss)
	}
	return w.exchange(ctx, assuanJob{command: "HAVEKEY " + strings.Join(approved, " ")})
}

func (w openPGPWorker) useKey(client assuanPeer, line string, selected openPGPSelection) (assuanReply, error) {
	if selected.command == "" || w.grips[selected.grip] != selected.command {
		return refuseOpenPGP(client.ctx, assuanNoSecretKey, telemetry.KeyUnavailable), nil
	}
	setup := []string{selected.command + " " + selected.grip}
	switch {
	case line == "PKSIGN" && selected.command == "SIGKEY" && selected.hash != "":
		return w.exchange(client.ctx, assuanJob{
			command: "PKSIGN", kind: assuanSignature, setup: append(setup, selected.hash),
		}), nil
	case (line == "PKDECRYPT" || line == "PKDECRYPT --kem=PGP") && selected.command == "SETKEY":
		ciphertext, err := client.ciphertext()
		if errors.Is(err, errAssuanCanceled) {
			return assuanReply{code: assuanCanceled}, nil
		}
		if err != nil {
			return assuanReply{}, err
		}
		return w.exchange(client.ctx, assuanJob{
			command: line, kind: assuanDecryption, setup: setup, ciphertext: ciphertext,
		}), nil
	default:
		return refuseOpenPGP(client.ctx, assuanForbidden, telemetry.OperationDenied), nil
	}
}

func (w openPGPWorker) exchange(ctx context.Context, job assuanJob) (result assuanReply) {
	op := "worker.openpgp.lookup"
	switch job.kind {
	case assuanSignature:
		op = "worker.openpgp.sign"
	case assuanDecryption:
		op = "worker.openpgp.decrypt"
	}
	ctx, done := telemetry.Start(ctx, op)
	defer func() { done(result.code == 0) }()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", w.socket)
	if err != nil {
		return assuanReply{code: assuanFailed}
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return assuanReply{code: assuanFailed}
	}
	// Each job starts on a fresh connection. Require the agent to report
	// restricted mode before sending any key selection or operation.
	backend := newAssuanPeer(ctx, conn)
	if reply := backend.reply(assuanJob{}); reply.code != 0 {
		return assuanReply{code: assuanFailed}
	}
	if reply := backend.transact(assuanJob{command: "GETINFO restricted"}); reply.code != 0 {
		return assuanReply{code: assuanFailed}
	}
	for _, command := range job.setup {
		if reply := backend.transact(assuanJob{command: command}); reply.code != 0 {
			return reply
		}
	}
	return backend.transact(job)
}

func openPGPHash(arg string) string {
	algo, digest, _ := strings.Cut(arg, " ")
	var size int
	switch algo {
	case "8":
		size = 32 // SHA-256
	case "9":
		size = 48 // SHA-384
	case "10":
		size = 64 // SHA-512
	case "11":
		size = 28 // SHA-224
	default:
		return ""
	}
	if !validOpenPGPHex(digest, size) {
		return ""
	}
	return "SETHASH " + algo + " " + strings.ToUpper(digest)
}

func validOpenPGPHex(value string, size int) bool {
	if len(value) != size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
