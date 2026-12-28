package worker

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
)

const (
	assuanLineSize = 1002 // Libassuan ASSUAN_LINELENGTH, including CR/LF.
	maxCiphertext  = 4096 // gpg-agent MAXLEN_CIPHERTEXT.
	maxAssuanReply = 8192

	assuanFailed      = 1
	assuanNoSecretKey = 17
	assuanForbidden   = 251
	assuanCanceled    = 277
	assuanAgentSource = 4 << 24 // GPG_ERR_SOURCE_GPGAGENT.
)

var (
	errAssuanProtocol = errors.New("invalid OpenPGP agent message")
	errAssuanCanceled = errors.New("OpenPGP ciphertext canceled")
)

type assuanPeer struct {
	ctx context.Context
	in  *bufio.Reader
	out io.Writer
}

func newAssuanPeer(ctx context.Context, stream io.ReadWriter) assuanPeer {
	return assuanPeer{ctx: ctx, in: bufio.NewReaderSize(stream, assuanLineSize), out: stream}
}

func (p assuanPeer) readLine() (string, error) {
	if err := p.ctx.Err(); err != nil {
		return "", err
	}
	buf, err := p.in.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	line := strings.TrimSuffix(string(buf[:len(buf)-1]), "\r")
	if len(line) > assuanLineSize-2 || strings.ContainsRune(line, '\r') {
		return "", errAssuanProtocol
	}
	return line, p.ctx.Err()
}

func (p assuanPeer) write(wire string) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	if n, err := io.WriteString(p.out, wire); err != nil {
		return err
	} else if n != len(wire) {
		return io.ErrShortWrite
	}
	return nil
}

func (p assuanPeer) ciphertext() ([]byte, error) {
	if err := p.write("S INQUIRE_MAXLEN 4096\nINQUIRE CIPHERTEXT\n"); err != nil {
		return nil, err
	}
	var data []byte
	for {
		line, err := p.readLine()
		if err != nil {
			return nil, err
		}
		switch line {
		case "CAN":
			return nil, errAssuanCanceled
		case "END":
			if len(data) == 0 {
				return nil, errAssuanProtocol
			}
			return data, nil
		}
		payload, ok := strings.CutPrefix(line, "D ")
		if !ok || payload == "" {
			return nil, errAssuanProtocol
		}
		data, err = appendAssuanData(data, payload, maxCiphertext)
		if err != nil {
			return nil, err
		}
	}
}

type assuanKind uint8

const (
	assuanAcknowledgment assuanKind = iota
	assuanVersion
	assuanKeyInfo
	assuanSignature
	assuanDecryption
)

type assuanJob struct {
	command    string
	kind       assuanKind
	grip       string
	setup      []string
	ciphertext []byte
}

type assuanReply struct {
	code   uint64
	status string
	data   []byte
}

func (r assuanReply) wire() string {
	if r.code != 0 {
		// GnuPG checks the error source before treating denied startup options as
		// evidence of a restricted connection.
		code := assuanAgentSource | r.code&0xffff
		return "ERR " + strconv.FormatUint(code, 10) + " OpenPGP operation failed\n"
	}
	return r.status + encodeAssuanData(r.data) + "OK\n"
}

func (p assuanPeer) transact(job assuanJob) assuanReply {
	if p.write(job.command+"\n") != nil {
		return assuanReply{code: assuanFailed}
	}
	return p.reply(job)
}

func (p assuanPeer) reply(job assuanJob) assuanReply {
	var r assuanReply
	inquired := false
	for range 64 {
		line, err := p.readLine()
		if err != nil {
			break
		}
		kind, arg, _ := strings.Cut(line, " ")
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case kind == "OK" && r.complete(job.kind, inquired):
			return r
		case kind == "ERR":
			code, _, _ := strings.Cut(arg, " ")
			if n, err := strconv.ParseUint(code, 10, 32); err == nil && n&0xffff != 0 {
				return assuanReply{code: n}
			}
		case kind == "D" && job.acceptsData(inquired) && arg != "":
			r.data, err = appendAssuanData(r.data, arg, maxAssuanReply)
			if err == nil {
				continue
			}
		case kind == "S":
			if r.acceptStatus(arg, job, inquired) {
				continue
			}
		case line == "INQUIRE CIPHERTEXT" && job.kind == assuanDecryption && !inquired:
			if p.write(encodeAssuanData(job.ciphertext)+"END\n") == nil {
				inquired = true
				continue
			}
		}
		break
	}
	return assuanReply{code: assuanFailed}
}

func (j assuanJob) acceptsData(inquired bool) bool {
	return j.kind == assuanVersion || j.kind == assuanSignature || j.kind == assuanDecryption && inquired
}

func (r assuanReply) complete(kind assuanKind, inquired bool) bool {
	switch kind {
	case assuanAcknowledgment:
		return true
	case assuanKeyInfo:
		return r.status != ""
	case assuanVersion, assuanSignature:
		return len(r.data) > 0
	case assuanDecryption:
		return inquired && len(r.data) > 0
	default:
		return false
	}
}

func (r *assuanReply) acceptStatus(status string, job assuanJob, inquired bool) bool {
	switch job.kind {
	case assuanKeyInfo:
		fields := strings.Fields(status)
		if r.status == "" && len(fields) >= 3 && fields[0] == "KEYINFO" && fields[1] == job.grip {
			r.status = "S " + strings.Join(fields, " ") + "\n"
			return true
		}
	case assuanDecryption:
		if limit, ok := strings.CutPrefix(status, "INQUIRE_MAXLEN "); ok && !inquired {
			max, err := strconv.Atoi(limit)
			return err == nil && max >= len(job.ciphertext) && max <= maxCiphertext
		}
		if inquired && r.status == "" && (status == "PADDING 0" || status == "PADDING 1") {
			r.status = "S " + status + "\n"
			return true
		}
	}
	return false
}

func appendAssuanData(data []byte, payload string, limit int) ([]byte, error) {
	for len(payload) != 0 {
		if len(data) == limit {
			return nil, errAssuanProtocol
		}
		b := payload[0]
		payload = payload[1:]
		if b == '%' {
			if len(payload) < 2 {
				return nil, errAssuanProtocol
			}
			n, err := strconv.ParseUint(payload[:2], 16, 8)
			if err != nil {
				return nil, errAssuanProtocol
			}
			b, payload = byte(n), payload[2:]
		}
		data = append(data, b)
	}
	return data, nil
}

func encodeAssuanData(data []byte) string {
	const hexDigits = "0123456789ABCDEF"
	// At worst each byte expands into a three-byte percent escape.
	const chunkSize = (assuanLineSize - 4) / 3
	var wire strings.Builder
	for len(data) > 0 {
		n := min(len(data), chunkSize)
		wire.WriteString("D ")
		for _, b := range data[:n] {
			if b <= ' ' || b >= 127 || b == '%' {
				wire.WriteByte('%')
				wire.WriteByte(hexDigits[b>>4])
				wire.WriteByte(hexDigits[b&15])
			} else {
				wire.WriteByte(b)
			}
		}
		wire.WriteByte('\n')
		data = data[n:]
	}
	return wire.String()
}
