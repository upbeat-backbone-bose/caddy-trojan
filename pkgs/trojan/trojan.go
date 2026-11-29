package trojan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/upbeat-backbone-bose/caddy-trojan/pkgs/socks"
	"github.com/upbeat-backbone-bose/caddy-trojan/pkgs/x"
)

const HeaderLen = 56

// errInvalidCRLF is returned when the protocol CRLF terminator is missing or
// malformed.
var errInvalidCRLF = errors.New("invalid CRLF terminator")

// allocByteErr, when non-nil, is returned by HandleTCP/HandleUDP instead of
// performing real memory.Alloc. Production leaves it nil; tests set it to
// simulate an mmap failure without exhausting memory.
var allocByteErr error

const (
	CmdConnect   = 1
	CmdAssociate = 3
)

// GenKey derives the Trojan authentication token of the password s and writes
// its 56-byte lowercase hex encoding into key (key must hold HeaderLen
// bytes).
//
// SHA-224 is mandated by the Trojan protocol: every trojan client
// (trojan-go, sing-box, ...) sends hex(SHA-224(password)) as the auth
// header, so the server has to compute the same digest. The plaintext
// password is never persisted — the digest is the credential and is only
// compared for equality.
//
// This is protocol token derivation, not password storage, so the
// computationally expensive hash CodeQL's go/weak-sensitive-data-hashing
// query asks for (bcrypt/argon2/scrypt) cannot be used here: it would break
// every existing trojan client.
func GenKey(s string, key []byte) {
	hash := sha256.Sum224(x.StringToByteSlice(s))
	hex.Encode(key, hash[:])
}

type Dialer interface {
	Dial(string, string) (net.Conn, error)
	ListenPacket(string, string) (net.PacketConn, error)
}

func HandleWithDialer(r io.Reader, w io.Writer, d Dialer) (int64, int64, error) {
	b := [1 + socks.MaxAddrLen + 2]byte{}

	// read command
	if _, err := io.ReadFull(r, b[:1]); err != nil {
		return 0, 0, fmt.Errorf("read command error: %w", err)
	}
	if b[0] != CmdConnect && b[0] != CmdAssociate {
		return 0, 0, errors.New("command error")
	}

	// read address
	addr, err := socks.ReadAddrBuffer(r, b[3:])
	if err != nil {
		return 0, 0, fmt.Errorf("read addr error: %w", err)
	}

	// read 0x0d, 0x0a
	if _, err := io.ReadFull(r, b[1:3]); err != nil {
		return 0, 0, fmt.Errorf("read 0x0d 0x0a error: %w", err)
	}
	if b[1] != 0x0d || b[2] != 0x0a {
		return 0, 0, errInvalidCRLF
	}

	switch b[0] {
	case CmdConnect:
		nr, nw, err := HandleTCP(r, w, addr, d)
		if err != nil {
			return nr, nw, fmt.Errorf("handle tcp error: %w", err)
		}
		return nr, nw, nil
	case CmdAssociate:
		nr, nw, err := HandleUDP(r, w, time.Minute*10, d)
		if err != nil {
			return nr, nw, fmt.Errorf("handle udp error: %w", err)
		}
		return nr, nw, nil
	default:
	}
	return 0, 0, errors.New("command error")
}
