package hyrakennw

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

const helloSize = 2 + 32 + 32 + mlkem.EncapsulationKeySize768 + 32
const replySize = 2 + 32 + 32 + mlkem.CiphertextSize768 + 32

type handshakeKeys struct {
	send, recv, sendFinish, recvFinish [32]byte
	paddingAuth                        bool
	multipath                          bool
}

// A keyed capability tag occupies eight bytes of the existing random field.
// Old peers still see a version-1 hello and derive their unchanged keys. Both
// complete hellos are authenticated and key-confirmed, so an on-path peer
// cannot remove an offer/answer to force legacy records. The remaining 24 random
// bytes and fresh X25519/ML-KEM keys retain handshake freshness; no business 0-RTT
// or retry is introduced. A legacy peer simply does not acknowledge this tag.
func paddingCapability(seed []byte, shell, name, kind string, random, offer []byte) [32]byte {
	return authMAC(seed, "record-padding-capability/"+kind, shell, name, random[8:], offer)
}

func advertisePaddingCapability(seed []byte, shell, name, kind string, random, offer []byte) {
	mac := paddingCapability(seed, shell, name, kind, random, offer)
	copy(random[:8], mac[:8])
}

func hasPaddingCapability(seed []byte, shell, name, kind string, random, offer []byte) bool {
	mac := paddingCapability(seed, shell, name, kind, random, offer)
	return hmac.Equal(random[:8], mac[:8])
}

// A second transcript-authenticated tag uses the middle random bytes. Legacy
// readers retain the exact hello geometry. Advertise it before the existing
// padding capability because that capability authenticates random[8:].
func bondCapability(seed []byte, shell, name, kind string, random, offer []byte) [32]byte {
	return authMAC(seed, "multipath-capability/v1/"+kind, shell, name, random[16:], offer)
}
func advertiseBond(seed []byte, shell, name, kind string, random, offer []byte) {
	mac := bondCapability(seed, shell, name, kind, random, offer)
	copy(random[8:16], mac[:8])
}
func hasBond(seed []byte, shell, name, kind string, random, offer []byte) bool {
	mac := bondCapability(seed, shell, name, kind, random, offer)
	return hmac.Equal(random[8:16], mac[:8])
}

func field(w io.Writer, p []byte) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(p)))
	_, _ = w.Write(length[:])
	_, _ = w.Write(p)
}

// Authentication and key derivation bind the exact shell and its Host/SNI.
// A fresh server reply covers the complete client offer, preventing a reply
// from another handshake from installing keys on this connection.
func authMAC(key []byte, label, shell, name string, parts ...[]byte) [32]byte {
	h := hmac.New(sha256.New, key)
	field(h, []byte("hyraken-nw/hybrid/v1/"+label))
	field(h, []byte(shell))
	field(h, []byte(name))
	for _, p := range parts {
		field(h, p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func deriveHandshake(seed, x, kem, hello, reply []byte, client bool) (handshakeKeys, error) {
	h := sha256.New()
	field(h, []byte("hyraken-nw/hybrid/v1/transcript"))
	field(h, hello)
	field(h, reply)
	input := make([]byte, 0, len(x)+len(kem)+len(seed))
	input = append(input, x...)
	input = append(input, kem...)
	input = append(input, seed...)
	defer clear(input)
	var material [128]byte
	defer clear(material[:])
	if _, err := io.ReadFull(hkdf.New(sha256.New, input, h.Sum(nil), []byte("hyraken-nw/hybrid/v1/chacha20-poly1305")), material[:]); err != nil {
		return handshakeKeys{}, err
	}
	var k handshakeKeys
	if client {
		copy(k.send[:], material[:32])
		copy(k.recv[:], material[32:64])
		copy(k.sendFinish[:], material[64:96])
		copy(k.recvFinish[:], material[96:])
	} else {
		copy(k.recv[:], material[:32])
		copy(k.send[:], material[32:64])
		copy(k.recvFinish[:], material[64:96])
		copy(k.sendFinish[:], material[96:])
	}
	return k, nil
}

func clientKeys(w io.ReadWriter, seed []byte, shell, name string, mux bool, bond ...bool) (handshakeKeys, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return handshakeKeys{}, err
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return handshakeKeys{}, err
	}
	hello := make([]byte, helloSize)
	hello[0] = 1
	if mux {
		hello[1] = 1
	}
	if _, err := rand.Read(hello[2:34]); err != nil {
		return handshakeKeys{}, err
	}
	if len(bond) > 0 && bond[0] {
		advertiseBond(seed, shell, name, "offer", hello[2:34], nil)
	}
	advertisePaddingCapability(seed, shell, name, "offer", hello[2:34], nil)
	copy(hello[34:66], x.PublicKey().Bytes())
	copy(hello[66:1250], kem.EncapsulationKey().Bytes())
	mac := authMAC(seed, "client-hello", shell, name, hello[:1250])
	copy(hello[1250:], mac[:])
	if err := writeFull(w, hello); err != nil {
		return handshakeKeys{}, err
	}
	reply := make([]byte, replySize)
	if _, err := io.ReadFull(w, reply); err != nil {
		return handshakeKeys{}, err
	}
	expected := authMAC(seed, "server-hello", shell, name, hello, reply[:1154])
	if !hmac.Equal(reply[1154:], expected[:]) || reply[0] != 1 || reply[1] != hello[1] {
		return handshakeKeys{}, errors.New("N(W): server authentication failed")
	}
	peer, err := ecdh.X25519().NewPublicKey(reply[34:66])
	if err != nil {
		return handshakeKeys{}, err
	}
	xSecret, err := x.ECDH(peer)
	if err != nil {
		return handshakeKeys{}, err
	}
	defer clear(xSecret)
	kSecret, err := kem.Decapsulate(reply[66:1154])
	if err != nil {
		return handshakeKeys{}, err
	}
	defer clear(kSecret)
	keys, err := deriveHandshake(seed, xSecret, kSecret, hello, reply, true)
	if err != nil {
		return handshakeKeys{}, err
	}
	keys.multipath = len(bond) > 0 && bond[0] && hasBond(seed, shell, name, "answer", reply[2:34], hello)
	keys.paddingAuth = hasPaddingCapability(seed, shell, name, "answer", reply[2:34], hello)
	finish := authMAC(keys.sendFinish[:], "client-finish", shell, name, hello, reply)
	if err := writeFull(w, finish[:]); err != nil {
		return handshakeKeys{}, err
	}
	var confirm [32]byte
	if _, err := io.ReadFull(w, confirm[:]); err != nil {
		return handshakeKeys{}, err
	}
	expected = authMAC(keys.recvFinish[:], "server-finish", shell, name, hello, reply, finish[:])
	if !hmac.Equal(confirm[:], expected[:]) {
		return handshakeKeys{}, errors.New("N(W): server key confirmation failed")
	}
	clear(keys.sendFinish[:])
	clear(keys.recvFinish[:])
	return keys, nil
}

func serverKeys(w io.ReadWriter, seed []byte, shell, name string, bond ...bool) (handshakeKeys, bool, error) {
	hello := make([]byte, helloSize)
	if _, err := io.ReadFull(w, hello); err != nil {
		return handshakeKeys{}, false, err
	}
	expected := authMAC(seed, "client-hello", shell, name, hello[:1250])
	if !hmac.Equal(hello[1250:], expected[:]) || hello[0] != 1 || hello[1] > 1 {
		return handshakeKeys{}, false, errors.New("N(W): client authentication failed")
	}
	// The expensive KEM work starts only after the HMAC gate.
	peer, err := ecdh.X25519().NewPublicKey(hello[34:66])
	if err != nil {
		return handshakeKeys{}, false, err
	}
	kem, err := mlkem.NewEncapsulationKey768(hello[66:1250])
	if err != nil {
		return handshakeKeys{}, false, err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return handshakeKeys{}, false, err
	}
	xSecret, err := x.ECDH(peer)
	if err != nil {
		return handshakeKeys{}, false, err
	}
	defer clear(xSecret)
	kSecret, capsule := kem.Encapsulate()
	defer clear(kSecret)
	reply := make([]byte, replySize)
	reply[0] = 1
	reply[1] = hello[1]
	if _, err := rand.Read(reply[2:34]); err != nil {
		return handshakeKeys{}, false, err
	}
	multipath := len(bond) > 0 && bond[0] && hasBond(seed, shell, name, "offer", hello[2:34], nil)
	if multipath {
		advertiseBond(seed, shell, name, "answer", reply[2:34], hello)
	}
	paddingAuth := hasPaddingCapability(seed, shell, name, "offer", hello[2:34], nil)
	if paddingAuth {
		advertisePaddingCapability(seed, shell, name, "answer", reply[2:34], hello)
	}
	copy(reply[34:66], x.PublicKey().Bytes())
	copy(reply[66:1154], capsule)
	mac := authMAC(seed, "server-hello", shell, name, hello, reply[:1154])
	copy(reply[1154:], mac[:])
	if err := writeFull(w, reply); err != nil {
		return handshakeKeys{}, false, err
	}
	keys, err := deriveHandshake(seed, xSecret, kSecret, hello, reply, false)
	if err != nil {
		return handshakeKeys{}, false, err
	}
	keys.multipath = multipath
	keys.paddingAuth = paddingAuth
	var finish [32]byte
	if _, err := io.ReadFull(w, finish[:]); err != nil {
		return handshakeKeys{}, false, err
	}
	expected = authMAC(keys.recvFinish[:], "client-finish", shell, name, hello, reply)
	if !hmac.Equal(finish[:], expected[:]) {
		return handshakeKeys{}, false, errors.New("N(W): client key confirmation failed")
	}
	confirm := authMAC(keys.sendFinish[:], "server-finish", shell, name, hello, reply, finish[:])
	if err := writeFull(w, confirm[:]); err != nil {
		return handshakeKeys{}, false, err
	}
	clear(keys.sendFinish[:])
	clear(keys.recvFinish[:])
	return keys, hello[1] == 1, nil
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if n < 0 || n > len(p) {
			return io.ErrShortWrite
		}
		p = p[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
