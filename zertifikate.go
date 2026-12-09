package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Das Stammzertifikat (CA) liegt im Benutzerprofil. Der private Schluessel ist
// mit DPAPI an das Windows-Konto gebunden und fuer andere Konten unlesbar.
func datenOrdner() string {
	return filepath.Join(os.Getenv("LOCALAPPDATA"), "TLS13Bruecke")
}

func caCertPfad() string { return filepath.Join(datenOrdner(), "ca.cer") }
func caKeyPfad() string  { return filepath.Join(datenOrdner(), "ca.key.dpapi") }

type zertStelle struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

func fingerabdruck(c *x509.Certificate) string {
	s := sha1.Sum(c.Raw)
	return strings.ToUpper(hex.EncodeToString(s[:]))
}

// ladeCA laedt die vorhandene CA. Mit erzeugen=true wird sie bei Bedarf neu angelegt.
func ladeCA(erzeugen bool) (*zertStelle, error) {
	certDER, err1 := os.ReadFile(caCertPfad())
	keyGesch, err2 := os.ReadFile(caKeyPfad())
	if err1 == nil && err2 == nil {
		keyDER, err := dpapiEntschluesseln(keyGesch)
		if err != nil {
			return nil, fmt.Errorf("CA-Schlüssel nicht lesbar: %w", err)
		}
		key, err := x509.ParseECPrivateKey(keyDER)
		if err != nil {
			return nil, fmt.Errorf("CA-Schlüssel defekt: %w", err)
		}
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			return nil, fmt.Errorf("CA-Zertifikat defekt: %w", err)
		}
		return &zertStelle{caCert: cert, caKey: key, cache: map[string]*tls.Certificate{}}, nil
	}
	if !erzeugen {
		return nil, errors.New("die Brücke ist noch nicht eingerichtet (TLS13Bruecke.exe --einrichten)")
	}
	return erzeugeCA()
}

func zufallsSerie() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n.Add(n, big.NewInt(1))
}

func erzeugeCA() (*zertStelle, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	jetzt := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: zufallsSerie(),
		Subject: pkix.Name{
			CommonName:   "TLS13-Bruecke lokal (nur " + strings.Join(zielDomains, ", ") + ")",
			Organization: []string{"TLS13Bruecke"},
		},
		NotBefore:             jetzt.Add(-time.Hour),
		NotAfter:              jetzt.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// Name Constraints: Windows akzeptiert von dieser CA nur Zertifikate fuer
		// die Ziel-Domains, keine anderen Namen und keine IP-Adressen.
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         zielDomains,
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyGesch, err := dpapiVerschluesseln(keyDER)
	if err != nil {
		return nil, fmt.Errorf("DPAPI: %w", err)
	}
	if err := os.MkdirAll(datenOrdner(), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(caKeyPfad(), keyGesch, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(caCertPfad(), der, 0o644); err != nil {
		return nil, err
	}
	logf("neue CA erzeugt, Fingerabdruck %s", fingerabdruck(cert))
	return &zertStelle{caCert: cert, caKey: key, cache: map[string]*tls.Certificate{}}, nil
}

// zertFuer liefert ein Serverzertifikat fuer host, signiert von der lokalen CA.
func (z *zertStelle) zertFuer(host string) (*tls.Certificate, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if c, ok := z.cache[host]; ok && time.Until(c.Leaf.NotAfter) > 24*time.Hour {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	jetzt := time.Now()
	ende := jetzt.AddDate(0, 0, 7)
	if ende.After(z.caCert.NotAfter) {
		ende = z.caCert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          zufallsSerie(),
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             jetzt.Add(-time.Hour),
		NotAfter:              ende,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, z.caCert, &key.PublicKey, z.caKey)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, z.caCert.Raw}, PrivateKey: key, Leaf: leaf}
	if len(z.cache) >= 64 { // Speicher begrenzen
		clear(z.cache)
	}
	z.cache[host] = c
	return c, nil
}

// ---- DPAPI (CryptProtectData, an das Benutzerkonto gebunden) ----

var (
	crypt32       = syscall.NewLazyDLL("crypt32.dll")
	procProtect   = crypt32.NewProc("CryptProtectData")
	procUnprotect = crypt32.NewProc("CryptUnprotectData")
	kernel32      = syscall.NewLazyDLL("kernel32.dll")
	procLocalFree = kernel32.NewProc("LocalFree")
	dpapiZusatz   = []byte("TLS13Bruecke-CA")
	cryptUIVerbot = uintptr(0x1) // CRYPTPROTECT_UI_FORBIDDEN
)

type dataBlob struct {
	n uint32
	p *byte
}

func neuerBlob(d []byte) *dataBlob {
	if len(d) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{n: uint32(len(d)), p: &d[0]}
}

func (b *dataBlob) kopie() []byte {
	out := make([]byte, b.n)
	copy(out, unsafe.Slice(b.p, b.n))
	return out
}

func dpapiVerschluesseln(d []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := procProtect.Call(uintptr(unsafe.Pointer(neuerBlob(d))), 0,
		uintptr(unsafe.Pointer(neuerBlob(dpapiZusatz))), 0, 0, cryptUIVerbot, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.p)))
	return out.kopie(), nil
}

func dpapiEntschluesseln(d []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := procUnprotect.Call(uintptr(unsafe.Pointer(neuerBlob(d))), 0,
		uintptr(unsafe.Pointer(neuerBlob(dpapiZusatz))), 0, 0, cryptUIVerbot, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.p)))
	return out.kopie(), nil
}
