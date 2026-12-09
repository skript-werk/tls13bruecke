package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// Ende-zu-Ende: Programm --TLS 1.2--> Bruecke --TLS 1.3--> Hanseatic.
// Braucht Internet. Die CA landet in einem Testordner, nicht im Profil.
func TestEndeZuEnde(t *testing.T) {
	if os.Getenv("BRUECKE_ONLINE") == "" {
		t.Skip("BRUECKE_ONLINE=1 setzen fuer den Online-Test")
	}
	t.Setenv("LOCALAPPDATA", t.TempDir())
	z, err := ladeCA(true)
	if err != nil {
		t.Fatal(err)
	}
	if laeuft() {
		t.Fatal("auf " + adresse + " laeuft schon eine Bruecke")
	}
	go starteBruecke()
	for i := 0; i < 50 && !laeuft(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	defer beenden()

	pool := x509.NewCertPool()
	pool.AddCert(z.caCert)
	pu, _ := url.Parse("http://" + adresse)
	var version uint16
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS12},
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Get("https://meine.hanseaticbank.de/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	version = r.TLS.Version
	t.Logf("Status %s, Programmseite %s, %d Bytes", r.Status, tlsName(version), len(b))
	if r.StatusCode != 200 || !strings.Contains(string(b), "Hanseatic") {
		t.Fatalf("unerwartete Antwort: %s", r.Status)
	}

	// Fremde Domains werden abgelehnt.
	if _, err := c.Get("https://www.google.de/"); err == nil {
		t.Fatal("google.de haette abgelehnt werden muessen")
	}

	// PAC-Skript
	r, err = lokalerKlient.Get(pacURL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(r.Body)
	r.Body.Close()
	t.Logf("PAC:\n%s", b)
}

func TestHostname(t *testing.T) {
	for h, soll := range map[string]bool{
		"meine.hanseaticbank.de": true, "connecthb.hanseaticbank.de": true,
		"": false, "a..b": false, ".hanseaticbank.de": false, "x\x00.hanseaticbank.de": false, "ä.hanseaticbank.de": false,
	} {
		if gueltigerHostname(h) != soll {
			t.Errorf("%q: erwartet %v", h, soll)
		}
	}
}

// Legt Testzertifikate der ECHTEN (installierten) CA ab, damit man pruefen kann,
// ob Windows die Name Constraints durchsetzt (mit X509Chain in PowerShell:
// www.google.de muss HasNotPermittedNameConstraint liefern).
// Nur mit BRUECKE_ECHT_EXPORT=<Ordner>.
func TestExportEchteCA(t *testing.T) {
	p := os.Getenv("BRUECKE_ECHT_EXPORT")
	if p == "" {
		t.Skip()
	}
	z, err := ladeCA(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"meine.hanseaticbank.de", "www.google.de"} {
		c, _ := z.zertFuer(h)
		os.WriteFile(p+`\`+h+".cer", c.Certificate[0], 0o644)
	}
}

// Name Constraints: Ein Zertifikat der CA fuer eine fremde Domain muss scheitern.
func TestNameConstraints(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	z, err := ladeCA(true)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(z.caCert)
	for host, sollOK := range map[string]bool{"meine.hanseaticbank.de": true, "hanseaticbank.de": true, "www.google.de": false, "hanseaticbank.de.evil.com": false} {
		c, err := z.zertFuer(host)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: host})
		if (err == nil) != sollOK {
			t.Errorf("%s: erwartet ok=%v, Fehler=%v", host, sollOK, err)
		}
	}
	// DPAPI-Rundreise
	z2, err := ladeCA(false)
	if err != nil || fingerabdruck(z2.caCert) != fingerabdruck(z.caCert) || !z2.caKey.Equal(z.caKey) {
		t.Fatalf("CA neu laden fehlgeschlagen: %v", err)
	}
}
