// TLS13Bruecke: lokaler Proxy, der Programmen ohne TLS 1.3 (z. B. Banking4
// unter Windows 10) den Zugang zu Servern verschafft, die nur noch TLS 1.3
// sprechen. Das Programm spricht TLS 1.2 mit der Bruecke, die Bruecke baut mit
// dem TLS-Stack von Go die TLS-1.3-Verbindung zum echten Server auf und prueft
// dabei dessen Zertifikat ganz normal gegen den Windows-Zertifikatsspeicher.
//
// Aufrufe:
//
//	TLS13Bruecke.exe               Bruecke starten (laeuft unsichtbar im Hintergrund)
//	TLS13Bruecke.exe --einrichten  Zertifikat, Proxy-Skript und Autostart einrichten, Bruecke starten
//	TLS13Bruecke.exe --entfernen   alles wieder entfernen
//	TLS13Bruecke.exe --beenden     laufende Bruecke beenden
//	TLS13Bruecke.exe --status      zeigen, ob die Bruecke laeuft und eingerichtet ist
//	--still                        Meldungen auf die Konsole statt in ein Fenster
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	version = "1.1"
	port    = "8899"
	adresse = "127.0.0.1:" + port
	pacURL  = "http://" + adresse + "/proxy.pac"
)

// Nur diese Domains (samt Unterdomains) laufen ueber die Bruecke. Das
// Stammzertifikat ist per Name Constraints ebenfalls nur fuer sie gueltig.
var zielDomains = []string{"hanseaticbank.de"}

var still bool

func main() {
	befehl := ""
	for _, a := range os.Args[1:] {
		switch strings.ToLower(a) {
		case "--still":
			still = true
		default:
			befehl = strings.ToLower(a)
		}
	}
	oeffneLog()

	var err error
	switch befehl {
	case "":
		err = starteBruecke()
	case "--einrichten":
		err = einrichten()
	case "--entfernen":
		err = entfernen()
	case "--beenden":
		err = beenden()
		if err == nil {
			meldung("TLS13Bruecke", "Die Brücke wurde beendet.", false)
		}
	case "--status":
		meldung("TLS13Bruecke", statusText(), false)
	default:
		err = fmt.Errorf("unbekannter Aufruf %q\n\nMöglich: --einrichten, --entfernen, --beenden, --status", befehl)
	}
	if err != nil {
		logf("FEHLER: %v", err)
		meldung("TLS13Bruecke – Fehler", err.Error(), true)
		os.Exit(1)
	}
}

func exePfad() string {
	p, err := os.Executable()
	if err != nil {
		return os.Args[0]
	}
	if q, err := filepath.EvalSymlinks(p); err == nil {
		p = q
	}
	return p
}

func istZiel(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, d := range zielDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// gueltigerHostname laesst nur DNS-Namen aus a-z, 0-9, '-' und '.' zu.
func gueltigerHostname(h string) bool {
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

func pacSkript() string {
	var b strings.Builder
	b.WriteString("function FindProxyForURL(url, host) {\n  host = host.toLowerCase();\n")
	for _, d := range zielDomains {
		fmt.Fprintf(&b, "  if (host == %q || dnsDomainIs(host, %q)) return \"PROXY %s; DIRECT\";\n", d, "."+d, adresse)
	}
	b.WriteString("  return \"DIRECT\";\n}\n")
	return b.String()
}
