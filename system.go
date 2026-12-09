package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	inetKey     = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	runKey      = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
	runName     = "TLS13Bruecke"
	keinFenster = 0x08000000 // CREATE_NO_WINDOW
)

// ---- Log ----

var logger = log.New(os.Stderr, "", log.LstdFlags)

func oeffneLog() {
	p := filepath.Join(filepath.Dir(exePfad()), "bruecke.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 1<<20 {
		os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	logger.SetOutput(f)
}

func logf(format string, a ...any) {
	logger.Printf(format, a...)
	if still {
		fmt.Printf(format+"\n", a...)
	}
}

// ---- Meldungen ----

var (
	user32         = syscall.NewLazyDLL("user32.dll")
	procMessageBox = user32.NewProc("MessageBoxW")
	wininet        = syscall.NewLazyDLL("wininet.dll")
	procInetOpt    = wininet.NewProc("InternetSetOptionW")
)

func meldung(titel, text string, fehler bool) {
	if still {
		fmt.Println(text)
		return
	}
	stil := uintptr(0x40) // MB_ICONINFORMATION
	if fehler {
		stil = 0x10 // MB_ICONERROR
	}
	t, _ := syscall.UTF16PtrFromString(text)
	ti, _ := syscall.UTF16PtrFromString(titel)
	procMessageBox.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(ti)), stil|0x10000) // MB_SETFOREGROUND
}

// ---- Hilfsprogramme (reg.exe, certutil.exe) ohne Konsolenfenster ----

func ausfuehren(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: keinFenster}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func regLesen(key, name string) (string, bool) {
	out, err := ausfuehren("reg.exe", "query", key, "/v", name)
	if err != nil {
		return "", false
	}
	for _, z := range strings.Split(out, "\n") {
		felder := strings.Fields(z)
		if len(felder) >= 2 && strings.EqualFold(felder[0], name) && strings.HasPrefix(felder[1], "REG_") {
			i := strings.Index(z, felder[1]) + len(felder[1])
			return strings.TrimSpace(z[i:]), true
		}
	}
	return "", false
}

func regSetzen(key, name, wert string) error {
	if out, err := ausfuehren("reg.exe", "add", key, "/v", name, "/t", "REG_SZ", "/d", wert, "/f"); err != nil {
		return fmt.Errorf("reg add %s: %v %s", name, err, strings.TrimSpace(out))
	}
	return nil
}

func regLoeschen(key, name string) {
	ausfuehren("reg.exe", "delete", key, "/v", name, "/f")
}

// WinINet-Programme ueber geaenderte Proxy-Einstellungen informieren.
func proxyAenderungMelden() {
	procInetOpt.Call(0, 39, 0, 0) // INTERNET_OPTION_SETTINGS_CHANGED
	procInetOpt.Call(0, 37, 0, 0) // INTERNET_OPTION_REFRESH
}

func zertImSpeicher(thumb string) bool {
	_, err := ausfuehren("certutil.exe", "-user", "-store", "Root", thumb)
	return err == nil
}

// ---- Einrichten / Entfernen ----

func einrichten() error {
	exe := exePfad()
	z, err := ladeCA(true)
	if err != nil {
		return err
	}
	thumb := fingerabdruck(z.caCert)

	// 1. Bestehende Proxy-Einstellungen nicht ueberschreiben
	if akt, ok := regLesen(inetKey, "AutoConfigURL"); ok && akt != "" && akt != pacURL {
		return fmt.Errorf("in Windows ist schon ein Proxy-Skript eingetragen:\n%s\n\nDas überschreibe ich nicht. Bitte erst klären.", akt)
	}
	if v, ok := regLesen(inetKey, "ProxyEnable"); ok && v != "0x0" {
		srv, _ := regLesen(inetKey, "ProxyServer")
		return fmt.Errorf("in Windows ist schon ein Proxy eingetragen (%s).\n\nDas überschreibe ich nicht. Bitte erst klären.", srv)
	}

	// 2. Stammzertifikat in den Benutzer-Speicher (Windows fragt selbst nach)
	if !zertImSpeicher(thumb) {
		if !still {
			meldung("TLS13Bruecke – Zertifikat",
				"Gleich fragt Windows, ob das Zertifikat\n\""+z.caCert.Subject.CommonName+"\"\ninstalliert werden soll.\n\n"+
					"Fingerabdruck (SHA1):\n"+thumb+"\n\n"+
					"Es gilt nur für "+strings.Join(zielDomains, ", ")+" und wurde nur auf diesem PC erzeugt.\nBitte mit \"Ja\" bestätigen.", false)
		}
		out, err := ausfuehren("certutil.exe", "-user", "-addstore", "Root", caCertPfad())
		if err != nil || !zertImSpeicher(thumb) {
			return fmt.Errorf("Zertifikat wurde nicht installiert (abgelehnt?).\n%s", strings.TrimSpace(out))
		}
		logf("CA %s im Benutzer-Speicher \"Stammzertifizierungsstellen\" installiert", thumb)
	}

	// 3. Proxy-Skript: nur die Ziel-Domains laufen ueber die Bruecke
	if err := regSetzen(inetKey, "AutoConfigURL", pacURL); err != nil {
		return err
	}
	proxyAenderungMelden()
	logf("Proxy-Skript %s eingetragen", pacURL)

	// 4. Autostart beim Anmelden
	if err := regSetzen(runKey, runName, `"`+exe+`"`); err != nil {
		return err
	}

	// 5. Bruecke jetzt starten
	if err := imHintergrundStarten(exe); err != nil {
		return err
	}
	meldung("TLS13Bruecke", "Eingerichtet.\n\n"+
		"Die Brücke läuft und startet ab jetzt bei jeder Anmeldung.\n"+
		"Verbindungen zu "+strings.Join(zielDomains, ", ")+" laufen über sie, alles andere direkt.\n\n"+
		"Banking4 bitte neu starten, dann den Abruf versuchen.\n\n"+
		"Protokoll: "+filepath.Join(filepath.Dir(exe), "bruecke.log"), false)
	return nil
}

func imHintergrundStarten(exe string) error {
	if laeuft() {
		return nil
	}
	cmd := exec.Command(exe)
	cmd.Dir = filepath.Dir(exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true,
		CreationFlags: 0x00000008 | 0x00000200 | keinFenster} // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
	if err := cmd.Start(); err != nil {
		return err
	}
	cmd.Process.Release()
	for i := 0; i < 30; i++ {
		if laeuft() {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("die Brücke ist nicht angelaufen, siehe bruecke.log")
}

func entfernen() error {
	var fehler []string
	if err := beenden(); err != nil {
		fehler = append(fehler, err.Error())
	}
	regLoeschen(runKey, runName)
	if akt, ok := regLesen(inetKey, "AutoConfigURL"); ok && akt == pacURL {
		regLoeschen(inetKey, "AutoConfigURL")
		proxyAenderungMelden()
	}
	if z, err := ladeCA(false); err == nil {
		thumb := fingerabdruck(z.caCert)
		if zertImSpeicher(thumb) {
			out, _ := ausfuehren("certutil.exe", "-user", "-delstore", "Root", thumb)
			if zertImSpeicher(thumb) {
				fehler = append(fehler, "Zertifikat "+thumb+" ist noch installiert:\n"+strings.TrimSpace(out))
			}
		}
	}
	if len(fehler) == 0 {
		os.RemoveAll(datenOrdner())
	}
	logf("entfernt")
	if len(fehler) > 0 {
		return errors.New(strings.Join(fehler, "\n\n"))
	}
	meldung("TLS13Bruecke", "Entfernt: Autostart, Proxy-Skript, Zertifikat und Schlüssel.\nDer Ordner mit dem Programm kann gelöscht werden.", false)
	return nil
}

func statusText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "TLS13Bruecke %s\n\n", version)
	if laeuft() {
		fmt.Fprintf(&b, "Brücke: läuft auf %s\n", adresse)
	} else {
		b.WriteString("Brücke: läuft NICHT\n")
	}
	if akt, ok := regLesen(inetKey, "AutoConfigURL"); ok && akt == pacURL {
		b.WriteString("Proxy-Skript: eingetragen\n")
	} else {
		b.WriteString("Proxy-Skript: nicht eingetragen\n")
	}
	if _, ok := regLesen(runKey, runName); ok {
		b.WriteString("Autostart: ja\n")
	} else {
		b.WriteString("Autostart: nein\n")
	}
	if z, err := ladeCA(false); err == nil {
		thumb := fingerabdruck(z.caCert)
		inst := "NICHT installiert"
		if zertImSpeicher(thumb) {
			inst = "installiert"
		}
		fmt.Fprintf(&b, "Zertifikat: %s (%s)\n", inst, thumb)
	} else {
		b.WriteString("Zertifikat: noch nicht erzeugt\n")
	}
	return b.String()
}
