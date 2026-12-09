package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type bruecke struct {
	z      *zertStelle
	srv    *http.Server
	nummer atomic.Int64
	plain  *httputil.ReverseProxy
}

func starteBruecke() error {
	z, err := ladeCA(false)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", adresse)
	if err != nil {
		// Port belegt: meist laeuft die Bruecke schon.
		if laeuft() {
			logf("Start übersprungen, Brücke läuft bereits")
			return nil
		}
		return fmt.Errorf("Port %s ist belegt: %w", port, err)
	}
	b := &bruecke{z: z}
	b.plain = &httputil.ReverseProxy{
		Rewrite:   func(pr *httputil.ProxyRequest) { pr.Out.URL = pr.In.URL },
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
	}
	b.srv = &http.Server{Handler: b, ReadHeaderTimeout: 30 * time.Second}
	logf("Brücke %s gestartet auf %s, Ziele: %s", version, adresse, strings.Join(zielDomains, ", "))
	err = b.srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		logf("Brücke beendet")
		return nil
	}
	return err
}

func (b *bruecke) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		b.tunnel(w, r)
		return
	}
	if !r.URL.IsAbs() { // Anfrage an die Bruecke selbst
		switch {
		case r.URL.Path == "/proxy.pac":
			w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
			w.Header().Set("Cache-Control", "no-cache")
			io.WriteString(w, pacSkript())
		case r.URL.Path == "/status":
			fmt.Fprintf(w, "TLS13Bruecke %s laeuft\n", version)
		case r.URL.Path == "/beenden" && r.Method == http.MethodPost && r.Header.Get("X-Bruecke") == "beenden":
			io.WriteString(w, "ok\n")
			go func() { time.Sleep(200 * time.Millisecond); b.srv.Close() }()
		default:
			http.NotFound(w, r)
		}
		return
	}
	// Unverschluesseltes HTTP ueber den Proxy (nur fuer die Ziel-Domains)
	if !istZiel(r.URL.Hostname()) {
		logf("HTTP %s abgelehnt (keine Ziel-Domain)", r.URL.Host)
		http.Error(w, "TLS13Bruecke: nur fuer "+strings.Join(zielDomains, ", "), http.StatusForbidden)
		return
	}
	b.plain.ServeHTTP(w, r)
}

func (b *bruecke) tunnel(w http.ResponseWriter, r *http.Request) {
	nr := b.nummer.Add(1)
	host, p, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, p = r.Host, "443"
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if !gueltigerHostname(host) || !istZiel(host) || p != "443" {
		logf("#%d CONNECT %s abgelehnt (keine Ziel-Domain)", nr, r.Host)
		http.Error(w, "TLS13Bruecke: nur fuer "+strings.Join(zielDomains, ", "), http.StatusForbidden)
		return
	}

	// Zuerst die echte Verbindung zum Server (TLS 1.3, Zertifikat wird normal geprueft).
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second},
		Config: &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			// Die eigene CA steht im Windows-Speicher. Zum echten Server darf sie
			// nie als Vertrauensanker dienen, sonst koennte ein gestohlener
			// CA-Schluessel auch die Pruefung der Bank aushebeln.
			VerifyConnection: func(cs tls.ConnectionState) error {
				for _, kette := range cs.VerifiedChains {
					for _, c := range kette {
						if c.Equal(b.z.caCert) {
							return errors.New("Serverzertifikat stammt von der lokalen Brücken-CA – abgelehnt")
						}
					}
				}
				return nil
			},
		},
	}
	upRoh, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		logf("#%d %s: Verbindung zum Server fehlgeschlagen: %v", nr, host, err)
		http.Error(w, "TLS13Bruecke: Server nicht erreichbar: "+err.Error(), http.StatusBadGateway)
		return
	}
	up := upRoh.(*tls.Conn)
	defer up.Close()
	st := up.ConnectionState()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "kein Hijack moeglich", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		logf("#%d Hijack: %v", nr, err)
		return
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	var klientRoh net.Conn = conn
	if rw.Reader.Buffered() > 0 {
		klientRoh = &gepuffert{Conn: conn, r: rw.Reader}
	}

	// Richtung Programm: TLS 1.2 mit einem Zertifikat der lokalen CA.
	klient := tls.Server(klientRoh, &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12, // Windows 10 kann TLS 1.3 nicht zuverlaessig
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return b.z.zertFuer(host)
		},
	})
	klient.SetDeadline(time.Now().Add(20 * time.Second))
	if err := klient.Handshake(); err != nil {
		logf("#%d %s: TLS-Handshake mit dem Programm fehlgeschlagen: %v", nr, host, err)
		return
	}
	klient.SetDeadline(time.Time{})

	logf("#%d %s: verbunden (Server %s %s, Programm %s) in %d ms", nr, host,
		tlsName(st.Version), tls.CipherSuiteName(st.CipherSuite),
		tlsName(klient.ConnectionState().Version), time.Since(start).Milliseconds())

	var hoch, runter int64
	var once sync.Once
	schliessen := func() { once.Do(func() { klient.Close(); up.Close() }) }
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); hoch, _ = io.Copy(up, klient); schliessen() }()
	go func() { defer wg.Done(); runter, _ = io.Copy(klient, up); schliessen() }()
	wg.Wait()
	logf("#%d %s: getrennt nach %s (%d B gesendet, %d B empfangen)", nr, host,
		time.Since(start).Round(time.Second), hoch, runter)
}

type gepuffert struct {
	net.Conn
	r *bufio.Reader
}

func (g *gepuffert) Read(p []byte) (int, error) { return g.r.Read(p) }

func tlsName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// ---- Steuerung einer laufenden Bruecke ----

var lokalerKlient = &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}

func laeuft() bool {
	r, err := lokalerKlient.Get("http://" + adresse + "/status")
	if err != nil {
		return false
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode == 200 && strings.HasPrefix(string(b), "TLS13Bruecke")
}

func beenden() error {
	if !laeuft() {
		return nil
	}
	req, _ := http.NewRequest(http.MethodPost, "http://"+adresse+"/beenden", nil)
	req.Header.Set("X-Bruecke", "beenden")
	r, err := lokalerKlient.Do(req)
	if err != nil {
		return err
	}
	r.Body.Close()
	for i := 0; i < 20 && laeuft(); i++ {
		time.Sleep(150 * time.Millisecond)
	}
	if laeuft() {
		return errors.New("die Brücke reagiert nicht auf Beenden")
	}
	return nil
}
