# TLS13Bruecke

Macht den **Hanseatic-Bank-Abruf in Banking4 unter Windows 10** wieder möglich.

> ⚠️ **Inoffiziell, ohne Gewähr, ohne Support.**
> Kein Produkt von Subsembly oder der Hanseatic Bank, keine Verbindung zu ihnen.
> Die Brücke installiert ein eigenes Stammzertifikat in deinem Windows-Benutzerkonto
> (siehe [Sicherheit](#sicherheit)). Lies diese Seite ganz, bevor du sie nutzt.
> Wenn du Windows 11 verwenden kannst, brauchst du die Brücke nicht.

## Für wen?

- Windows 10
- Banking4 (Windows) mit einem Konto der Hanseatic Bank (Screen-Scraper)
- Fehlermeldung beim Abruf: *„Es konnte kein geschützter SSL/TLS-Kanal erstellt werden“*

**Andere Programme (ungetestet):** Die Brücke ist nicht auf Banking4
beschränkt. Sie kann jedem Windows-10-Programm helfen, das die TLS-Funktion von
Windows nutzt und die Proxy-Einstellungen von Windows beachtet. Ein Kandidat ist
der **Lexware FinanzManager**, der bei der Hanseatic unter Windows 10 mit
*„Verarbeitung nicht möglich (9010) / Es ist ein technischer Fehler aufgetreten
(9210)“* bzw. *WebException-Status 10* scheitert. Ausprobiert ist das noch nicht.
Wenn du es testest, gib bitte Rückmeldung, ob es funktioniert hat oder nicht, am
besten als [Issue](https://github.com/skript-werk/tls13bruecke/issues) mit
Programm, Version und Ergebnis.

## Warum passiert das?

Seit Januar 2026 nimmt die Hanseatic Bank (`meine.hanseaticbank.de`,
`connecthb.hanseaticbank.de`) nur noch Verbindungen mit **TLS 1.3** an.
Banking4 nutzt die TLS-Funktion von Windows (Schannel), und **Windows 10 kann kein
TLS 1.3**. Microsoft rüstet das dort auch nicht mehr nach.

**Warum geht es dann im Browser?** Browser verlassen sich nicht auf die
TLS-Funktion von Windows, sondern bringen ihre eigene mit: Chrome und Edge nutzen
BoringSSL von Google, Firefox nutzt NSS von Mozilla. Deshalb können sie auch unter
Windows 10 TLS 1.3 und öffnen die Hanseatic-Seite ohne Probleme. Banking4 dagegen
ist auf das angewiesen, was Windows 10 bereitstellt.

**Genau das ist die Idee der Brücke:** Sie übersetzt zwischen den Protokollen und
bringt dafür, wie ein Browser, ihre eigene TLS-Technik mit. Hier ist das die
TLS-Bibliothek der Programmiersprache Go (von Google entwickelt, Open Source). Zur
Bank spricht die Brücke damit TLS 1.3, zu Banking4 das TLS 1.2, das Windows 10
beherrscht.

Subsembly empfiehlt das Update auf Windows 11.

## Wie funktioniert die Brücke?

```
Banking4 ──TLS 1.2──▶ TLS13Bruecke (nur auf deinem PC) ──TLS 1.3──▶ Hanseatic Bank
```

- Ein Proxy-Skript in den Windows-Interneteinstellungen schickt **nur**
  `*.hanseaticbank.de` über die Brücke. Alles andere geht direkt wie bisher.
- Die Brücke baut die TLS-1.3-Verbindung zur Bank auf und prüft das Zertifikat
  der Bank ganz normal.
- Zu Banking4 spricht sie TLS 1.2. Damit Banking4 ihr vertraut, braucht sie ein
  eigenes Stammzertifikat. Das wird **auf deinem PC erzeugt** und gilt **nur für
  hanseaticbank.de**.
- Banking4 selbst wird nicht verändert. Die Brücke liest keine Inhalte mit und
  speichert keine. Ins Protokoll kommen nur Hostname, Dauer und Datenmenge.

## Installation

1. Unter [Releases](../../releases) die neueste `TLS13Bruecke.exe` und
   `SHA256SUMS.txt` herunterladen.
2. **Prüfsumme kontrollieren** (PowerShell im Download-Ordner):
   ```powershell
   (Get-FileHash .\TLS13Bruecke.exe -Algorithm SHA256).Hash
   ```
   Das Ergebnis muss mit der Zahl in `SHA256SUMS.txt` übereinstimmen.
   Stimmt sie nicht: **nicht ausführen**.
3. Die Exe in einen festen Ordner legen, z. B. `C:\Tools\TLS13Bruecke\`.
   Von dort startet sie später automatisch.
4. PowerShell in diesem Ordner öffnen und einrichten:
   ```powershell
   .\TLS13Bruecke.exe --einrichten
   ```
   - Ein Fenster zeigt den Fingerabdruck des neuen Zertifikats.
   - **Windows fragt dann selbst**, ob das Zertifikat
     „TLS13-Bruecke lokal (nur hanseaticbank.de)“ installiert werden soll.
     Mit **Ja** bestätigen.
5. Banking4 **neu starten** und die Hanseatic abrufen.

Admin-Rechte sind nicht nötig. Die Brücke startet ab jetzt bei jeder Anmeldung
unsichtbar im Hintergrund.

**Windows SmartScreen / Virenscanner:** Die Exe ist nicht kostenpflichtig signiert.
SmartScreen meldet deshalb womöglich „Unbekannter Herausgeber“. Manche Virenscanner
schlagen bei kleinen Programmen an, die Zertifikate installieren. Prüfe in dem Fall
die Prüfsumme und den [Herkunftsnachweis](#herkunft-der-exe) oder baue die Exe selbst.

## Bedienung

| Befehl | Wirkung |
|---|---|
| `TLS13Bruecke.exe --einrichten` | einrichten und starten |
| `TLS13Bruecke.exe --status` | zeigt, ob die Brücke läuft und eingerichtet ist |
| `TLS13Bruecke.exe --beenden` | Brücke anhalten |
| `TLS13Bruecke.exe` | Brücke wieder starten |
| `TLS13Bruecke.exe --entfernen` | **alles rückgängig**: Autostart, Proxy-Skript, Zertifikat, Schlüssel |

Das Protokoll `bruecke.log` liegt neben der Exe.

## Deinstallation

```powershell
.\TLS13Bruecke.exe --entfernen
```

Windows fragt dabei, ob das Zertifikat gelöscht werden soll: **Ja**. Danach kann
der Ordner gelöscht werden.

## Sicherheit

Ein eigenes Stammzertifikat ist ein Eingriff in die Sicherheit deines Systems.
So ist das Risiko begrenzt:

| Punkt | Umsetzung |
|---|---|
| Zertifikat | wird **auf jedem PC neu erzeugt**, nie verteilt. Niemand außer deinem PC hat den Schlüssel |
| Gültigkeit | per **Name Constraints** nur für `hanseaticbank.de`. Windows lehnt damit ausgestellte Zertifikate für andere Seiten ab (geprüft) |
| Schlüssel | mit Windows-DPAPI verschlüsselt in `%LOCALAPPDATA%\TLS13Bruecke`, nur für dein Benutzerkonto lesbar |
| Installation | nur im Benutzer-Zertifikatsspeicher. Windows fragt dich selbst |
| Bankverbindung | Das Zertifikat der Bank wird normal geprüft. Das eigene Zertifikat wird dabei **nie** als vertrauenswürdig akzeptiert |
| Netzwerk | Die Brücke lauscht nur auf `127.0.0.1` (nicht im Netzwerk erreichbar) und leitet nur `*.hanseaticbank.de` weiter |
| Bestehende Proxy-Einstellungen | werden nicht überschrieben. Die Einrichtung bricht dann ab |

**Grenzen:** Ein Programm, das schon mit deinen Rechten auf deinem PC läuft, könnte
den Schlüssel benutzen. Es könnte dann aber nur für `hanseaticbank.de` Zertifikate
fälschen, und ein solches Programm hätte ohnehin andere Wege. Der Code wurde mit
KI-Unterstützung geschrieben und vom Autor getestet. Ein unabhängiges
Sicherheitsaudit gibt es nicht. Der Quelltext ist kurz (ca. 600 Zeilen Go, nur
Standardbibliothek). Lies ihn oder lass ihn lesen, wenn du unsicher bist.

**Empfehlung vor der Installation:** Lass den Quelltext von jemandem
durchsehen, dem du vertraust, oder gib ihn einer KI deiner Wahl zur Prüfung.
Es geht schließlich um dein Geld, deine Bankzugänge und darum, wem du bei
deinen Abrufen vertraust. Der Quelltext ist kurz genug, dass so eine Prüfung
machbar ist.

**Keine Gewohnheit daraus machen:** Ein Stammzertifikat zu installieren sollte
die große Ausnahme bleiben. Wer ein fremdes Stammzertifikat annimmt, erlaubt
dessen Aussteller, sich gegenüber dem eigenen PC als beliebige Webseite
auszugeben, also auch als Bank, Mailanbieter oder Shop, ohne dass der Browser
warnt. Genau das nutzen Betrüger und Schadprogramme: Sie fordern mit plausiblen
Begründungen dazu auf, „nur kurz“ ein Zertifikat zu bestätigen. Wie überzeugend
solche Vorwände klingen, zeigt die
[Mimikama-Warnung vom 02.12.2026](https://www.mimikama.org/warnradar/hanseatic-bank-sicherheitsupdate-falle/)
vor gefälschten „Sicherheitsupdate“-Mails im Namen der Hanseatic Bank (dort zielen
die Betrüger auf die Zugangsdaten, das Muster ist dasselbe). Bei der Brücke
ist das Risiko begrenzt (siehe Tabelle), die Windows-Abfrage beim Installieren
sieht aber genauso aus wie bei einem gefährlichen Zertifikat. Bestätige so eine
Abfrage deshalb nie, nur weil ein Programm oder eine Anleitung es verlangt,
sondern nur, wenn du genau weißt, woher das Zertifikat kommt und wofür es gilt.
Das gilt auch für diese Anleitung.

## Herkunft der Exe

Die Exe in den Releases wird **automatisch von GitHub** aus genau diesem Quelltext
gebaut ([Workflow](.github/workflows/release.yml)), nicht auf einem privaten PC.
GitHub signiert dazu einen Herkunftsnachweis. Du findest ihn unter
[Attestations](../../attestations). Mit der GitHub-Kommandozeile prüfst du ihn so:

```
gh attestation verify TLS13Bruecke.exe --repo skript-werk/tls13bruecke
```

## Selbst bauen

Go ab 1.24 installieren (https://go.dev/dl/), dann im Ordner `bauen.bat`
ausführen. Ergebnis: `dist\TLS13Bruecke.exe`.

## Getestet

Windows 10 Pro 22H2, Banking4 Home 9.4.2.9830, Dezember 2026:
- Banking4 verbindet sich über die Brücke mit `meine.` und
  `connecthb.hanseaticbank.de`.
- Die Bank verhandelt TLS 1.3 (`TLS_AES_128_GCM_SHA256`), Banking4 TLS 1.2.
- **Vollständiger Umsatzabruf mit Anmeldung und zweitem Faktor: erfolgreich**
  (20.12.2026).

Andere Programme: noch keine Rückmeldungen.

## Support

Es gibt **keinen Support**. Fragen, Verbesserungen und Fehlerberichte gern im
Online-Banking-Forum. Eine Antwort ist aber nicht garantiert. Subsembly leistet
für die Brücke ebenfalls keinen Support. Bitte dort nicht nachfragen.

## Lizenz

[MIT](LICENSE), ohne Gewähr. Die Exe enthält die Go-Standardbibliothek
(BSD-3-Clause, © The Go Authors, siehe [LIZENZEN/Go-LICENSE.txt](LIZENZEN/Go-LICENSE.txt)).
