@echo off
rem Baut TLS13Bruecke.exe nach dist\ (wie der GitHub-Build).
rem Braucht Go ab 1.24 (https://go.dev/dl/). Liegt go.exe nicht im PATH,
rem vorher setzen:  set GO=C:\Pfad\zu\go\bin\go.exe
cd /d "%~dp0"
if "%GO%"=="" set GO=go
set GOTOOLCHAIN=local
set CGO_ENABLED=0
"%GO%" vet . || (echo FEHLER bei go vet & pause & exit /b 1)
"%GO%" test . || (echo FEHLER bei go test & pause & exit /b 1)
"%GO%" build -trimpath -ldflags "-s -w -H windowsgui" -o dist\TLS13Bruecke.exe . || (echo FEHLER beim Bauen & pause & exit /b 1)
certutil -hashfile dist\TLS13Bruecke.exe SHA256 | findstr /v ":"
echo FERTIG: %~dp0dist\TLS13Bruecke.exe
