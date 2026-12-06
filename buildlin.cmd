@echo off
setlocal
cd /d "%~dp0"

set exename=litedrop
set GOOS=linux
set GOARCH=amd64

echo Building %exename% for %GOOS%/%GOARCH%...
go build -trimpath -buildvcs=false -ldflags "-s -w" -o "%exename%"
if errorlevel 1 (
	echo Build failed.
	pause
	exit /b 1
)

if exist "%exename%" (
	echo Built: %cd%\%exename% (linux/amd64)
) else (
	echo Build finished but %exename% was not found.
	pause
	exit /b 1
)
pause
