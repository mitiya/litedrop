@echo off
setlocal
cd /d "%~dp0"

set exename=litedrop
REM set GOARCH=386
go env GOOS GOARCH
REM go build -ldflags "-s -w"
go build -trimpath -buildvcs=false -ldflags "-s -w" -o "%exename%.exe"
if errorlevel 1 (
	echo Build failed.
	pause
	exit /b 1
)

if exist "%exename%.exe" (
	echo Built: %cd%\%exename%.exe
) else (
	echo Build finished but %exename%.exe was not found.
	pause
	exit /b 1
)

REM upx --best --lzma %exename%.exe
REM go build -compiler gccgo -gccgoflags "-s -w"
REM pause
