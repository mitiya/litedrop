# litedrop

Send files and directories between computers using a short token. Transfers between litedrop clients are encrypted, support resuming, and verify the received data with SHA-256. litedrop can use a direct connection, a reverse connection, or a relay.

## Install

Download the archive for your operating system and CPU from [GitHub Releases](../../releases). Extract it and run `litedrop` (`litedrop.exe` on Windows). On Android, run the binary from a shell such as Termux. Each release comes with `SHA256SUMS.txt` for checking the downloads.

## Send and receive

Run on the sender:

```sh
litedrop -send photo.jpg
```

Run on the receiver with the token printed by the sender:

```sh
litedrop -recv SHORT_TOKEN
```

Pass a directory to `-send` to send its contents. Use `-out` to choose where to save a transfer, `-mode` to select a connection mode, and `-debug` for diagnostics. Run `litedrop -h` for all options.

Where a port is reachable, the sender can also print a plain HTTP download link for browsers. Anyone with that link can download the data. Use `-no-web` to disable the HTTP server.

## Build from source

With Go 1.24.2 or newer:

```sh
go test ./...
go build -trimpath -buildvcs=false .
```
