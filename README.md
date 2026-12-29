# litedrop

[![Release downloads](docs/release-downloads.svg)](https://github.com/mitiya/litedrop/releases)

litedrop is a command-line utility for sending files and folders between computers. Share a short token for an encrypted litedrop-to-litedrop transfer with resume and SHA-256 verification. If the other person only has a browser, share a download link or open a temporary upload page.

## Install

Download the archive for your operating system and CPU from [GitHub Releases](https://github.com/mitiya/litedrop/releases). Releases include builds for Windows, Linux, macOS, FreeBSD, and Android, plus `SHA256SUMS.txt` to verify the archives.

For an Android app with a graphical interface and QR scanning, see [LiteDrop for Android](https://github.com/mitiya/litedrop-android) or [download the universal APK](https://github.com/mitiya/litedrop-android/releases/latest).

The examples assume `litedrop` is on your PATH. To run it from the extracted directory, use `./litedrop` on Unix-like systems or `.\litedrop.exe` in Windows PowerShell. On Android, extract the archive into your home directory in a shell such as Termux and run `./litedrop`.

### Install on Linux

Download and run the [installer](install.sh) with `curl` and `sh`.

```sh
curl -fsSLo install-litedrop.sh https://raw.githubusercontent.com/mitiya/litedrop/main/install.sh &&
    sh install-litedrop.sh
```

The installer selects the archive for your CPU from the latest release and verifies its SHA-256 checksum. It supports x86, x86-64, ARMv7, ARM64, and RISC-V 64. It installs to `~/.local/bin` without `sudo`. Run the installer again to update, or set `LITEDROP_BIN_DIR` to choose another directory.

If `~/.local/bin` is outside your PATH, run `~/.local/bin/litedrop -h` or add that directory to your PATH.

## Send a file to another litedrop user

![The sender types litedrop -send photo.jpg. The receiver pastes the printed command with its sample token and presses Enter at the save prompt.](docs/litedrop-demo.gif)

Start litedrop on the computer that has the file.

```sh
litedrop -send photo.jpg
```

When the short token is available, the sender prints the short receive command and its QR code. Pass `-debug` to also print the long token, which is printed automatically as a fallback when short-token publishing fails. The output below uses example tokens.

```text
litedrop 0.7.4  |  send  photo.jpg  2.4 MiB

-- receive with litedrop ------------------------------------
  short code  (recommended, type or scan):
    litedrop -recv 12345-67890-11111-22222

  QR (short code):
████████████████████████████████
████████████████████████████████
████ ▄▄▄▄▄ █  ▀ ▄█▀ ▄█ ▄▄▄▄▄ ████
████ █   █ █▀▄▀█▀▄▄▄██ █   █ ████
████ █▄▄▄█ ██▄▄▀█▄▀█▀█ █▄▄▄█ ████
████▄▄▄▄▄▄▄█ █▄▀ ▀ ▀▄█▄▄▄▄▄▄▄████
████ ▀  █▄▄▄█  ▀█▄▄▀▄▀▄█▀▄█  ████
████▄▀ █  ▄█▀▀▄▄▄▀ ▀▄▄▄▀▄▀  █████
█████▀▀ █▀▄▄ ▄▀▀█▀█▄▄█▄█ ▄██ ████
████▀▄█▄ █▄▄█ ██ ▀▄▀▄ █▀█▀▀▄▄████
█████████▄▄█▀▀█▄▀▀█  ▄▄▄ ██▄█████
████ ▄▄▄▄▄ █ ▄▀▄ ███ █▄█ ▄▀█▀████
████ █   █ █▀▀█▄  ▀ ▄▄ ▄▄▀▀█ ████
████ █▄▄▄█ █▄  ▄▄▄███ ██▄ ▀▄▀████
████▄▄▄▄▄▄▄█▄▄▄█▄█▄██▄▄███▄█▄████
████████████████████████████████
▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀

waiting for receiver...  (Ctrl+C exits)
```

Keep the sender running. Copy the entire `litedrop -recv ...` line with the short token and paste it into the receiving computer's terminal. If you type the command yourself, replace `SHORT_TOKEN` with the printed token.

```sh
litedrop -recv SHORT_TOKEN
```

Press Enter at the save prompt to use the original name. For unattended use, pass `-out "downloads/"` to save under the original name in that directory, or `-out "copy.jpg"` to choose a filename. A trailing slash tells litedrop to create the destination directory if needed.

The sender prints the long token with `-debug`, or automatically when short-token publishing fails. Use it with `-recv` if short-token lookup through Nostr fails. On a LAN, the long token can be used with `-mode direct` when the receiver can reach the sender.

## Send a folder or resume a transfer

Send a project folder and write it into a backup directory on the other computer.

```sh
# Sender
litedrop -send "project" -no-web

# Receiver
litedrop -recv SHORT_TOKEN -out "backups/"
```

The receiver creates `backups/project/` and writes the directory tree there as data arrives. If that tree already contains matching chunks, litedrop can reuse them.

After an interruption, keep the partial data and the `.part.json` file. Run the receive command again with the same destination. For a single file, keep its `.part` file as well. If the sender has stopped, restart it with the same unchanged source and use the newly printed token.

## Share a download link with a browser

To share a file with a phone or an older computer on the same network, start the sender with a fixed HTTP port.

```sh
litedrop -send "report.pdf" -web 8080 -no-nat
```

Open the printed LAN URL in the recipient's browser or scan the web-link QR code. Keep the sender running until the download finishes.

When you share a folder, the browser opens a file listing. Select individual files in the listing or use the printed **whole tree** URL to get a single uncompressed `.tar` archive. The HTTP server supports range requests, so a client such as `wget` can resume a file or archive download. Replace the sample URL with the file or archive URL printed by the sender.

```sh
wget -c --content-disposition "http://sender.example.net:8080/URL_TOKEN/"
```

Browser downloads work when the recipient can reach the sender's HTTP port. For access from another network, omit `-no-nat` to let litedrop request a port mapping. Reachability still depends on the router and firewall. If both peers can run litedrop, native relay mode is available when the HTTP port is unreachable.

## Receive files from a browser

On the computer that should receive the files, start an upload page. The example uses port 8080 and stores uploads in `incoming/`.

```sh
litedrop -upload -out "incoming/" -port 8080 -no-nat
```

Send the printed LAN URL to the person uploading files. They can open the form and select files, or use `curl` with the printed upload URL.

```sh
curl -F "file=@report.pdf" "http://receiver.example.net:8080/UPLOAD_TOKEN/"
```

Press Ctrl+C on the receiving computer to stop accepting uploads. Both browser modes use plain HTTP. Use them on a trusted network and share each link only with its intended recipients. Anyone who can reach the URL can use it to download or upload, depending on the mode.

## Connect across different networks

litedrop resolves hostnames through the operating system first. If the system resolver fails or times out, it falls back to public DNS resolvers (9.9.9.9, 208.67.222.222, 1.1.1.1, and DNS-over-HTTPS on 1.1.1.1) and, as a last resort, to built-in addresses for its default public relays and STUN servers.

The receiver defaults to `-mode auto` and tries these paths in order.

| Mode | Who connects |
| --- | --- |
| `direct` | The receiver connects to a reachable sender, commonly over a LAN. |
| `reverse` | The sender connects back to the receiver when the receiver has a reachable address and Nostr signaling succeeds. |
| `relay` | Both sides connect to a relay. litedrop can use the public Syncthing relay pool or a configured litedrop relay. |

The receiver tries the available paths automatically and prints `connected  (mode)` when it starts a transfer; a failed attempt is retried with `receive error: ... — retrying in 5s...` on stderr. To force a particular path while diagnosing a connection, pass `-mode direct`, `-mode reverse`, or `-mode relay` to the receiver.

### Use your own relay

Run the built-in relay on a host both peers can reach over TCP.

```sh
litedrop relay serve :9999
```

Point the sender at that host. Replace the example hostname with the relay's reachable address.

```sh
litedrop -send "backup.zip" -relay "relay.example.net:9999" -no-web
```

Use the printed token on the receiving computer. The token carries the relay address.

```sh
litedrop -recv SHORT_TOKEN -mode relay -out "downloads/"
```

## Options at a glance

| Option | What it does |
| --- | --- |
| `-out PATH` | Sets the receive destination or the upload directory. |
| `-port N` | Sets the listener port for native send or browser upload. Use `-web N` for the sender's browser download port. |
| `-no-web` | Disables browser downloads while sending. Use it when you only need encrypted transfers between litedrop clients. |
| `-no-nat` | Disables automatic router port mappings in send and upload modes. In send mode it also skips public Syncthing relay setup. |
| `-idle N` | Closes a sender or upload server after an idle period of `N` seconds once it has seen activity. The default is to keep running. |
| `-debug` | Shows diagnostic output, including the receiver's local SHA-256 verification progress. |

Run `litedrop -h` for the full list of options.

## Build from source

Use Go 1.24.2 or newer.

```sh
go test ./...
go build -trimpath -buildvcs=false .
```

## License

litedrop is licensed under the [BSD Zero Clause License (0BSD)](LICENSE). Third-party dependencies are covered by their respective licenses. See `THIRD-PARTY-NOTICES.txt` in the release archives.
