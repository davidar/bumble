ESPHOME PROXY
=============

A Bluetooth proxy for [Home Assistant](https://www.home-assistant.io/) on any controller
Bumble can open. It speaks the ESPHome native API, the protocol an ESP32 running ESPHome's
`bluetooth_proxy` uses, so Home Assistant adds it as an ESPHome device, which then serves as
a remote Bluetooth scanner with connection slots.

```
Home Assistant (ESPHome integration) --TCP 6053, Noise--> bumble-esphome-proxy --HCI--> controller
```

What it does:

 * passive scanning (active when Home Assistant asks), forwarded as raw advertisements;
 * GATT connections up to `--connections`: connect, service discovery with handles, read,
   write with and without response, descriptors, notifications and indications, disconnect;
 * Noise encryption (`Noise_NNpsk0_25519_ChaChaPoly_SHA256`) with a key generated on first
   start into a 0600 file (`--no-noise` for plaintext), and an mDNS announcement
   (`--no-mdns` to turn it off);
 * transport supervision: when the transport goes away the API sessions stay up, held
   connections are reported gone and the scanner reads STOPPED; the transport is reopened
   with backoff, the HCI init re-run and scanning resumed. A Unix socket path is waited for.
 * recovery for a controller left initiating (connect or scan start refused with
   COMMAND_DISALLOWED): HCI Reset and Bumble's init on the same transport, then one retry.

 * pairing as the central (the PAIRING feature flag; `--no-pairing` turns it off): legacy or
   LE Secure Connections passkey entry, with each peer's passkey from a file, bonds kept in a
   0600 JSON key store. Bonded peers are encrypted on connect; a read or write (descriptors
   included) refused for insufficient authentication or encryption pairs, or encrypts with
   the bond, and is retried once; Home Assistant's pair and unpair requests work. A peer
   with a passkey on file must end authenticated (a Just Works result is refused and its
   keys deleted). Passkeys and keys are never logged: Bumble's SMP and HCI loggers are kept
   at INFO or above.

Not supported: connection parameter requests, parsed (non-raw) advertisements, the
peripheral role.

!!! info "Passkeys"
    `--passkey-file` (default `STATE_DIR/passkeys`) holds one peer per line, its address
    and either the passkey or `@` and a file whose first line is the passkey:
    ```
    # address            passkey or @file
    AA:BB:CC:DD:EE:FF    123456
    F1:22:33:44:55:66    @~/.config/my-device-pin
    ```
    The file is set to 0600 if it is looser, an `@` file that others can read is refused,
    and edits apply without a restart. A peer without an entry can still pair Just Works
    when its IO capabilities allow nothing else. Bonds go to `--bond-file` (default
    `STATE_DIR/bonds.json`).

!!! info "Admin socket"
    A program on the same host that needs the controller while the proxy is its only HCI
    host (a controller that takes one command at a time cannot have two hosts) asks the
    proxy, the way BlueZ's management socket stands between programs and the kernel's HCI
    devices. `--admin-socket` (default `$XDG_RUNTIME_DIR/bumble-esphome-proxy/admin.sock`,
    `none` turns it off) is a 0600 Unix stream socket for the same user, newline-delimited
    JSON with an `id` echoed in each reply:
    ```
    {"id": 1, "op": "hci_cmd", "opcode": 65521, "params": "01"}
        -> {"id": 1, "ok": true, "opcode": 65521, "kind": "complete", "return": "00..."}
    {"id": 2, "op": "status"}   -> {"id": 2, "ok": true, "status": {"session_up": true, ...}}
    {"id": 3, "op": "events"}   -> the status, then session_up / session_down / conn_up /
                                   conn_down / connecting lines on that connection
    ```
    A command waits for the proxy's own command in flight, is answered or refused within
    2 s (an unanswered one restarts the HCI session, as an unanswered probe does), is
    refused while the session is down, above 10 commands/s, and outside vendor (OGF 0x3F),
    informational / status (OGF 0x04 / 0x05) and LE Set Host Channel Classification.

!!! info "Running the proxy"
    ```
    pip install "bumble[esphome]"
    bumble-esphome-proxy <transport-spec> [options]
    ```
    `--help` lists the options. The Noise key, the device MAC and the static random address
    are generated once and kept in `--state-dir` (default `~/.config/bumble-esphome-proxy`).
    In Home Assistant: Settings, Devices & services, add the discovered ESPHome device (or
    add ESPHome with host and port 6053) and paste the key from `noise.key`.

!!! example "A USB dongle"
    ```
    bumble-esphome-proxy usb:0 --name my-proxy
    ```

!!! example "H4 over a Unix socket, only local clients"
    ```
    bumble-esphome-proxy unix:/run/user/1000/hci.sock --allow own
    ```
