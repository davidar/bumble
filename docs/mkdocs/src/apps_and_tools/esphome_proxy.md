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
