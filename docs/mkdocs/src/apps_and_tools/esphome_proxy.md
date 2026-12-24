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

Not supported: pairing (the PAIRING feature flag is not advertised), connection parameter
requests, parsed (non-raw) advertisements.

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
