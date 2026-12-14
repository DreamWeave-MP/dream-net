# Local patches to vendored C

Every change dream-net makes to upstream C lives here as one git-style unified diff per
concern, never as an untracked edit under `vendor/`. Every vendored file not named by a patch
is byte-identical to upstream at its pin.

| Patch | File | Why |
| --- | --- | --- |
| `0001-netcode-server-port-zero-public-address.patch` | `netcode/netcode.c` | A server created on port 0 kept port 0 as its public address, so tokens naming the bound port failed the server-address check. Approved by the campaign director; not yet sent upstream. |
| `0002-netcode-windows-exclusive-address-use.patch` | `netcode/netcode.c` | On Windows another socket could bind netcode's port on a more specific address, before or after it, and take the datagrams sent to that address. Sets `SO_EXCLUSIVEADDRUSE` before `bind`, so either bind fails as on Linux and macOS. Approved by the project owner. Reported upstream: [netcode#227](https://github.com/mas-bandwidth/netcode/issues/227). |
| `0003-netcode-windows-keep-socket-error.patch` | `netcode/netcode.c` | A successful `closesocket` resets Windows' last error, and every failed socket create closes the socket before returning, so the cause of the failure was lost. Saves and restores the error around `closesocket`. Approved by the project owner. Reported upstream in [netcode#227](https://github.com/mas-bandwidth/netcode/issues/227). |
| `0004-netcode-server-bind-address.patch` | `netcode/netcode.h`, `netcode/netcode.c` | A server always listened on every interface, whatever address it was given, so one created for 127.0.0.1 was open to the network. The server config can name the address to bind; without one nothing changes. Not yet sent upstream. |
| `0005-netcode-bind-challenge-to-connect-token.patch` | `netcode/netcode.c` | The server accepted a connection response without checking that its challenge token was issued for the connect token that opened the attempt. A challenge token now authenticates the token's MAC and the attempt's server nonce and only decrypts for them. The packets keep their format, so peers of either version connect. Not yet sent upstream. |
| `0006-netcode-release-lapsed-handshakes.patch` | `netcode/netcode.c` | The server remembers 2048 connect tokens and kept one that was presented but never connected for the token's whole life, so abandoned handshakes could fill the history and keep new clients out. When the history is full, an attempt that can no longer complete gives up its place. A token that connected, or ended its handshake, still keeps its place until it expires. Not yet sent upstream. |
| `0007-sodium-refuse-xbox-builds.patch` | `netcode/sodium/sodium.c` | Built for Xbox, the bundled libsodium leaves out its only random source and reports nothing, so keys and nonces would be whatever was in memory. Such a build now stops with an error. Not yet sent upstream. |

A patch:

- is named `NNNN-short-description.patch` and applied in the order `vendor/PROVENANCE.toml`
  lists it;
- uses paths relative to `native/vendor/` (`a/netcode/netcode.c`, `b/netcode/netcode.c`), so
  `git apply` run inside a pristine copy of the vendored tree reproduces `vendor/`;
- has a `[[patch]]` entry in `vendor/PROVENANCE.toml` with its `file`, `sha256`, `applies_to`
  and `reason`, and the `sha256` of every file it touches is updated there;
- names the upstream issue or pull request it was sent to, when it was.

`native/tools/verify-vendor --fetch` re-derives `vendor/` from upstream plus these patches and
fails on any difference.
