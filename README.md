# rustle

`rustle` is a Mojo TLS library, built on [rustls](https://github.com/rustls/rustls) through its C API,
[rustls-ffi](https://github.com/rustls/rustls-ffi). It covers both
sides of TLS 1.2 and 1.3. The raw bindings, for anything the API leaves out, are in `rustle.rustls`.

![Mojo Version](https://img.shields.io/badge/Mojo%F0%9F%94%A5-1.3.0-orange)
![Build Status](https://github.com/thatstoasty/rustle/actions/workflows/build.yml/badge.svg)
![Test Status](https://github.com/thatstoasty/rustle/actions/workflows/test.yml/badge.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)


## Adding the `rustle` package to your project

First, you'll need to enable the `pixi-build` preview by adding this to the `workspace` section of your `pixi.toml` file.

```bash
preview = ["pixi-build"]
```

Then, add `"https://prefix.dev/pixi-build-backends"` to the list of channels in your `pixi.toml` file. You can add it with:

```bash
pixi workspace channel add "https://prefix.dev/pixi-build-backends"
```

Next, ensure that Modular's `mojo-forge` Conda channel is included in your `Pixi` project's workspace channel list. You can add it with:

```bash
pixi workspace channel add "https://forge.mojolang.org"
```

### SOON: Installing it from `mojo-forge`

Add `rustle` to your project's dependencies and install it from Modular's `mojo-forge` Conda channel with the following command:

```bash
pixi add rustle && pixi install
```

This will add `rustle` to your project's dependencies and install it along with its dependencies.

### Building it from source

There's two ways to build `rustle` from source: directly from the Git repository or by cloning the repository locally.

#### Building from source: Git

Run the following commands in your terminal:

```bash
pixi add rustle --git "https://github.com/thatstoasty/rustle.git" --tag "v0.1.0" && pixi install
```

#### Building from source: Local

```bash
# Clone the repository to your local machine
git clone https://github.com/thatstoasty/rustle.git

# Add the package to your project from the local path
pixi add -s ./path/to/rustle && pixi install
```

## Connecting to a server

`connect` opens a TCP connection and completes the TLS handshake. The default `ClientConfig` trusts the certificates that
the operating system trusts.

```mojo
from rustle import ClientConfig, connect


def main() raises:
    var config = ClientConfig()
    var stream = connect(config, "example.com")
    stream.write("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
    print(String(from_utf8_lossy=stream.read_to_end()))
    stream^.close()
```

Create one `ClientConfig` and reuse it: that is faster, and lets later connections resume earlier sessions.

## Choosing what to trust

`ClientConfigBuilder` has the other settings: root certificates, revocation lists, application protocols (ALPN), protocol
versions and client certificates.

```mojo
from rustle import ClientConfigBuilder, CryptoProvider, RootCertStore, ServerCertVerifier, connect


def main() raises:
    var provider = CryptoProvider()
    var roots = RootCertStore.from_file("ca.pem")
    var builder = ClientConfigBuilder(provider)
    builder.set_server_verifier(ServerCertVerifier.with_roots(provider, roots))
    builder.set_alpn_protocols(["h2", "http/1.1"])
    var stream = connect(builder^.build(), "internal.example.com", port=8443)
    print(stream.conn.protocol_version().value(), stream.conn.alpn_protocol().or_else("no ALPN"))
    stream^.close()
```

## Running a server

`TcpListener` accepts connections, and `TlsStream` runs a `ServerConnection` over each one.

```mojo
from rustle import CertifiedKey, CryptoProvider, ServerConfig, ServerConnection, TcpListener, TlsStream
from std.pathlib import Path


def main() raises:
    var provider = CryptoProvider()
    var key = CertifiedKey(
        provider,
        cert_chain_pem=Path("cert.pem").read_bytes(),
        private_key_pem=Path("key.pem").read_bytes(),
    )
    var config = ServerConfig(key, provider)
    var listener = TcpListener("0.0.0.0", 8443)
    while True:
        var stream = TlsStream(ServerConnection(config), listener.accept())
        try:
            stream.write("hello\n")
            stream^.close()
        except e:
            print("client failed:", e)
```

This serves one client at a time, so set a timeout on the `TcpStream` to keep a stalled client from blocking the others.

`ServerConfigBuilder` has the other settings: several certificates, application protocols, session tickets and client
certificates. To ask clients for a certificate, give it a `ClientCertVerifier`:

```mojo
from rustle import CertifiedKey, ClientCertVerifier, CryptoProvider, RootCertStore, ServerConfig, ServerConfigBuilder


def new_config(key: CertifiedKey, provider: CryptoProvider) raises -> ServerConfig:
    var roots = RootCertStore.from_file("client-ca.pem")
    var builder = ServerConfigBuilder(provider)
    builder.set_certified_keys(key)
    builder.set_client_verifier(ClientCertVerifier.with_roots(provider, roots))
    return builder^.build()


def main():
    pass
```

To choose a certificate by host name, read what the client asks for before giving it a config:

```mojo
from rustle import IncomingStream, ServerConfig, TcpListener


def serve(mut listener: TcpListener, example_org: ServerConfig, fallback: ServerConfig) raises:
    var incoming = IncomingStream(listener.accept())
    var name = incoming.hello().server_name.or_else("")
    var stream = incoming^.accept(example_org if name == "example.org" else fallback)
    stream.write("hello\n")
    stream^.close()


def main():
    pass
```

## Handling errors

Functions raise typed errors, which all convert to `RustleError`. `code()` returns the rustls result code, if the error
came from rustls.

```mojo
from rustle import ClientConfig, connect


def main() raises:
    var config = ClientConfig()
    try:
        _ = connect(config, "expired.badssl.com")
    except e:
        guard case .some(code) = e.code() else:
            print("could not connect:", e)
            return
        if code.is_certificate_error():
            print("the server's certificate was rejected:", e)
```

## Timeouts and other transports

`TlsStream` runs over any type that implements the `Transport` trait. To set a timeout, create the `TcpStream` yourself:

```mojo
from rustle import ClientConfig, ClientConnection, TcpStream, TlsStream


def main() raises:
    var tcp = TcpStream("example.com", 443)
    tcp.set_timeout(milliseconds=5000)
    var stream = TlsStream(ClientConnection(ClientConfig(), "example.com"), tcp^)
    stream.handshake()
```

The timeout does not cover looking up the host and connecting to it. For full control over I/O, e.g. in an event loop,
use `ClientConnection` or `ServerConnection` without a `TlsStream`.

See [examples](examples) for complete programs.
