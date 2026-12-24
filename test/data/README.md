Test-only certificates, copied from rustls-ffi's `librustls/testdata`. The private key is public: never use it for
anything else.

- `ca.pem`: the root certificate that signed `localhost-cert.pem`.
- `localhost-cert.pem`, `localhost-key.pem`: a certificate for `localhost` and its key.
- `localhost-revoked.crl.pem`: a certificate revocation list from the same root that revokes `localhost-cert.pem`.
