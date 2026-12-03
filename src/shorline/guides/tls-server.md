# TLS servers: enable hybrid post-quantum key exchange

## What shorline found

A TLS configuration (nginx, Apache, HAProxy, Caddy, openssl.cnf, Envoy/ingress, Go
`tls.Config`) that restricts key-exchange groups without including `X25519MLKEM768`, or a live
server (`shorline probe`) that negotiates a classical group.

## Why it matters

Key exchange is the part to fix first: recorded TLS sessions could be decrypted later
("harvest now, decrypt later"). Modern browsers already offer X25519MLKEM768, so enabling it on
the server protects real traffic immediately.

## The rule of thumb

Put `X25519MLKEM768` first, and keep `X25519` (and a NIST curve) as fallbacks for older clients.
Your TLS library must support it:

| Stack | Support |
|---|---|
| OpenSSL | >= 3.5.0 (enabled by default in its default group list) |
| BoringSSL / AWS-LC | yes (`SSL_GROUP_X25519_MLKEM768`) |
| Go `crypto/tls` | >= 1.24, on by default unless `CurvePreferences` is set or `GODEBUG=tlsmlkem=0` |
| Caddy | >= 2.10 defaults to `x25519mlkem768`, then `x25519` |
| Node.js | v24.5.0+ bundles OpenSSL 3.5; the default `ecdhCurve` of `auto` leaves the choice to OpenSSL |

**Warning:** putting `X25519MLKEM768` in a config served by an older OpenSSL makes the
directive invalid, and the server may refuse to start. Check `openssl version` (and
`nginx -V`) first. `shorline scan . --fix` prints this reminder too.

## nginx

```nginx
server {
    listen 443 ssl;
    ssl_certificate     /etc/ssl/site.pem;
    ssl_certificate_key /etc/ssl/site.key;
    # shorline: hybrid PQ key exchange; requires OpenSSL >= 3.5 or BoringSSL/AWS-LC
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
}
```

`ssl_ecdh_curve auto` (the default) uses OpenSSL's built-in list, which on OpenSSL 3.5 already
includes the hybrid group.

## Apache httpd (mod_ssl)

```apache
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1
```

## HAProxy

```haproxy
global
    ssl-default-bind-curves X25519MLKEM768:X25519:P-256
```

HAProxy passes the list to its TLS library, so the library must support the group. HAProxy's
own documentation does not list PQ groups. Validate with `haproxy -c -f haproxy.cfg`.

## Caddy

Caddy >= 2.10 already defaults to `x25519mlkem768`. Only an explicit `curves` line without it
is flagged.

## openssl.cnf (system-wide)

```ini
[system_default_sect]
Groups = X25519MLKEM768:X25519:P-256
```

## Kubernetes ingress-nginx / Envoy

- ingress-nginx ConfigMap: `ssl-ecdh-curve: "X25519MLKEM768:X25519:prime256v1"`
- Envoy `TlsParameters.ecdh_curves`: include `X25519MLKEM768`, and use an Envoy build whose TLS
  library supports it.

## Verify the deployment

```bash
shorline probe example.com
```

## References

- OpenSSL 3.5 NEWS: https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md
- OpenSSL group names: https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/
- nginx `ssl_ecdh_curve`: https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve
- Go 1.24 release notes: https://go.dev/doc/go1.24
- Caddy 2.10.0: https://github.com/caddyserver/caddy/releases/tag/v2.10.0
- HAProxy `ssl-default-bind-curves`: https://docs.haproxy.org/3.2/configuration.html#3.1-ssl-default-bind-curves
- Node.js TLS `DEFAULT_ECDH_CURVE`: https://nodejs.org/api/tls.html#tlsdefault_ecdh_curve
- RFC 10024: https://datatracker.ietf.org/doc/rfc10024/
