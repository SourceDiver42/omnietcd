# Building the Go tools

These three programs reuse Omni's own packages (the resource registry, the
keyprovider, and the COSI etcd/encryption marshalers), so they build from inside
an Omni source checkout rather than as a standalone module.

1. Clone the matching Omni release:

   ```bash
   git clone --depth 1 --branch v1.14.2 https://github.com/siderolabs/omni.git
   ```

2. Copy each tool into `cmd/` of that checkout:

   ```bash
   cp -r keyextract importsecrets omnietcd omni/cmd/
   ```

3. Build (the omni go.work pulls every dependency):

   ```bash
   cd omni
   go build -o /tmp/keyextract    ./cmd/keyextract
   go build -o /tmp/importsecrets ./cmd/importsecrets
   go build -o /tmp/omnietcd      ./cmd/omnietcd
   ```

## Configuration

`keyextract` and `omnietcd` take CLI flags (an env var of the same meaning is the
default for each, so either works; the flag wins). The defaults target the
embedded etcd of Omni >= 1.13 on `https://localhost:2379`, which needs a client
cert (see [Embedded etcd](#embedded-etcd-omni--113) below), so usually you pass
`-etcd-cert`/`-etcd-key` and point at `omni.asc`.

| flag | env | default | meaning |
|------|-----|---------|---------|
| `-etcd` | `ETCD_ENDPOINT` | `https://localhost:2379` | etcd endpoint (`http://` for plaintext) |
| `-account-id` | `ACCOUNT_ID` | _(auto-discovered)_ | Omni account id (etcd key prefix + salt). Discovered from the `/omni/<id>/` keyspace when empty/wrong, so usually omit it. |
| `-private-key` | `OMNI_PRIVATE_KEY` | `omni.asc` | the OpenPGP private key Omni uses for etcd (`--private-key-source`) |
| `-etcd-ca` | `ETCD_CA` | _(empty: system roots + `-etcd-cert`)_ | etcd server CA (https only) |
| `-etcd-cert` | `ETCD_CERT` | _(empty: no client auth)_ | etcd client cert for mutual TLS |
| `-etcd-key` | `ETCD_KEY` | _(empty: no client auth)_ | etcd client key for mutual TLS |
| `-insecure` | `ETCD_INSECURE` | off | skip etcd TLS verification |

`keyextract` also has `-out` (`OUT_DIR`, default `extracted`).

```sh
# embedded etcd of Omni >= 1.13 (single cert, no CA): reuse Omni's cert/key
omnietcd -etcd-cert etcd.crt -etcd-key etcd.key -private-key /path/to/omni.asc types

# embedded etcd of Omni < 1.13 (plaintext)
omnietcd -etcd http://localhost:2379 -private-key /path/to/omni.asc types

# external etcd with mutual TLS
omnietcd -etcd https://etcd.internal:2379 \
  -etcd-ca ca.crt -etcd-cert client.crt -etcd-key client.key \
  -private-key /path/to/omni.asc types
```

### About the etcd client cert (`-etcd-cert` / `client.crt`)

This is **not** one of Omni's own keys; it is the TLS client certificate used to
authenticate to **etcd**. You only need it when the etcd server is configured for
mutual TLS (`--client-cert-auth`), as the bundled `compose.yaml` here is. Options:

- **Reuse Omni's etcd client credentials.** A self-hosted Omni that uses external
  etcd is already given a client cert/key (config `storage.default.etcd.certFile` /
  `keyFile`, or flags `--etcd-client-cert-path` / `--etcd-client-key-path`). Point
  `-etcd-cert`/`-etcd-key` at those same files.
- **Generate your own**, signed by etcd's client CA. `setup.sh` does this for the
  local stack (`etcd-certs/`).
- **Omit it** (`-etcd-cert='' -etcd-key=''`) when etcd does not require client
  certs, e.g. TLS-without-mTLS or a plaintext `http://` endpoint.

Note: these tools talk to etcd directly, so they need a reachable etcd endpoint.

### Embedded etcd (Omni >= 1.13)

Since Omni 1.13 the embedded etcd does not listen at all by default; Omni talks
to it in-memory. To reach it, start Omni with
`storage.default.etcd.embeddedCertFile`/`embeddedKeyFile`
(`--etcd-embedded-cert-path`/`--etcd-embedded-key-path`), optionally
`embeddedCaFile` (`--etcd-embedded-ca-path`). It then serves TLS on the
`storage.default.etcd.endpoints` addresses (`localhost:2379` by default, use e.g.
`https://0.0.0.0:2379` to publish it from a container) and only accepts clients
with a cert signed by that CA.

Without a CA, the single certificate is its own CA, so the simplest setup is one
self-signed cert valid for both server and client auth that Omni and these tools
share. The tools then need only `-etcd-cert`/`-etcd-key` (the cert is also trusted
as the server CA when `-etcd-ca` is empty):

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout etcd.key -out etcd.crt -days 365 -subj "/CN=omni-embedded-etcd" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "extendedKeyUsage=serverAuth,clientAuth" \
  -addext "basicConstraints=critical,CA:TRUE"
```

Add a SAN for every host name you dial. On older Omni the embedded etcd listened
on plaintext `http://localhost:2379` inside the container; pass `-etcd http://...`
there.

| tool | purpose |
|------|---------|
| `keyextract` | decrypt the whole etcd store, dump secret-bearing resources |
| `importsecrets` | read a running Talos cluster's secrets, store them in Omni |
| `omnietcd` | interactive explorer/editor for the encrypted store; `dump [type] -o dir` writes matching resources as YAML files; `talosconfig [cluster] -o dir` extracts the Talos secrets and runs `talosctl gen config` |

### Python vs Go for Talos config extraction

`omnietcd talosconfig` and `extract_talos_config.py` do the same thing (secrets
bundle -> `talosctl gen config`), but reach etcd differently:

- `omnietcd` uses the etcd **gRPC** client, so it works against any etcd,
  including a **default embedded Omni**.
- `extract_talos_config.py` uses etcd's **HTTP/JSON gateway** (stdlib only, no
  deps). A default embedded Omni starts etcd with the gateway **disabled**
  (`EnableGRPCGateway = false`, still so with TLS on 1.13+), so the script gets a 403/404 there. Use it only
  against etcd with the gateway enabled (e.g. external etcd), or prefer
  `omnietcd talosconfig` for embedded Omni.

Both share the same flags (`--etcd`, `--private-key`, `--etcd-ca/-cert/-key`,
`--account-id`, `--insecure`) and the same defaults.
