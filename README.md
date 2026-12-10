# seam

seam finds security problems that sit between a domain's DNS records, certificates, and TLS
servers. For example, it reports a certificate issued by a certificate authority that the
domain's own CAA records do not allow.

It maps the domain into a graph of hostnames, addresses, certificates, and policies, then
runs checks that compare what the domain declares with what its servers actually do. Every
result is a pass, a fail, or unknown. When seam is missing information it says so, instead
of reporting a pass.

## Requirements

Docker with Compose and Buildx. The images are built on Docker Hardened Images, so log in
to their registry once:

```sh
docker login dhi.io
```

## Usage

```sh
docker compose run --rm seam scan example.com
```

```
seam scan [-all] [-resolver host:port] [-timeout 5s] [-json file] [-html file] hostname...
```

| Flag | Description |
| --- | --- |
| `-all` | Also list passed checks. By default only failures and unknowns are listed. |
| `-resolver` | DNS resolver to query. Defaults to the first resolver in `/etc/resolv.conf`. |
| `-timeout` | Time limit for each DNS query and TLS handshake. Defaults to 5s, at most 1m. |
| `-json` | Write the findings, the full graph, and the raw evidence as JSON. |
| `-html` | Write a self-contained HTML report. |

seam exits with status 0 when no check failed, 1 when it could not run, and 2 when at least
one check failed, so it can alert you from cron or CI. Unknown results do not change the
exit status.

A scan sends ordinary DNS queries and completes one TLS handshake per address, the same
traffic a browser visiting the site would cause.

## Checks

| Check | Fails when |
| --- | --- |
| `caa-live-cert-ca-not-permitted` | The live certificate's CA is not allowed by CAA records. |
| `tls-cert-hostname-mismatch` | The live certificate does not cover the hostname. |
| `tls-cert-expires-soon` | The live certificate has expired or expires within 14 days. |
| `dns-cname-target-missing` | A hostname is a CNAME alias of a name that does not exist. |

By default, seam lists only failures and unknown results. An unknown result explains what
was missing, for example a TLS handshake that failed.

## Development

```sh
docker compose up --watch             # rerun the tests every time a file is saved
docker buildx bake --check            # Dockerfile build checks
docker buildx bake validate           # linters, race-enabled tests, vulnerability scan
docker buildx bake binaries           # build seam for this machine into ./bin
docker buildx bake ccadb              # refresh CA data from the Common CA Database
```

Checks are YAML files in `checks/<id>/check.yaml`. Each one comes with test graphs in
`checks/<id>/fixtures/` that show it passing, failing, and being unable to decide. The file
format is documented on the `Definition` type in `internal/check`.

## Publishing

```sh
IMAGE=<registry>/seam VERSION=<version> docker buildx bake release --push
docker buildx bake release-binaries   # binaries for every supported platform in ./dist
```

The release image is built for linux/amd64 and linux/arm64 and carries a software bill of
materials and build provenance.
