# seam

seam finds security problems that sit between a domain's DNS records, certificates, and TLS
servers. For example, it reports a certificate issued by a certificate authority that the
domain's own CAA records do not allow.

It maps the domain into a graph of hostnames, addresses, certificates, and policies, then
runs checks that compare what the domain declares with what its servers actually do. Every
result is a pass, a fail, or unknown. When seam is missing information it says so, instead
of reporting a pass.

## Install

Each [release](https://github.com/lauritsk/seam/releases/latest) from 0.2.0 on has a
binary for Linux and macOS on amd64 and arm64, named `seam-<os>-<arch>`. Release 0.1.0
has no binaries, so use Go or the container image for that version. Download the binary
for your system and make it executable:

```sh
curl -LO https://github.com/lauritsk/seam/releases/latest/download/seam-linux-amd64
install -m 755 seam-linux-amd64 ~/.local/bin/seam
```

Or install it with Go 1.27.5 or newer:

```sh
go install github.com/lauritsk/seam/cmd/seam@latest
```

Or run the container image, which is built for linux/amd64 and linux/arm64:

```sh
docker run --rm ghcr.io/lauritsk/seam:0.1.0 scan example.com
```

`seam --version` prints the version you have.

Each release with binaries also has a `SHA256SUMS` file with the SHA-256 checksum of every binary.
Download it into the same folder as your binary to check that the download is complete
and unchanged:

```sh
curl -LO https://github.com/lauritsk/seam/releases/latest/download/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

The `--ignore-missing` flag skips the binaries you did not download. On macOS, use
`shasum -a 256 -c --ignore-missing SHA256SUMS` instead.

A checksum only shows that the file matches the one in the release. It does not show who
built it. For that stronger check, the release workflow signs every binary, the
`SHA256SUMS` file and the image with a record of the commit and workflow that built them.
To check that a download really came from this repository, use the
[GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify seam-linux-amd64 --repo lauritsk/seam
gh attestation verify SHA256SUMS --repo lauritsk/seam
gh attestation verify oci://ghcr.io/lauritsk/seam:0.1.0 --repo lauritsk/seam
```

## Usage

```
seam scan [flags] hostname...
seam scan [flags] -
```

Flags may come before or after the hostnames, and `seam scan --help` lists them. With `-`
instead of hostnames, seam reads them from standard input, one per line or separated by
spaces, so you can pipe in the output of another tool:

```sh
subfinder -silent -d example.com | seam scan -
```

| Flag | Description |
| --- | --- |
| `--all` | Also list passed checks. By default only failures and unknowns are listed. |
| `--baseline file` | Compare with an earlier scan saved as JSON. Only new failures change the exit status. |
| `--checks directory` | Also run your own checks. See [Writing checks](#writing-checks). |
| `--ct` | Also scan subdomains found in Certificate Transparency logs. See below. |
| `--fail-on severity` | Exit with status 1 only for failures of at least this severity. Defaults to `info`, which counts every failure. |
| `-o`, `--output format[=file]` | Write `text` (the default), `json`, `sarif`, or `html`. Repeat it for several outputs. |
| `--resolver host[:port]` | DNS resolver to query, on port 53 unless you give one. Defaults to the first resolver in `/etc/resolv.conf`. |
| `--timeout duration` | Time limit for each DNS query, TLS handshake, web request, and conversation with a mail server. Defaults to 5s, at most 1m. |

Without `=file`, an output goes to standard output, so `seam scan -o json example.com | jq`
works. The JSON holds the findings, the full graph, and the raw evidence. The HTML report is
a single file that loads nothing from the network. For example, this prints the text report
and also saves an HTML report:

```sh
seam scan -o text -o html=report.html example.com
```

SARIF is a standard JSON format for the results of analysis tools. With `-o sarif`, GitHub
code scanning can show seam's failures as alerts, track them over time, and let you dismiss
them. Upload the file with GitHub's `github/codeql-action/upload-sarif` action. Each failed
finding becomes one alert, with the explanation and the fixes as its message. The alert
stays the same from one scan to the next, so a problem that keeps failing is not reported
again as new. Code scanning expects every alert to point to a file, so seam's alerts point
to a placeholder file named `seam` and name the affected hostnames separately. Unknown
results are left out, because code scanning would turn each of them into an alert. The text
and JSON outputs still list them.

seam exits with status 0 when no check failed, 1 when at least one check failed, and 2 when
it could not run, so it can alert you from cron or CI. Unknown results do not change the
exit status. To be alerted only for more serious problems, give the lowest severity that
should count with `--fail-on`. The severities, from lowest to highest, are `info`, `low`,
`medium`, `high`, and `critical`:

```sh
seam scan --fail-on medium example.com
```

For scheduled scans, compare each run with the previous one, so you are alerted once when
something breaks instead of on every run:

```sh
seam scan --baseline last.json -o text -o json=last.json example.com
```

With `--baseline`, seam marks new failures, lists failures that went away, and exits with
status 1 only when there is a new failure. On the first run the file does not exist yet, so
every failure counts as new.

A scan sends ordinary DNS queries, completes one TLS handshake per address, requests the
home page over HTTP and HTTPS, and fetches the MTA-STS policy file if the domain announces
one. It also connects to each of the domain's mail servers on port 25, up to 8 servers and 4
addresses for each, and sends STARTTLS, the command that switches a mail connection to TLS.
It sends no mail. That is the same traffic a browser or a sending mail server would cause.
seam scans up to 8 hostnames at a time, with at most one TLS handshake to the same IP
address at once.

Many networks, including most cloud and home connections, block outgoing connections to
port 25. On such a network, the checks that need the mail servers report an unknown result
that names the error.

With `--ct`, seam also looks up each hostname's domain in Certificate Transparency logs,
which are public records of every certificate that trusted certificate authorities issue.
It scans the subdomains it finds there, up to 64 hostnames in all. The lookup goes to
[crt.sh](https://crt.sh), or to [Cert Spotter](https://sslmate.com/certspotter/) if crt.sh
does not answer, so those services learn which domains you scan. Without `--ct`, seam
contacts no one but the domain's own servers and your DNS resolver.

## GitHub Action

This repository is also a GitHub Action that runs `seam scan` in a workflow. It downloads
the seam binary from a release, and uses `gh attestation verify` to make sure the release
workflow built it, as described in [Install](#install). The text report appears in the
step's log. The action runs on Linux and macOS runners, on amd64 and arm64, and needs the
GitHub CLI, which GitHub-hosted runners include.

This workflow scans two hostnames every morning. It keeps the JSON output of each run in
the Actions cache and passes it to the next run as the baseline, so the job fails once
when something breaks instead of every day. It also uploads the SARIF output to code
scanning, where each failure becomes an alert.

```yaml
name: seam

on:
  schedule:
    - cron: "17 6 * * *"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # to upload SARIF to code scanning
    steps:
      - uses: actions/checkout@v7.0.1
        with:
          persist-credentials: false
      - uses: actions/cache/restore@v6.1.0
        with:
          path: seam-baseline.json
          key: seam-baseline-${{ github.run_id }}
          restore-keys: seam-baseline-
      - id: seam
        uses: lauritsk/seam@v0.2.0
        with:
          targets: example.com www.example.com
          fail-on: medium
          baseline-file: seam-baseline.json
          output-files: json=seam-baseline.json
      - if: ${{ !cancelled() && hashFiles('seam-baseline.json') != '' }}
        uses: actions/cache/save@v6.1.0
        with:
          path: seam-baseline.json
          key: seam-baseline-${{ github.run_id }}
      - if: ${{ !cancelled() && steps.seam.outputs.sarif-file != '' }}
        uses: github/codeql-action/upload-sarif@v4.39.6
        with:
          sarif_file: ${{ steps.seam.outputs.sarif-file }}
          category: seam
```

Each run saves its baseline under a new cache key, and the next run restores the newest
one. GitHub deletes cache entries that nobody has used for 7 days, so after a longer break
the next run starts again without a baseline. The checkout is there for code scanning,
which links each alert to a commit, and for the `checks-directory` input, which reads a
directory in your repository.

When you use the action by a release tag, as in `lauritsk/seam@v0.2.0`, it runs that
release of seam. To pin the action to a commit SHA instead, as many security guides
advise, also set the `version` input to the release you want. The action stops with an
error if you leave it out, so that the seam you run never changes without you choosing it:

```yaml
- uses: lauritsk/seam@<commit SHA> # v0.2.0
  with:
    version: v0.2.0
    targets: example.com
```

The step fails when a check fails, and when seam cannot run. Set `report-only` to `true`
to let the step pass when checks fail, and read the `exit-code` output in a later step.
[`action.yml`](action.yml) describes every input and output.

## Checks

| Check | Fails when |
| --- | --- |
| `caa-live-cert-ca-not-permitted` | The live certificate's CA is not allowed by CAA records. |
| `tls-cert-hostname-mismatch` | The live certificate does not cover the hostname. |
| `tls-cert-expires-soon` | The live certificate has expired or expires within 14 days. |
| `tls-legacy-version` | A server offers nothing newer than TLS 1.1, which browsers refuse. |
| `tls-version-differs-across-endpoints` | Two servers for one hostname offer different best TLS versions. |
| `tls-cert-ca-differs-across-endpoints` | Two servers for one hostname present certificates from different CAs. |
| `dns-cname-target-missing` | A hostname is a CNAME alias of a name that does not exist. |
| `dns-cname-takeover` | A hostname points to a site at a hosting service that nobody has claimed. |
| `http-no-https-redirect` | The site answers over plain HTTP instead of redirecting to HTTPS. |
| `https-hsts-missing` | The HTTPS site does not tell browsers to always use HTTPS (HSTS). |
| `mail-spf-missing` | A domain receives mail but publishes no SPF record. |
| `mail-spf-multiple` | A domain publishes more than one SPF record, so SPF always fails. |
| `mail-spf-allows-any-sender` | The SPF record ends in `+all` or `?all`, so it stops no sender. |
| `mail-dmarc-missing` | A domain receives mail but publishes no DMARC policy. |
| `mail-dmarc-not-enforced` | The DMARC policy does not quarantine or reject spoofed mail, as with `p=none`. |
| `mta-sts-policy-unavailable` | MTA-STS is announced, but its policy file cannot be fetched. |
| `mta-sts-mx-not-listed` | An enforced MTA-STS policy leaves out one of the mail servers. |
| `mta-sts-mx-tls-broken` | An enforced MTA-STS policy lists a mail server without STARTTLS or without a valid certificate for its name. |
| `dane-tlsa-mismatch` | A mail server publishes TLSA records for DANE, but none of them matches the certificate it presents, or it does not offer STARTTLS. |

CAA records name the certificate authorities (CAs) allowed to issue certificates for a
domain. SPF lists the servers allowed to send mail for a domain. DMARC tells receiving mail
servers what to do with mail that falsely claims to come from a domain. MTA-STS tells
sending mail servers to deliver a domain's mail only over TLS, and only to the mail servers
its policy lists.

A TLSA record is a DNS record that names the certificate, or the public key, that a
server presents. DANE uses TLSA records to protect a domain's mail. The domain publishes a
TLSA record for each mail server at `_25._tcp.<server>`, and signs its DNS zone with
DNSSEC so that nobody can forge the records. Sending servers that support DANE then
deliver mail only over TLS, and only to a server whose certificate matches. If the
records go stale, for example after a certificate renewal that changed the key, those
senders stop delivering mail.

Each TLSA record has a usage that says what it must match. Mail senders use only two of
the four usages (RFC 7672), and so does seam. A usage 3 record, called DANE-EE, must
match the server's own certificate. A usage 2 record, called DANE-TA, may match any
certificate in the chain the server sends, usually the certificate of a CA. seam does not
check TLSA records for websites at `_443._tcp`, because browsers do not use DANE.

seam does not check DNSSEC signatures itself. It relies on your DNS resolver, which marks
an answer as authenticated when its signatures are valid. Many resolvers, including those
in Docker and in most home routers, do not check signatures and never mark an answer that
way, so seam cannot tell an unsigned zone from such a resolver. `dane-tlsa-mismatch`
therefore reports a mismatch whether or not the records are signed, and says so when the
resolver did not mark them as authenticated.

A subdomain takeover happens when a hostname still points to a hosting service after its
site there was deleted, so anyone can claim the name at the service and serve their own
content on the hostname. `dns-cname-takeover` looks for this at AWS S3, Bitbucket,
HatenaBlog, Help Scout, and Surge.sh. For a hostname that points to one of them, seam reads
the first 64 KiB of the home page and looks for the text the service shows when nobody has
claimed the name. The list of services and their text comes from
[can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz).

By default, seam lists only failures and unknown results. An unknown result explains what
was missing, for example a TLS handshake that failed.

## Writing checks

A check is a YAML file, not code. It names a pattern of connected nodes to look for, a
condition that decides whether a match is a problem, and text that explains the problem and
how to fix it. Put each check in its own directory, named after its ID:

```
my-checks/
  tls-cert-unapproved-ca/
    check.yaml
```

This example enforces a company rule that every site uses a certificate from Let's Encrypt
or Google Trust Services. Each CA node's key is the name of the organization that runs the
CA, in lowercase, as the Common CA Database (CCADB) lists it:

```yaml
id: tls-cert-unapproved-ca
version: 1
title: Certificate comes from a CA the company has not approved
match:
  - { var: h, type: Hostname }
  - { var: ep, from: h, edge: HAS_ENDPOINT, type: Endpoint }
  - { var: cert, from: ep, edge: PRESENTS, type: Certificate }
  - { var: ca, from: cert, edge: ISSUED_BY, type: CA }
when: >-
  !(ca.key in ["internet security research group", "google trust services llc"])
severity: low
finding_key: [h, ca]
explain: >-
  {{.h.key}} uses a certificate from {{.ca.display_name}}, which is not on the approved
  list.
fix:
  - Replace the certificate for {{.h.key}} with one from an approved CA.
```

Run it with `seam scan --checks my-checks example.com`. The `Definition` type in
`internal/check` documents every field, and the built-in checks in `checks/` are working
examples. Use `-o json` to see the nodes, edges, and facts a scan records.

## Development

Development needs only Docker with Compose and Buildx. The images are built on Docker
Hardened Images, so log in to their registry once:

```sh
docker login dhi.io
docker compose run --rm seam scan example.com # build and run this checkout
docker compose up --watch                     # rerun the tests every time a file is saved
docker buildx bake --check                    # Dockerfile build checks
docker buildx bake validate                   # linters, race-enabled tests, vulnerability scan
docker buildx bake binaries                   # build seam for this machine into ./bin
docker buildx bake ccadb                      # refresh CA data from the Common CA Database
```

Checks are YAML files in `checks/<id>/check.yaml`. Each one comes with test graphs in
`checks/<id>/fixtures/` that show it passing, failing, and being unable to decide. The file
format is documented on the `Definition` type in `internal/check`.

CI runs `bake --check` and `bake validate` on every push to `main` and on every pull
request. It also builds seam and runs the [GitHub Action](#github-action) from the checkout
against it, with the test check in `action/testdata/checks`. Finally, it checks that
`.github/workflows/actions.lock` records the exact commit of every action the workflows
use. After you change a `uses:` line, update that file with `gh actions-lock`, from the
[gh-actions-lock](https://github.com/github/gh-actions-lock) extension.

Dependabot opens pull requests for new versions of the actions, Go modules, and base
images. Pulling images from `dhi.io` needs the repository secrets `DHI_USERNAME` and
`DHI_TOKEN`, set for both Actions and Dependabot.

## Releasing

Releases are made with [Release Please](https://github.com/googleapis/release-please).
It reads the commit messages on `main`, works out the next version, and keeps a release
pull request open that updates `CHANGELOG.md` for that version. So write commit messages
using [Conventional Commits](https://www.conventionalcommits.org/).

### Make a release

1. Refresh the CA data that seam embeds, and commit any changes to `main` so the
   release includes them:

   ```sh
   docker buildx bake ccadb
   ```

2. Open the release pull request, which has a title such as
   `chore(main): release 0.2.0`. Check the version and the changelog, then merge it
   after CI passes.
3. Release Please creates a draft release for the new version and pushes its tag, such
   as `v0.2.0`. A draft release is only visible to maintainers, and it can still be
   changed.
4. The tag starts the `release` workflow, which you can follow in the **Actions** tab.
   It builds the image and the binaries, signs them, and attaches the binaries and
   `SHA256SUMS` to the draft. Its last step publishes the draft.

The files go on the draft first because releases in this repository are immutable.
Once a release is published, nobody can add or replace its files or move its tag.

Once the workflow succeeds, the release includes the following artifacts.

- An image at `ghcr.io/lauritsk/seam` for `linux/amd64` and `linux/arm64`
  with a software bill of materials (SBOM). For `v0.1.0`, the image tags are
  `0.1.0`, `0.1`, and `latest`.
- Binaries for Linux and macOS, each available for AMD64 and ARM64, attached to
  the GitHub release.
- A `SHA256SUMS` file with the checksum of each binary, attached to the GitHub release.
- Attestations for the image, the binaries and `SHA256SUMS` that users can verify. [Verification instructions](#install)

The same tag is the version of the [GitHub Action](#github-action), which downloads the
binaries from the release with that tag. Workflows that use the action at a new tag fail
until the `release` workflow has published the release.

`v0.1.0` was published before releases worked this way. It has the image, but no
binaries or `SHA256SUMS`, and it can't be changed. `0.2.0` is the first release with
binaries.

Release Please reads its settings from `release-please-config.json`. The file
`.release-please-manifest.json` holds the last released version. Each release pull
request updates it, so don't edit it by hand.

To choose a version other than the one Release Please proposes, add a footer such as
`Release-As: 1.0.0` to a commit on `main`. When squash-merging a pull request, keep
the footer in the final squash commit message. Release Please reads the commit on
`main`, not the pull request description.
[Release Please version overrides](https://github.com/googleapis/release-please#how-do-i-change-the-version-number)

### When the release workflow fails

If the workflow fails, the release stays a draft and users can't see it. The image
may already be in the registry, because the workflow pushes it before it builds the
binaries.

- If the cause was temporary, such as a network error, open the failed run in the
  **Actions** tab and choose **Re-run jobs**.
- If the cause needs a change to the code or the workflow, a re-run won't help,
  because it uses the files from the tagged commit. Delete the draft with
  `gh release delete <tag>`, for example `gh release delete v0.2.0`. The tag stays,
  because release tags can't be deleted or moved. Then merge the fix to `main`, and
  Release Please opens a pull request for the next version, such as `0.2.1`.

### Set up Release Please

1. Create a private GitHub App with webhooks disabled. Under repository permissions,
   give it **Read and write** access to **Contents** and **Pull requests**.
   [Registering a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app)
2. Install the App on this repository only. Copy the App's **Client ID** and generate
   a private key. [Installing a GitHub App](https://docs.github.com/en/apps/using-github-apps/installing-your-own-github-app)
3. In the repository's **Settings → Secrets and variables → Actions**, add two
   repository secrets. Use `RELEASE_APP_CLIENT_ID` for the client ID and
   `RELEASE_APP_PRIVATE_KEY` for the full PEM file contents.

The workflow uses the private key to create a short-lived token scoped to this
repository. It revokes the token when the job ends.

### Build release binaries locally

Set `VERSION` to the version without the `v` prefix. Docker Bake writes the binaries
and `SHA256SUMS` to `dist/`.

```sh
VERSION=0.1.0 docker buildx bake release-binaries
(cd dist && sha256sum -c SHA256SUMS)
```

## License

seam is licensed under the [Apache License 2.0](LICENSE). To report a security problem,
see [SECURITY.md](SECURITY.md).
