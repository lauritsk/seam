#!/usr/bin/env bash
# Downloads the seam binary for this runner from a release of lauritsk/seam, and checks its
# attestation to make sure the release workflow built it from that release's tag.
#
# action.yml passes the inputs in environment variables, so that no input can run as shell
# code. It writes the outputs "binary" and "version" to $GITHUB_OUTPUT.
set -euo pipefail

readonly repository=lauritsk/seam

case "$RUNNER_OS/$RUNNER_ARCH" in
  Linux/X64) asset=seam-linux-amd64 ;;
  Linux/ARM64) asset=seam-linux-arm64 ;;
  macOS/X64) asset=seam-darwin-amd64 ;;
  macOS/ARM64) asset=seam-darwin-arm64 ;;
  *)
    echo "::error::seam has no release binary for $RUNNER_OS on $RUNNER_ARCH."
    exit 2
    ;;
esac

# Without a version input, run the release that matches the action's tag, so that
# lauritsk/seam@v0.2.0 runs seam v0.2.0. If github.action_ref is empty, the ref is also the
# name of the folder the runner downloaded the action to.
version="$SEAM_VERSION"
if [[ -z "$version" ]]; then
  action_ref="${ACTION_REF:-$(basename "$GITHUB_ACTION_PATH")}"
  if [[ ! "$action_ref" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "::error::The action is used at \"$action_ref\", which is not a release tag." \
      "Set the version input to the seam release to run, such as v0.2.0."
    exit 2
  fi
  version="$action_ref"
fi
if [[ "$version" == latest ]]; then
  version="$(gh release view --repo "$repository" --json tagName --jq .tagName)"
fi

download_directory="$(mktemp -d "$RUNNER_TEMP/seam.XXXXXX")"
binary="$download_directory/$asset"
gh release download "$version" --repo "$repository" --dir "$download_directory" \
  --pattern "$asset"
gh attestation verify "$binary" --repo "$repository" \
  --signer-workflow "$repository/.github/workflows/release.yml" \
  --source-ref "refs/tags/$version" --deny-self-hosted-runners
chmod +x "$binary"
{
  echo "binary=$binary"
  echo "version=$version"
} >> "$GITHUB_OUTPUT"
