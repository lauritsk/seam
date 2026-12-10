variable "VERSION" {
  default = "dev"
}

target "docker-metadata-action" {}

group "default" {
  targets = ["image"]
}

target "validate" {
  name            = stage
  matrix          = { stage = ["lint", "test", "vulncheck"] }
  target          = stage
  output          = ["type=cacheonly"]
  no-cache-filter = ["vulncheck"]
}

target "binaries" {
  target    = "binaries"
  args      = { VERSION = VERSION }
  platforms = ["local"]
  output    = ["type=local,dest=bin"]
}

# Builds the seam binary for one release platform. These targets write no files
# themselves. release-binaries passes all four to the Dockerfile as build
# contexts, so that one stage can see every binary and write SHA256SUMS for them.
target "release-binary" {
  name      = "release-binary-${os}-${arch}"
  matrix    = { os = ["linux", "darwin"], arch = ["amd64", "arm64"] }
  inherits  = ["binaries"]
  platforms = ["${os}/${arch}"]
  output    = ["type=cacheonly"]
}

target "release-binaries" {
  target = "release-binaries"
  contexts = {
    seam-linux-amd64  = "target:release-binary-linux-amd64"
    seam-linux-arm64  = "target:release-binary-linux-arm64"
    seam-darwin-amd64 = "target:release-binary-darwin-amd64"
    seam-darwin-arm64 = "target:release-binary-darwin-arm64"
  }
  output = ["type=local,dest=dist"]
}

target "ccadb" {
  target          = "ccadb"
  output          = ["type=local,dest=internal/collect"]
  no-cache-filter = ["ccadb-sync"]
}

target "image" {
  target = "image"
  args   = { VERSION = VERSION }
  tags   = ["seam:${VERSION}"]
}

target "release" {
  inherits  = ["image", "docker-metadata-action"]
  platforms = ["linux/amd64", "linux/arm64"]
  attest    = ["type=sbom", "type=provenance,mode=max"]
}
