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

target "release-binaries" {
  inherits  = ["binaries"]
  target    = "release-binaries"
  platforms = ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"]
  output    = ["type=local,dest=dist,platform-split=false"]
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
