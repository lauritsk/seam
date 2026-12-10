variable "IMAGE" {
  default = "seam"
}

variable "VERSION" {
  default = "dev"
}

group "default" {
  targets = ["image"]
}

group "validate" {
  targets = ["lint", "test", "vulncheck"]
}

target "_validate" {
  output = ["type=cacheonly"]
}

target "lint" {
  inherits = ["_validate"]
  target   = "lint"
}

target "test" {
  inherits = ["_validate"]
  target   = "test"
}

target "vulncheck" {
  inherits        = ["_validate"]
  target          = "vulncheck"
  no-cache-filter = ["vulncheck"]
}

target "binaries" {
  target    = "binaries"
  args      = { VERSION = VERSION }
  platforms = ["local"]
  output    = ["type=local,dest=bin"]
}

target "ccadb" {
  target          = "ccadb"
  output          = ["type=local,dest=internal/collect"]
  no-cache-filter = ["ccadb-sync"]
}

target "image" {
  target = "image"
  args   = { VERSION = VERSION }
  tags   = ["${IMAGE}:${VERSION}"]
}

target "release" {
  inherits  = ["image"]
  platforms = ["linux/amd64", "linux/arm64"]
  attest    = ["type=sbom", "type=provenance,mode=max"]
}

target "release-binaries" {
  inherits  = ["binaries"]
  platforms = ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"]
  output    = ["type=local,dest=dist"]
}
