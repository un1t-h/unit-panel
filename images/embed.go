// Package images встраивает Dockerfile'ы сервисов, которые агент собирает на узле.
package images

import _ "embed"

// AWGDockerfile — образ AmneziaWG (userspace + awg/awg-quick).
//
//go:embed awg/Dockerfile
var AWGDockerfile string

// AWGEntrypoint — точка входа контейнера AmneziaWG.
//
//go:embed awg/entrypoint.sh
var AWGEntrypoint string

// AgentDockerfile — образ агента (debian + nftables + iproute2).
//
//go:embed agent/Dockerfile
var AgentDockerfile string

// TTServerDockerfile — образ endpoint TrustTunnel.
//
//go:embed tt/Dockerfile.server
var TTServerDockerfile string

// TTClientDockerfile — образ клиента TrustTunnel.
//
//go:embed tt/Dockerfile.client
var TTClientDockerfile string
