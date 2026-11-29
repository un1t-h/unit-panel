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
