// Package web встраивает собранный интерфейс в бинарник.
package web

import "embed"

// FS содержит каталог dist (сборка Vite).
//
//go:embed dist
var FS embed.FS
