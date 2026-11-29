// Package version хранит версию сборки. Значения подставляет линкер.
package version

// Значения по умолчанию; при сборке переопределяются -ldflags.
var (
	// Version — версия панели, например "0.1.0".
	Version = "dev"
	// Commit — короткий хэш коммита.
	Commit = "none"
	// BuildDate — дата сборки в RFC3339.
	BuildDate = "unknown"
	// ProtocolVersion — версия протокола панель↔агент.
	ProtocolVersion = 1
)

// String возвращает человекочитаемую строку версии.
func String() string {
	return Version + " (" + Commit + ", " + BuildDate + ")"
}
