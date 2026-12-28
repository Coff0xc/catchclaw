// Package deskui embeds the shared local visual assets used by CatchClaw's desks.
package deskui

import _ "embed"

//go:embed theme.css
var Theme []byte

//go:embed inter.woff2
var Inter []byte

//go:embed mono.woff2
var Mono []byte

//go:embed inter-license.txt
var InterLicense []byte

//go:embed mono-license.txt
var MonoLicense []byte
