package webassets

import "embed"

// StaticFS embeds all self-hosted dashboard HTML, CSS, and JavaScript assets.
//
//go:embed index.html login.html css/style.css js/i18n.js js/app.js
var StaticFS embed.FS
