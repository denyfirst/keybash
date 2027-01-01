// Package web contains immutable, locally served terminal lab assets.
package web

import "embed"

//go:embed index.html app.mjs paste.mjs remote.mjs keybash.css schibsted-grotesk.woff2 style.css desktop-workspace.mjs desktop.css remote-desktop.html remote-closed.html remote-desktop.mjs remote-desktop-input.mjs remote-desktop-gfx.mjs remote-desktop-touch.mjs files.html files.css files.mjs files-socket.mjs session-ends.mjs page-key.mjs unseen.mjs connection.mjs opening.mjs phone.mjs auth-login.html auth-workspace.html auth.mjs auth.css custody-login.html custody-workspace.html custody.mjs systems.mjs clock.mjs away.mjs certificate.mjs custody.css vendor/*
var Assets embed.FS

// FontPath is the one typeface every page loads, from this server alone.
const FontPath = "/schibsted-grotesk.woff2"
