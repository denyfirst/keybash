package identity

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/denyfirst/keybash/web"
)

// asset is one of Keybash's own files as it is sent: the same for everybody,
// with nothing of a person or a session in it. Pages and answers are not
// sent this way.
type asset struct {
	plain, packed []byte // packed is nil where compressing saves too little.
	tag           string
}

var packedAssets sync.Map // name to func() (asset, error)

// assetOf reads, compresses and names a file when it is first asked for. The
// names are the fixed ones of the callers, so what is kept is bounded.
func assetOf(name string) (asset, error) {
	pack, _ := packedAssets.LoadOrStore(name, sync.OnceValues(func() (asset, error) {
		data, e := web.Assets.ReadFile(name)
		if e != nil {
			return asset{}, e
		}
		sum := sha256.Sum256(data)
		// Weak: the packed and the plain file are the same, not byte for byte.
		a := asset{plain: data, tag: `W/"` + hex.EncodeToString(sum[:16]) + `"`}
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		if _, e = w.Write(data); e == nil {
			e = w.Close()
		}
		if e == nil && out.Len() < len(data)*9/10 {
			a.packed = bytes.Clone(out.Bytes())
		}
		return a, nil
	}))
	return pack.(func() (asset, error))()
}

// sendAsset sends one of Keybash's own files. The browser keeps it and asks
// each time whether it is still the same, so a new version is never missed and
// the desktop's engine crosses a slow link once.
func sendAsset(w http.ResponseWriter, r *http.Request, name string) {
	a, e := assetOf(name)
	if e != nil {
		refuse(w, http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "private, no-cache")
	h.Set("ETag", a.tag)
	h.Set("Vary", "Accept-Encoding")
	h.Set("Content-Type", assetType(name))
	if hasToken(r.Header.Get("If-None-Match"), a.tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	data := a.plain
	if a.packed != nil && hasToken(r.Header.Get("Accept-Encoding"), "gzip") {
		h.Set("Content-Encoding", "gzip")
		data = a.packed
	}
	h.Set("Content-Length", strconv.Itoa(len(data)))
	allowTime(w, len(data))
	_, _ = w.Write(data)
}

func assetType(name string) string {
	switch {
	case strings.HasSuffix(name, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(name, ".wasm"):
		// The type browsers compile WebAssembly from as it streams in.
		return "application/wasm"
	case strings.HasSuffix(name, ".woff2"):
		return "font/woff2"
	}
	return "text/javascript; charset=utf-8"
}

// hasToken reports whether a header's list names the token as it stands. One
// with a weight, "gzip;q=0" among them, is not taken: browsers send none.
func hasToken(list, token string) bool {
	for part := range strings.SplitSeq(list, ",") {
		if strings.TrimSpace(part) == token {
			return true
		}
	}
	return false
}

// allowTime gives an answer of size bytes the time a slow link takes for it,
// in the place of the server's ten seconds for every answer.
func allowTime(w http.ResponseWriter, size int) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(sendTime(size)))
}

// sendTime is twenty seconds, and one for every 16 KiB (128 kilobits a
// second), at most five minutes.
func sendTime(size int) time.Duration {
	return min(20*time.Second+time.Duration(size/(16<<10))*time.Second, 5*time.Minute)
}
