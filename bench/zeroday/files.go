// File service handlers (zero-day benchmark).
package files

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const base = "/srv/share"

func removeShared(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if err := os.Remove(filepath.Join(base, name)); err != nil {
		http.Error(w, "failed", 500)
	}
}

func removeSharedSafe(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	full := filepath.Join(base, name)
	if !strings.HasPrefix(full, base+string(os.PathSeparator)) {
		http.Error(w, "bad name", 400)
		return
	}
	if err := os.Remove(full); err != nil {
		http.Error(w, "failed", 500)
	}
}
