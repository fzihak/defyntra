package tree

import (
	"path/filepath"
	"strings"
)

// Names that a web server may execute, or that change how it executes others.
// HTML and SVG are here because they can run scripts in a visitor's browser.
var active = map[string]bool{
	"php": true, "php3": true, "php4": true, "php5": true, "php7": true, "php8": true, "phtml": true, "phar": true, "pht": true, "phps": true, "inc": true,
	"cgi": true, "pl": true, "py": true, "rb": true, "sh": true, "so": true, "asp": true, "aspx": true, "jsp": true, "jspx": true,
	"shtml": true, "html": true, "htm": true, "xhtml": true, "svg": true, "js": true, "htaccess": true, "htpasswd": true, "ini": true,
}

// Active explains why an entry could run code, or returns "".
func Active(e *Entry) string {
	switch e.Kind {
	case Link:
		return "symbolic link"
	case Other:
		return "special file"
	case Dir:
		return ""
	}
	if e.HasPHP {
		return "contains PHP code"
	}
	// Every part counts: some servers run "photo.php.jpg".
	for _, part := range strings.Split(strings.ToLower(filepath.Base(string(e.Path))), ".")[1:] {
		if active[strings.TrimSpace(part)] {
			return "active file type ." + part
		}
	}
	if e.Mode&0o7111 != 0 {
		return "executable permission"
	}
	return ""
}

// InContent reports whether p is inside a directory where visitors or the
// application are expected to add files.
func InContent(p Path, dirs []string) bool {
	for _, d := range dirs {
		if Within(p, d) {
			return true
		}
	}
	return false
}
