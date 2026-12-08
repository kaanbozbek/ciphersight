package analyzers

// StripComments replaces comments with spaces (preserving newlines and byte offsets) so that
// examples in comments are not reported as production usage. String literals are preserved.
func StripComments(lang string, src []byte) []byte {
	switch lang {
	case LangGo, LangJava, LangJavaScript, LangTypeScript, LangDotnet, LangC, LangRust, LangSwift:
		return stripC(src, true, false)
	case LangPHP:
		return stripC(src, true, true)
	case LangRuby, LangShell, LangSSHConfig:
		return stripHash(src, false)
	case LangTerraform:
		return stripC(src, true, true)
	case LangPython:
		return stripPython(src)
	case LangYAML, LangProperties, LangNginx, LangHAProxy, LangConfig, LangOpenSSL:
		return stripHash(src, lang == LangOpenSSL || lang == LangConfig)
	case LangXML:
		return stripBetween(src, "<!--", "-->")
	case LangFallback:
		return stripC(src, true, true)
	}
	return src
}

func blank(out []byte, i, j int) {
	for k := i; k < j && k < len(out); k++ {
		if out[k] != '\n' {
			out[k] = ' '
		}
	}
}

// stripC handles //, /* */ and optionally # comments, respecting ", ' and ` strings.
func stripC(src []byte, slashes, hash bool) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	n := len(src)
	for i := 0; i < n; i++ {
		c := src[i]
		switch {
		case c == '"' || c == '\'' || c == '`':
			q := c
			i++
			for i < n && src[i] != q {
				if src[i] == '\\' && q != '`' {
					i++
				} else if src[i] == '\n' && q != '`' {
					break
				}
				i++
			}
		case slashes && c == '/' && i+1 < n && src[i+1] == '/':
			j := i
			for j < n && src[j] != '\n' {
				j++
			}
			blank(out, i, j)
			i = j
		case slashes && c == '/' && i+1 < n && src[i+1] == '*':
			j := i + 2
			for j+1 < n && !(src[j] == '*' && src[j+1] == '/') {
				j++
			}
			j += 2
			if j > n {
				j = n
			}
			blank(out, i, j)
			i = j - 1
		case hash && c == '#':
			j := i
			for j < n && src[j] != '\n' {
				j++
			}
			blank(out, i, j)
			i = j
		}
	}
	return out
}

// stripPython removes # comments and standalone triple-quoted docstrings.
func stripPython(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	n := len(src)
	lineStart := true
	for i := 0; i < n; i++ {
		c := src[i]
		if c == '\n' {
			lineStart = true
			continue
		}
		if lineStart && (c == ' ' || c == '\t') {
			continue
		}
		atStart := lineStart
		lineStart = false
		if (c == '"' || c == '\'') && i+2 < n && src[i+1] == c && src[i+2] == c {
			q := c
			j := i + 3
			for j+2 < n && !(src[j] == q && src[j+1] == q && src[j+2] == q) {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			j += 3
			if j > n {
				j = n
			}
			if atStart { // standalone docstring / block string
				blank(out, i, j)
			}
			i = j - 1
			continue
		}
		if c == '"' || c == '\'' {
			q := c
			i++
			for i < n && src[i] != q && src[i] != '\n' {
				if src[i] == '\\' {
					i++
				}
				i++
			}
			continue
		}
		if c == '#' {
			j := i
			for j < n && src[j] != '\n' {
				j++
			}
			blank(out, i, j)
			i = j - 1
		}
	}
	return out
}

// stripHash removes # (and optionally ;) comments outside quotes.
func stripHash(src []byte, semicolon bool) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	n := len(src)
	for i := 0; i < n; i++ {
		c := src[i]
		if c == '"' || c == '\'' {
			q := c
			i++
			for i < n && src[i] != q && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '#' || (semicolon && c == ';' && (i == 0 || src[i-1] == '\n' || src[i-1] == ' ' || src[i-1] == '\t')) {
			// '#' must start a comment: beginning of line or preceded by whitespace (YAML/nginx semantics)
			if c == '#' && i > 0 && src[i-1] != ' ' && src[i-1] != '\t' && src[i-1] != '\n' {
				continue
			}
			j := i
			for j < n && src[j] != '\n' {
				j++
			}
			blank(out, i, j)
			i = j - 1
		}
	}
	return out
}

func stripBetween(src []byte, open, close string) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	s := string(src)
	pos := 0
	for {
		i := indexFrom(s, open, pos)
		if i < 0 {
			break
		}
		j := indexFrom(s, close, i+len(open))
		if j < 0 {
			j = len(s)
		} else {
			j += len(close)
		}
		blank(out, i, j)
		pos = j
	}
	return out
}

func indexFrom(s, sub string, from int) int {
	if from >= len(s) {
		return -1
	}
	for i := from; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
