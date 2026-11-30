package config

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
)

const (
	tokensVar     = "RELAY_STATIC_TOKENS"
	tokensFileVar = "RELAY_STATIC_TOKENS_FILE"
)

// staticTokens reads the tokens from both variables. Nothing here may put a token, or any
// part of one, into an error or a warning: problems name the entry or the line only.
func (l *loader) staticTokens(enabled bool) []Secret {
	inline := l.get(tokensVar)
	file := l.get(tokensFileVar)
	if !enabled {
		if inline != "" || file != "" {
			l.warn("Static tokens are set but RELAY_AUTH does not include static. " +
				"They are not used.")
		}
		return nil
	}
	if inline == "" && file == "" {
		l.fail(tokensVar, "RELAY_AUTH includes static but no token is set. Set "+
			"RELAY_STATIC_TOKENS or RELAY_STATIC_TOKENS_FILE")
		return nil
	}

	var tokens []Secret
	add := func(name, where, tok string) {
		if msg := checkToken(tok); msg != "" {
			l.fail(name, "%s %s", where, msg)
			return
		}
		if !slices.Contains(tokens, Secret(tok)) {
			tokens = append(tokens, Secret(tok))
		}
	}

	if inline != "" {
		for i, tok := range strings.Split(inline, ",") {
			add(tokensVar, "token "+strconv.Itoa(i+1), strings.TrimSpace(tok))
		}
	}
	if file != "" {
		lines, err := readTokensFile(file)
		switch {
		case err != nil:
			l.fail(tokensFileVar, "%s", err)
		case len(lines) == 0 && inline == "":
			l.fail(tokensFileVar, "the file holds no token")
		}
		for _, ln := range lines {
			add(tokensFileVar, "line "+strconv.Itoa(ln.number), ln.token)
		}
	}
	return tokens
}

// checkToken returns what is wrong with a token, or "". The message never quotes the token.
func checkToken(tok string) string {
	switch {
	case tok == "":
		return "is empty"
	case len(tok) < MinStaticTokenLen:
		return "is shorter than " + strconv.Itoa(MinStaticTokenLen) + " characters"
	case len(tok) > MaxStaticTokenLen:
		return "is longer than " + strconv.Itoa(MaxStaticTokenLen) + " characters"
	}
	// The Bearer syntax of RFC 6750: letters, digits and -._~+/ with optional = padding.
	body := strings.TrimRight(tok, "=")
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("-._~+/", c) >= 0:
		default:
			return "has a character that is not allowed (use letters, digits and -._~+/, " +
				"with = only at the end)"
		}
	}
	if body == "" {
		return "has a character that is not allowed (= may only end a token)"
	}
	return ""
}

type tokenLine struct {
	number int
	token  string
}

// readTokensFile reads one token per line. Blank lines and lines that start with # are
// skipped. Its errors hold the reason and never the path or file content: an operator who
// pastes a token into RELAY_STATIC_TOKENS_FILE by mistake must not find it in the journal.
func readTokensFile(path string) ([]tokenLine, error) {
	f, err := os.Open(path) //nolint:gosec // The operator chooses the path.
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			// pe.Err is the bare system error, such as "no such file or directory".
			return nil, errors.New("cannot open the file this variable names: " + pe.Err.Error())
		}
		return nil, errors.New("cannot open the file this variable names")
	}
	defer func() { _ = f.Close() }()

	// One byte over the limit tells a file of exactly the limit from a longer one.
	data, err := io.ReadAll(io.LimitReader(f, maxTokensFileSize+1))
	if err != nil {
		return nil, errors.New("cannot read the file this variable names")
	}
	if len(data) > maxTokensFileSize {
		return nil, errors.New("the file is larger than 1 MiB")
	}
	var lines []tokenLine
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, tokenLine{number: n, token: line})
	}
	return lines, nil
}
