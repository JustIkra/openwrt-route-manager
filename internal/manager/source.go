package manager

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
)

const maxSource = 2 << 20

type source struct {
	File string `json:"file"`
	Env  string `json:"url_env"`
}

var envName = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$")

func readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSource+1))
	if err != nil {
		return nil, errors.New("source read failed")
	}
	if len(data) > maxSource {
		return nil, errors.New("source exceeds 2 MiB")
	}
	return data, nil
}

func (s source) read(ctx context.Context, root *os.Root, client *http.Client) ([]byte, error) {
	if (s.File == "") == (s.Env == "") {
		return nil, errors.New("choose one of file or url_env")
	}
	if s.File != "" {
		if !filepath.IsLocal(s.File) {
			return nil, errors.New("expected a relative file path")
		}
		file, err := root.Open(s.File)
		if err != nil {
			return nil, errors.New("cannot open local source")
		}
		defer file.Close()
		return readLimited(file)
	}
	if !envName.MatchString(s.Env) {
		return nil, errors.New("invalid environment variable name")
	}
	u, err := url.Parse(os.Getenv(s.Env))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("expected HTTPS URL in source environment variable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid source URL")
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New("HTTPS download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("expected HTTP 200 without redirects")
	}
	return readLimited(resp.Body)
}
