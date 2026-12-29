package checks

// Secret files, the part of exposed_files that was the exposed_env check until the two were
// merged (check-ids.json "retired_into"): publicly downloadable .env variants, the .git
// directory and AWS credentials. Detection is by file content, never by status code; the
// evidence shows at most a few lines with every value masked to its last 4 characters. The
// finding keys keep exposed_env's fingerprints ("fingerprint_as"), so a known exposure is not
// reported as new after the merge.

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// envPaths are probed in this order.
var envPaths = []string{"/.env", "/.env.local", "/.env.production", "/.env.backup"}

// secretFileProbes is the most requests secretFiles sends: the four dotenv paths, up to three
// Git paths and the AWS credentials file (the baseline is counted by the caller).
const secretFileProbes = 8

const maxEvidenceLines = 5

var (
	envLineRe    = regexp.MustCompile(`^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S`)
	gitHeadRe    = regexp.MustCompile(`^(ref: refs/[^\s]+|[0-9a-f]{40})$`)
	awsKeyLineRe = regexp.MustCompile(`(?im)^\s*aws_access_key_id\s*=\s*\S+`)
)

// secretFiles probes the secret files for check id (exposed_files) and returns what it found.
func secretFiles(ctx context.Context, f *fetcher, t Target, base *probe.Response, id string) ([]evidence.Finding, error) {
	var out []evidence.Finding

	for _, p := range envPaths {
		resp, err := f.get(ctx, p)
		if err != nil {
			return out, err
		}
		if count, ok := envFileSignature(resp, base); ok {
			out = append(out, evidence.New(id, "env_file_exposed",
				map[string]string{"path": p, "secret_count": strconv.Itoa(count)},
				evidence.KindHttpResponse, t.URL(p), maskedExcerpt(resp.Body)))
		}
	}

	// One Git finding is enough: each path is only probed if the earlier ones
	// are not exposed (HEAD, then config, then the index's binary signature).
	if resp, err := f.get(ctx, "/.git/HEAD"); err != nil {
		return out, err
	} else if gitHeadSignature(resp, base) {
		out = append(out, evidence.New(id, "git_repository_exposed", map[string]string{"path": "/.git/HEAD"},
			evidence.KindHttpResponse, t.URL("/.git/HEAD"), maskedExcerpt(resp.Body)))
	} else if resp, err := f.get(ctx, "/.git/config"); err != nil {
		return out, err
	} else if gitConfigSignature(resp, base) {
		out = append(out, evidence.New(id, "git_repository_exposed", map[string]string{"path": "/.git/config"},
			evidence.KindHttpResponse, t.URL("/.git/config"), maskedExcerpt(resp.Body)))
	} else if resp, err := f.get(ctx, "/.git/index"); err != nil {
		return out, err
	} else if gitIndexSignature(resp, base) {
		out = append(out, evidence.New(id, "git_repository_exposed", map[string]string{"path": "/.git/index"},
			evidence.KindHttpResponse, t.URL("/.git/index"),
			"GET /.git/index -> HTTP 200, the Git index signature (\"DIRC\" + supported version). No contents are stored."))
	}

	resp, err := f.get(ctx, "/.aws/credentials")
	if err != nil {
		return out, err
	}
	if awsCredentialsSignature(resp, base) {
		out = append(out, evidence.New(id, "cloud_credentials_exposed", map[string]string{"path": "/.aws/credentials"},
			evidence.KindHttpResponse, t.URL("/.aws/credentials"), maskedExcerpt(resp.Body)))
	}
	return out, nil
}

// usableFileResponse filters out errors, HTML pages (SPA/soft-404 shells)
// and the site's generic unknown-path answer.
func usableFileResponse(resp, base *probe.Response) bool {
	return resp != nil && resp.StatusCode == 200 && len(resp.Body) > 0 &&
		!looksLikeHTML(resp.Body) && !sameAsBaseline(resp, base)
}

// envFileSignature returns the number of KEY=VALUE lines when the body is
// really a dotenv file: at least one assignment, and assignments make up at
// least half of the non-comment lines.
func envFileSignature(resp, base *probe.Response) (int, bool) {
	if !usableFileResponse(resp, base) {
		return 0, false
	}
	assignments, other := 0, 0
	for _, l := range strings.Split(string(resp.Body), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if envLineRe.MatchString(l) {
			assignments++
		} else {
			other++
		}
	}
	return assignments, assignments > 0 && assignments >= other
}

func gitHeadSignature(resp, base *probe.Response) bool {
	return usableFileResponse(resp, base) && gitHeadRe.MatchString(strings.TrimSpace(string(resp.Body)))
}

func gitConfigSignature(resp, base *probe.Response) bool {
	return usableFileResponse(resp, base) && strings.Contains(string(resp.Body), "[core]")
}

// gitIndexSignature: the .git/index binary header, "DIRC" followed by a
// supported version (2, 3 or 4). usableFileResponse already excludes HTML and
// the soft-404 baseline.
func gitIndexSignature(resp, base *probe.Response) bool {
	if !usableFileResponse(resp, base) || len(resp.Body) < 12 || string(resp.Body[:4]) != "DIRC" {
		return false
	}
	v := uint32(resp.Body[4])<<24 | uint32(resp.Body[5])<<16 | uint32(resp.Body[6])<<8 | uint32(resp.Body[7])
	return v >= 2 && v <= 4
}

func awsCredentialsSignature(resp, base *probe.Response) bool {
	return usableFileResponse(resp, base) && awsKeyLineRe.Match(resp.Body)
}

// maskedExcerpt shows at most maxEvidenceLines non-comment lines with every
// value masked and URL credentials hidden. It never returns a raw secret.
func maskedExcerpt(body []byte) string {
	var lines []string
	for _, l := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		lines = append(lines, evidence.MaskURLCredentials(l))
	}
	return evidence.MaskLines(strings.Join(lines, "\n"), maxEvidenceLines)
}
