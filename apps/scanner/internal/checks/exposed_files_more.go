package checks

// exposed_files, second path list: more well-known forgotten files, each
// confirmed by a content signature of its own format (never the status code,
// never the soft-404 baseline). Fixed paths only: nothing is guessed from the
// site, nothing is enumerated. The list runs after the first one (and after
// the home page's source maps), so on a site where the shared request budget
// runs out it is this list that stops early, highest severity first.
//
//   - database_dump_exposed: more SQL dump names (same rule: data rows).
//   - database_file_exposed: an SQLite database file with at least one page
//     beyond the schema page (its header's page count), never opened.
//   - deploy_credentials_exposed: an editor's FTP/SFTP deployment settings
//     (Sublime SFTP, VS Code SFTP, Atom remote-ftp): host + user + protocol.
//   - source_backup_exposed: more PHP backup names, and Vim swap files of PHP
//     source (the "b0VIM " header with "<?php" inside).
//   - archive_backup_exposed: more archive names; tar, RAR and 7-Zip too.
//   - vcs_metadata_exposed: Bazaar, old-format Subversion and CVS metadata.
//   - config_file_exposed: server and deployment configuration (web.config,
//     Docker Compose, Dockerfile, Rails database.yml, .NET appsettings,
//     JetBrains data sources), each by its own structure.
//   - log_file_exposed: application and server logs, at least two lines in one
//     known log format (Laravel, PHP, nginx, Apache error/access, Rails, npm,
//     Yarn).
//   - phpinfo_exposed, api_docs_exposed, ci_config_exposed: more paths
//     (OpenAPI YAML; Azure Pipelines, Drone, CodeBuild, Cloud Build, GitHub
//     Actions).
//   - ide_config_exposed: a JetBrains project workspace file.
//
// Evidence never holds file contents or values: formats, counts, section and
// field NAMES only.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// moreFile is one fixed path of the second list and the matcher of its format.
type moreFile struct {
	path  string
	key   string
	label string // the params' second value (format, kind, tool, system), "" if none
	match func(body []byte) (payload, label string, ok bool)
}

// moreParam is the second param of each key that has one.
var moreParam = map[string]string{
	"vcs_metadata_exposed":       "system",
	"config_file_exposed":        "kind",
	"log_file_exposed":           "format",
	"deploy_credentials_exposed": "tool",
}

func dumpMatch(gz bool) func([]byte) (string, string, bool) {
	return func(b []byte) (string, string, bool) { p, ok := sqlDump(b, gz); return p, "", ok }
}

func phpBackupMatch(b []byte) (string, string, bool) {
	switch {
	case isPHPSource(b):
		return "PHP source starting with <?php", "", true
	case isVimSwapOfPHP(b):
		return "a Vim swap file (b0VIM header) holding PHP source", "", true
	}
	return "", "", false
}

func archiveMatch(b []byte) (string, string, bool) {
	if k := archiveKind(b); k != "" {
		return "first bytes are the " + k + " signature", "", true
	}
	return "", "", false
}

func phpinfoMatch(b []byte) (string, string, bool) {
	return "the phpinfo() output signature (title / \"PHP Version\" + \"Zend Engine\"). No values are stored", "", isPHPInfo(b)
}

func apiDocMatch(b []byte) (string, string, bool) {
	k := apiDocKind(b)
	return k, "", k != ""
}

func ciMatch(m func([]byte) bool) func([]byte) (string, string, bool) {
	return func(b []byte) (string, string, bool) {
		return "keywords characteristic of a CI/CD pipeline file", "", !looksLikeHTML(b) && m(b)
	}
}

var moreFiles = []moreFile{
	// critical / high
	{"/mysql.sql", "database_dump_exposed", "", dumpMatch(false)},
	{"/data.sql", "database_dump_exposed", "", dumpMatch(false)},
	{"/site.sql", "database_dump_exposed", "", dumpMatch(false)},
	{"/wordpress.sql", "database_dump_exposed", "", dumpMatch(false)},
	{"/backup/db.sql", "database_dump_exposed", "", dumpMatch(false)},
	{"/dump.sql.gz", "database_dump_exposed", "", dumpMatch(true)},
	{"/database.sql.gz", "database_dump_exposed", "", dumpMatch(true)},
	{"/database.sqlite", "database_file_exposed", "", sqliteMatch},
	{"/database/database.sqlite", "database_file_exposed", "", sqliteMatch},
	{"/db.sqlite", "database_file_exposed", "", sqliteMatch},
	{"/db.sqlite3", "database_file_exposed", "", sqliteMatch},
	{"/database.db", "database_file_exposed", "", sqliteMatch},
	{"/sftp-config.json", "deploy_credentials_exposed", "", deployMatch},
	{"/.vscode/sftp.json", "deploy_credentials_exposed", "", deployMatch},
	{"/.ftpconfig", "deploy_credentials_exposed", "", deployMatch},
	{"/wp-config.php.orig", "source_backup_exposed", "", phpBackupMatch},
	{"/wp-config.bak", "source_backup_exposed", "", phpBackupMatch},
	{"/wp-config.txt", "source_backup_exposed", "", phpBackupMatch},
	{"/.wp-config.php.swp", "source_backup_exposed", "", phpBackupMatch},
	{"/config.php~", "source_backup_exposed", "", phpBackupMatch},
	{"/.config.php.swp", "source_backup_exposed", "", phpBackupMatch},
	{"/configuration.php.bak", "source_backup_exposed", "", phpBackupMatch},
	{"/configuration.php~", "source_backup_exposed", "", phpBackupMatch},
	{"/sites/default/settings.php.bak", "source_backup_exposed", "", phpBackupMatch},
	{"/backup.tar", "archive_backup_exposed", "", archiveMatch},
	{"/backup.tgz", "archive_backup_exposed", "", archiveMatch},
	{"/backup.rar", "archive_backup_exposed", "", archiveMatch},
	{"/backup.7z", "archive_backup_exposed", "", archiveMatch},
	{"/site.tar.gz", "archive_backup_exposed", "", archiveMatch},
	{"/html.zip", "archive_backup_exposed", "", archiveMatch},
	{"/public_html.zip", "archive_backup_exposed", "", archiveMatch},
	{"/web.zip", "archive_backup_exposed", "", archiveMatch},
	{"/.bzr/branch-format", "vcs_metadata_exposed", "Bazaar", bzrMatch},
	{"/.svn/entries", "vcs_metadata_exposed", "Subversion", svnEntriesMatch},
	{"/CVS/Entries", "vcs_metadata_exposed", "CVS", cvsEntriesMatch},
	// medium
	{"/web.config", "config_file_exposed", "", webConfigMatch},
	{"/docker-compose.yml", "config_file_exposed", "", composeMatch},
	{"/docker-compose.yaml", "config_file_exposed", "", composeMatch},
	{"/docker-compose.prod.yml", "config_file_exposed", "", composeMatch},
	{"/Dockerfile", "config_file_exposed", "", dockerfileMatch},
	{"/config/database.yml", "config_file_exposed", "", railsDBMatch},
	{"/appsettings.json", "config_file_exposed", "", appSettingsMatch},
	{"/appsettings.Production.json", "config_file_exposed", "", appSettingsMatch},
	{"/.idea/dataSources.xml", "config_file_exposed", "", ideaDataSourcesMatch},
	{"/storage/logs/laravel.log", "log_file_exposed", "", logMatch},
	{"/error.log", "log_file_exposed", "", logMatch},
	{"/error_log", "log_file_exposed", "", logMatch},
	{"/logs/error.log", "log_file_exposed", "", logMatch},
	{"/php_errors.log", "log_file_exposed", "", logMatch},
	{"/debug.log", "log_file_exposed", "", logMatch},
	{"/access.log", "log_file_exposed", "", logMatch},
	{"/log/development.log", "log_file_exposed", "", logMatch},
	{"/npm-debug.log", "log_file_exposed", "", logMatch},
	{"/yarn-error.log", "log_file_exposed", "", logMatch},
	{"/php_info.php", "phpinfo_exposed", "", phpinfoMatch},
	{"/test.php", "phpinfo_exposed", "", phpinfoMatch},
	{"/i.php", "phpinfo_exposed", "", phpinfoMatch},
	// low
	{"/v2/api-docs", "api_docs_exposed", "", apiDocMatch},
	{"/v3/api-docs", "api_docs_exposed", "", apiDocMatch},
	{"/swagger/v1/swagger.json", "api_docs_exposed", "", apiDocMatch},
	{"/api/swagger.json", "api_docs_exposed", "", apiDocMatch},
	{"/openapi.yaml", "api_docs_exposed", "", apiDocMatch},
	{"/azure-pipelines.yml", "ci_config_exposed", "", ciMatch(isAzurePipelines)},
	{"/.drone.yml", "ci_config_exposed", "", ciMatch(isDroneCI)},
	{"/buildspec.yml", "ci_config_exposed", "", ciMatch(isCodeBuild)},
	{"/cloudbuild.yaml", "ci_config_exposed", "", ciMatch(isCloudBuild)},
	{"/.github/workflows/ci.yml", "ci_config_exposed", "", ciMatch(isGitHubActions)},
	{"/.idea/workspace.xml", "ide_config_exposed", "", ideaWorkspaceMatch},
}

var (
	vimSwapMagic = []byte("b0VIM ")
	tarMagic     = []byte("ustar")
	rarMagic     = []byte("Rar!\x1a\x07")
	sevenZMagic  = []byte("7z\xbc\xaf\x27\x1c")
	bzrFormatRe  = regexp.MustCompile(`^Bazaar(?:-NG)? (?:meta directory|branch), format \d`)
	svnURLRe     = regexp.MustCompile(`(?m)^(?:https?|svn|svn\+ssh|file)://\S+$`)
	cvsLineRe    = regexp.MustCompile(`^(?:D?/[^/\s][^/]*/[^/]*/[^/]*/[^/]*/[^/]*|D)$`)

	composeServicesRe = regexp.MustCompile(`(?m)^services:\s*$`)
	composeImageRe    = regexp.MustCompile(`(?m)^[ \t]{2,}(?:image|build):`)
	composeNameRe     = regexp.MustCompile(`(?m)^[ \t]{2}([A-Za-z0-9._-]+):\s*$`)
	dockerFromRe      = regexp.MustCompile(`(?mi)^FROM[ \t]+\S+`)
	dockerInstrRe     = regexp.MustCompile(`(?mi)^(?:RUN|COPY|ADD|CMD|ENTRYPOINT|WORKDIR|EXPOSE|ENV|USER|ARG)[ \t]+\S`)
	railsEnvRe        = regexp.MustCompile(`(?m)^(?:default|development|production|test|staging):`)
	railsAdapterRe    = regexp.MustCompile(`(?m)^[ \t]+adapter:[ \t]*\S+`)
	railsPasswordRe   = regexp.MustCompile(`(?m)^[ \t]+password:`)

	azureRootRe   = regexp.MustCompile(`(?m)^(?:trigger|pool|pr):`)
	azureStepsRe  = regexp.MustCompile(`(?m)^(?:steps|stages|jobs):`)
	azureTaskRe   = regexp.MustCompile(`(?m)^\s*-\s*(?:script|task|bash|pwsh|powershell|checkout):`)
	droneKindRe   = regexp.MustCompile(`(?m)^kind:\s*pipeline\s*$`)
	droneStepsRe  = regexp.MustCompile(`(?m)^steps:`)
	buildspecVRe  = regexp.MustCompile(`(?m)^version:\s*["']?0\.[12]["']?\s*$`)
	buildspecPhRe = regexp.MustCompile(`(?m)^phases:`)
	cloudStepsRe  = regexp.MustCompile(`(?m)^steps:`)
	cloudNameRe   = regexp.MustCompile(`(?m)^\s*-\s*name:\s*["']?(?:gcr\.io|[a-z0-9-]+-docker\.pkg\.dev)/`)
	ghOnRe        = regexp.MustCompile(`(?m)^(?:on|"on"|'on'):`)
	ghJobsRe      = regexp.MustCompile(`(?m)^jobs:`)
	ghRunsOnRe    = regexp.MustCompile(`(?m)^\s+runs-on:`)

	openAPIYAMLRe = regexp.MustCompile(`(?m)^(openapi|swagger):[ \t]*["']?([23]\.\d[\d.]*)["']?[ \t]*$`)
	yamlPathsRe   = regexp.MustCompile(`(?m)^paths:`)

	sftpTypeRe     = regexp.MustCompile(`"type"\s*:\s*"(sftp|ftp|ftps)"`)
	sftpProtoRe    = regexp.MustCompile(`"protocol"\s*:\s*"(sftp|ftp|ftps)"`)
	sftpHostRe     = regexp.MustCompile(`"host"\s*:\s*"[^"]+"`)
	sftpUserRe     = regexp.MustCompile(`"(?:user|username)"\s*:\s*"[^"]+"`)
	sftpPasswordRe = regexp.MustCompile(`"(?:password|passphrase)"\s*:\s*"[^"]+"`)
	sftpRemoteRe   = regexp.MustCompile(`"(?:remote_path|remotePath|remote)"\s*:`)
)

// logFormats: one line each format must match, from the line's start. Two
// lines of the same format are needed (a page quoting one line is not a log).
var logFormats = []struct {
	name string
	re   *regexp.Regexp
}{
	{"Laravel", regexp.MustCompile(`^\[\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2})?\] [A-Za-z0-9_-]+\.(?:DEBUG|INFO|NOTICE|WARNING|ERROR|CRITICAL|ALERT|EMERGENCY): `)},
	{"PHP error log", regexp.MustCompile(`^\[\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2}(?: [A-Za-z_/+-]+)?\] PHP (?:Fatal error|Warning|Notice|Parse error|Deprecated|Stack trace|Catchable fatal error|Recoverable fatal error)`)},
	{"nginx error log", regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} \[(?:debug|info|notice|warn|error|crit|alert|emerg)\] \d+#\d+: `)},
	{"Apache error log", regexp.MustCompile(`^\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Z][a-z]{2} \d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? \d{4}\] \[(?:[a-z_]+:)?(?:emerg|alert|crit|error|warn|notice|info|debug|trace\d)\] `)},
	{"access log", regexp.MustCompile(`^\S+ \S+ \S+ \[\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\] "(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE) \S+ HTTP/\d(?:\.\d)?" \d{3} (?:\d+|-)`)},
	{"Rails", regexp.MustCompile(`^Started (?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) "\S+" for \S+ at \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}`)},
	{"npm debug log", regexp.MustCompile(`^\d+ (?:verbose|info|silly|error|warn|timing|http) \S`)},
}

const logReadMax = 64 << 10

// logMatch: at least two lines of one known log format (npm needs its own
// first line too; Yarn its section headers).
func logMatch(b []byte) (string, string, bool) {
	if looksLikeHTML(b) {
		return "", "", false
	}
	if len(b) > logReadMax {
		b = b[:logReadMax]
	}
	if bytes.Contains(b, []byte("\nYarn version: \n")) || (bytes.HasPrefix(b, []byte("Arguments: \n")) && bytes.Contains(b, []byte("\nYarn version:"))) {
		return "a Yarn error log (Arguments / PATH / Yarn version sections)", "Yarn", true
	}
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	for _, f := range logFormats {
		if f.name == "npm debug log" && !strings.HasPrefix(lines[0], "0 info it worked if it ends with ok") && !strings.HasPrefix(lines[0], "0 verbose cli ") {
			continue
		}
		n := 0
		for _, l := range lines {
			if f.re.MatchString(l) {
				n++
			}
		}
		if n >= 2 {
			return fmt.Sprintf("%d lines in the %s format in the first %d KiB read (no line is stored)", n, f.name, (len(b)+1023)>>10), f.name, true
		}
	}
	return "", "", false
}

// sqliteMatch: the SQLite 3 header, a valid page size and more than one page
// (a fresh, empty database has only the schema page). The file is never opened.
func sqliteMatch(b []byte) (string, string, bool) {
	if len(b) < 100 || !bytes.HasPrefix(b, sqliteMagic) {
		return "", "", false
	}
	size := int(binary.BigEndian.Uint16(b[16:18]))
	if size == 1 {
		size = 65536
	}
	if size < 512 || size&(size-1) != 0 {
		return "", "", false
	}
	pages := binary.BigEndian.Uint32(b[28:32])
	if pages < 2 {
		return "", "", false
	}
	return fmt.Sprintf("starts with the SQLite 3 signature: a database of %d pages of %d bytes (the header says so; no table or row is read)", pages, size), "", true
}

// isVimSwapOfPHP: a Vim swap file (its "b0VIM " block header) whose text holds PHP source.
func isVimSwapOfPHP(b []byte) bool {
	return bytes.HasPrefix(b, vimSwapMagic) && bytes.Contains(b, []byte("<?php"))
}

func bzrMatch(b []byte) (string, string, bool) {
	return "the Bazaar branch-format line", "", !looksLikeHTML(b) && bzrFormatRe.Match(b)
}

// svnEntriesMatch: the pre-1.7 Subversion entries file: format 8-10 on the
// first line, the "dir" kind and the repository URL (1.7+ is .svn/wc.db).
func svnEntriesMatch(b []byte) (string, string, bool) {
	if looksLikeHTML(b) {
		return "", "", false
	}
	lines := strings.SplitN(string(b), "\n", 8)
	if len(lines) < 5 {
		return "", "", false
	}
	if v := strings.TrimSpace(lines[0]); v != "8" && v != "9" && v != "10" {
		return "", "", false
	}
	if strings.TrimSpace(lines[2]) != "dir" || !svnURLRe.MatchString(strings.Join(lines[3:], "\n")) {
		return "", "", false
	}
	return "a Subversion (pre-1.7) entries file: format, \"dir\" and the repository URL", "", true
}

// cvsEntriesMatch: every line is a CVS Entries line (/name/rev/date/options/tag
// or D/dir////), at least one names a file.
func cvsEntriesMatch(b []byte) (string, string, bool) {
	if looksLikeHTML(b) {
		return "", "", false
	}
	files := 0
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		l = strings.TrimRight(l, "\r")
		if !cvsLineRe.MatchString(l) {
			return "", "", false
		}
		if strings.HasPrefix(l, "/") {
			files++
		}
	}
	if files == 0 {
		return "", "", false
	}
	return fmt.Sprintf("a CVS Entries file listing %d files", files), "", true
}

func webConfigMatch(b []byte) (string, string, bool) {
	if looksLikeHTML(b) || !bytes.Contains(b, []byte("<configuration")) {
		return "", "", false
	}
	var sections []string
	for _, s := range []string{"system.webServer", "system.web", "appSettings", "connectionStrings"} {
		if bytes.Contains(b, []byte("<"+s+">")) || bytes.Contains(b, []byte("<"+s+" ")) {
			sections = append(sections, s)
		}
	}
	if len(sections) == 0 {
		return "", "", false
	}
	return "an IIS/ASP.NET configuration file with the sections " + strings.Join(sections, ", ") + " (no value is stored)", "web.config", true
}

func composeMatch(b []byte) (string, string, bool) {
	if looksLikeHTML(b) || !composeServicesRe.Match(b) || !composeImageRe.Match(b) {
		return "", "", false
	}
	n := len(composeNameRe.FindAll(b, -1))
	return fmt.Sprintf("a Docker Compose file (services: with image/build entries, %d service names at the first level; no value is stored)", n), "Docker Compose", true
}

func dockerfileMatch(b []byte) (string, string, bool) {
	if looksLikeHTML(b) || !dockerFromRe.Match(b) || !dockerInstrRe.Match(b) {
		return "", "", false
	}
	return fmt.Sprintf("a Dockerfile (%d FROM lines and build instructions; no value is stored)", len(dockerFromRe.FindAll(b, -1))), "Dockerfile", true
}

func railsDBMatch(b []byte) (string, string, bool) {
	if looksLikeHTML(b) || !railsEnvRe.Match(b) || !railsAdapterRe.Match(b) {
		return "", "", false
	}
	pw := "no password field"
	if railsPasswordRe.Match(b) {
		pw = "a password field is present (its value is not stored)"
	}
	return "a Rails database.yml (environments with an adapter; " + pw + ")", "Rails database.yml", true
}

// appSettingsMatch: a .NET appsettings JSON object with ConnectionStrings, or
// Logging.LogLevel.
func appSettingsMatch(b []byte) (string, string, bool) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), &doc) != nil {
		return "", "", false
	}
	var conn map[string]json.RawMessage
	if raw, ok := doc["ConnectionStrings"]; ok && json.Unmarshal(raw, &conn) == nil {
		return fmt.Sprintf("a .NET appsettings file with %d connection strings (names and values are not stored)", len(conn)), ".NET appsettings", true
	}
	var logging struct {
		LogLevel map[string]json.RawMessage `json:"LogLevel"`
	}
	if raw, ok := doc["Logging"]; ok && json.Unmarshal(raw, &logging) == nil && len(logging.LogLevel) > 0 {
		return "a .NET appsettings file (Logging.LogLevel; no value is stored)", ".NET appsettings", true
	}
	return "", "", false
}

func ideaDataSourcesMatch(b []byte) (string, string, bool) {
	if looksLikeHTML(b) || !bytes.Contains(b, []byte(`<project version=`)) || !bytes.Contains(b, []byte(`<component name="DataSourceManagerImpl"`)) {
		return "", "", false
	}
	return fmt.Sprintf("a JetBrains data sources file with %d database connections (no value is stored)", bytes.Count(b, []byte("<data-source "))), "JetBrains data sources", true
}

func ideaWorkspaceMatch(b []byte) (string, string, bool) {
	if looksLikeHTML(b) || !bytes.Contains(b, []byte(`<project version=`)) || !bytes.Contains(b, []byte(`<component name="`)) {
		return "", "", false
	}
	return "a JetBrains project workspace file (project and component elements)", "", true
}

// deployMatch: an editor's FTP/SFTP deployment settings: protocol, host and
// user. Only field names are reported.
func deployMatch(b []byte) (string, string, bool) {
	if looksLikeHTML(b) || !sftpHostRe.Match(b) || !sftpUserRe.Match(b) {
		return "", "", false
	}
	var tool string
	switch {
	case sftpTypeRe.Match(b) && bytes.Contains(b, []byte(`"remote_path"`)):
		tool = "Sublime SFTP"
	case sftpProtoRe.Match(b) && sftpRemoteRe.Match(b) && bytes.Contains(b, []byte(`"remotePath"`)):
		tool = "VS Code SFTP"
	case sftpProtoRe.Match(b) && sftpRemoteRe.Match(b):
		tool = "Atom remote-ftp"
	default:
		return "", "", false
	}
	pw := "no password field"
	if sftpPasswordRe.Match(b) {
		pw = "a password field is filled in (its value is not stored)"
	}
	return "deployment settings of " + tool + ": host, user and protocol fields; " + pw, tool, true
}

func isAzurePipelines(b []byte) bool {
	return azureRootRe.Match(b) && azureStepsRe.Match(b) && azureTaskRe.Match(b)
}
func isDroneCI(b []byte) bool { return droneKindRe.Match(b) && droneStepsRe.Match(b) }
func isCodeBuild(b []byte) bool {
	return buildspecVRe.Match(b) && buildspecPhRe.Match(b)
}
func isCloudBuild(b []byte) bool { return cloudStepsRe.Match(b) && cloudNameRe.Match(b) }
func isGitHubActions(b []byte) bool {
	return ghOnRe.Match(b) && ghJobsRe.Match(b) && ghRunsOnRe.Match(b)
}

// openAPIYAML: an OpenAPI/Swagger specification in YAML (version key and paths:).
func openAPIYAML(b []byte) string {
	if looksLikeHTML(b) || !yamlPathsRe.Match(b) {
		return ""
	}
	m := openAPIYAMLRe.FindSubmatch(b)
	if m == nil {
		return ""
	}
	if string(m[1]) == "openapi" && m[2][0] == '3' {
		return "an OpenAPI " + string(m[2]) + " specification (YAML)"
	}
	if string(m[1]) == "swagger" && m[2][0] == '2' {
		return "a Swagger " + string(m[2]) + " specification (YAML)"
	}
	return ""
}

func moreArchiveKind(body []byte) string {
	switch {
	case len(body) >= 262 && bytes.Equal(body[257:262], tarMagic):
		return "tar"
	case bytes.HasPrefix(body, rarMagic):
		return "RAR"
	case bytes.HasPrefix(body, sevenZMagic):
		return "7-Zip"
	}
	return ""
}

// moreParams builds a finding's params.
func moreParams(m moreFile, label string) map[string]string {
	p := map[string]string{"path": m.path}
	if name, ok := moreParam[m.key]; ok {
		if m.label != "" {
			label = m.label
		}
		p[name] = label
	}
	return p
}

func morePayload(path, size, what string) string {
	return "GET " + path + " -> HTTP 200, " + size + ", " + what + "."
}
