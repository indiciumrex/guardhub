package checks

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"strings"
	"testing"
)

// sqliteFile: an SQLite 3 header with the given page size and page count.
func sqliteFile(pageSize uint16, pages uint32) []byte {
	b := make([]byte, 4096)
	copy(b, "SQLite format 3\x00")
	binary.BigEndian.PutUint16(b[16:18], pageSize)
	binary.BigEndian.PutUint32(b[28:32], pages)
	return b
}

func tarFile() []byte {
	b := make([]byte, 1024)
	copy(b, "site/index.php")
	copy(b[257:], "ustar\x0000")
	return b
}

const (
	laravelLog = "[2026-12-01 10:00:01] production.ERROR: SQLSTATE[HY000] [2002] Connection refused {\"exception\":\"x\"}\n#0 /var/www/vendor/x.php(12)\n[2026-12-01 10:05:09] production.INFO: queue started\n"
	nginxLog   = "2026/12/01 10:00:01 [error] 29#29: *1 open() \"/srv/x\" failed (2: No such file or directory), client: 10.0.0.1\n2026/12/01 10:00:02 [warn] 29#29: *2 an upstream response is buffered\n"
	apacheLog  = "[Mon Dec 01 10:00:01.123456 2026] [core:error] [pid 12] [client 10.0.0.1:5000] AH00126: Invalid URI in request\n[Mon Dec 01 10:01:00.000001 2026] [mpm_event:notice] [pid 1] AH00489: Apache/2.4.62 configured\n"
	phpLog     = "[01-Dec-2026 10:00:01 UTC] PHP Warning:  Undefined variable $x in /var/www/index.php on line 3\n[01-Dec-2026 10:00:02 UTC] PHP Fatal error:  Uncaught Error in /var/www/a.php:9\n"
	accessLog  = "10.0.0.1 - - [01/Dec/2026:10:00:01 +0000] \"GET / HTTP/1.1\" 200 512 \"-\" \"curl/8\"\n10.0.0.2 - - [01/Dec/2026:10:00:02 +0000] \"POST /login HTTP/1.1\" 302 - \"-\" \"Mozilla/5.0\"\n"
	railsLog   = "Started GET \"/\" for 10.0.0.1 at 2026-12-01 10:00:01 +0000\nProcessing by HomeController#index as HTML\nStarted POST \"/session\" for 10.0.0.2 at 2026-12-01 10:00:02 +0000\n"
	npmLog     = "0 info it worked if it ends with ok\n1 verbose cli [ '/usr/bin/node', '/usr/bin/npm', 'install' ]\n2 info using npm@6.14.18\n"
	yarnLog    = "Arguments: \n  /usr/bin/node /usr/bin/yarn install\n\nPATH: \n  /usr/bin\n\nYarn version: \n  1.22.22\n"

	webConfig  = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <connectionStrings>\n    <add name=\"Main\" connectionString=\"Server=db;Password=hunter2\" />\n  </connectionStrings>\n  <system.webServer>\n    <handlers />\n  </system.webServer>\n</configuration>\n"
	compose    = "services:\n  web:\n    image: nginx:1.27\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: hunter2\n"
	dockerfile = "FROM node:20-alpine\nWORKDIR /app\nCOPY . .\nRUN npm ci\nCMD [\"node\", \"server.js\"]\n"
	railsDB    = "default: &default\n  adapter: postgresql\n  pool: 5\nproduction:\n  <<: *default\n  database: shop\n  password: hunter2\n"
	appSet     = `{"ConnectionStrings":{"Default":"Server=db;Password=hunter2"},"Logging":{"LogLevel":{"Default":"Information"}}}`
	ideaDS     = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project version=\"4\">\n  <component name=\"DataSourceManagerImpl\" format=\"xml\">\n    <data-source source=\"LOCAL\" name=\"shop@db\" uuid=\"1\">\n      <jdbc-url>jdbc:postgresql://db:5432/shop</jdbc-url>\n    </data-source>\n  </component>\n</project>\n"
	ideaWS     = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project version=\"4\">\n  <component name=\"ChangeListManager\">\n  </component>\n</project>\n"

	sublimeSFTP = "{\n    // sftp, ftp or ftps\n    \"type\": \"sftp\",\n    \"host\": \"deploy.example.test\",\n    \"user\": \"deploy\",\n    \"password\": \"hunter2\",\n    \"remote_path\": \"/var/www/\",\n}\n"
	vscodeSFTP  = `{"name":"prod","host":"deploy.example.test","protocol":"sftp","port":22,"username":"deploy","remotePath":"/var/www","password":"hunter2"}`
	atomFTP     = `{"protocol":"ftp","host":"deploy.example.test","port":21,"user":"deploy","pass":"x","remote":"/public_html"}`

	bzrFormat  = "Bazaar-NG meta directory, format 1\n"
	svnEntries = "10\n\ndir\n42\nhttps://svn.example.test/repo/trunk\nhttps://svn.example.test/repo\n"
	cvsEntries = "/index.php/1.4/Mon Dec  1 10:00:01 2026//\n/config.php/1.2/Mon Dec  1 10:00:01 2026//\nD/includes////\n"

	openAPIYAMLDoc = "openapi: 3.0.3\ninfo:\n  title: Shop API\n  version: \"1\"\npaths:\n  /orders: {}\n"
	azureCI        = "trigger:\n  - main\npool:\n  vmImage: ubuntu-latest\nsteps:\n  - script: make build\n"
	droneCI        = "kind: pipeline\ntype: docker\nname: default\nsteps:\n  - name: build\n    image: golang:1.23\n"
	codeBuild      = "version: 0.2\nphases:\n  build:\n    commands:\n      - make\n"
	cloudBuild     = "steps:\n  - name: gcr.io/cloud-builders/docker\n    args: ['build', '.']\n"
	ghActions      = "name: ci\non:\n  push:\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
)

func TestExposedFilesSecondListPositives(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{
		"/mysql.sql":                text(mysqlDump),
		"/dump.sql.gz":              bin("application/gzip", gz(mysqlDump)),
		"/database.sqlite":          bin("application/octet-stream", sqliteFile(4096, 7)),
		"/db.sqlite3":               bin("application/octet-stream", sqliteFile(1, 3)), // 65536-byte pages
		"/sftp-config.json":         text(sublimeSFTP),
		"/.vscode/sftp.json":        bin("application/json", []byte(vscodeSFTP)),
		"/.ftpconfig":               text(atomFTP),
		"/wp-config.php.orig":       text("<?php\ndefine( 'DB_PASSWORD', 'hunter2' );\n"),
		"/.wp-config.php.swp":       bin("application/octet-stream", append([]byte("b0VIM 8.2\x00\x00\x00\x00"), []byte("\x00U3210#\"! \x13<?php\ndefine( 'AUTH_KEY', 'hunter2' );\n")...)),
		"/backup.tar":               bin("application/x-tar", tarFile()),
		"/backup.rar":               bin("application/octet-stream", []byte("Rar!\x1a\x07\x01\x00rest")),
		"/backup.7z":                bin("application/octet-stream", []byte("7z\xbc\xaf\x27\x1c\x00\x04rest")),
		"/.bzr/branch-format":       text(bzrFormat),
		"/.svn/entries":             text(svnEntries),
		"/CVS/Entries":              text(cvsEntries),
		"/web.config":               bin("application/xml", []byte(webConfig)),
		"/docker-compose.yml":       text(compose),
		"/Dockerfile":               text(dockerfile),
		"/config/database.yml":      text(railsDB),
		"/appsettings.json":         bin("application/json", []byte(appSet)),
		"/.idea/dataSources.xml":    bin("application/xml", []byte(ideaDS)),
		"/storage/logs/laravel.log": text(laravelLog),
		"/error.log":                text(nginxLog),
		"/error_log":                text(apacheLog),
		"/php_errors.log":           text(phpLog),
		"/access.log":               text(accessLog),
		"/log/development.log":      text(railsLog),
		"/npm-debug.log":            text(npmLog),
		"/yarn-error.log":           text(yarnLog),
		"/test.php":                 html(phpinfoOut),
		"/openapi.yaml":             text(openAPIYAMLDoc),
		"/v3/api-docs":              bin("application/json", []byte(`{"openapi":"3.0.1","info":{"title":"x","version":"1"},"paths":{}}`)),
		"/azure-pipelines.yml":      text(azureCI),
		"/.drone.yml":               text(droneCI),
		"/buildspec.yml":            text(codeBuild),
		"/cloudbuild.yaml":          text(cloudBuild),
		"/.github/workflows/ci.yml": text(ghActions),
		"/.idea/workspace.xml":      bin("application/xml", []byte(ideaWS)),
	})
	fs := run(t, ExposedFiles{}, srv.URL)
	requireKeys(t, fs,
		"database_dump_exposed", "database_dump_exposed",
		"database_file_exposed", "database_file_exposed",
		"deploy_credentials_exposed", "deploy_credentials_exposed", "deploy_credentials_exposed",
		"source_backup_exposed", "source_backup_exposed",
		"archive_backup_exposed", "archive_backup_exposed", "archive_backup_exposed",
		"vcs_metadata_exposed", "vcs_metadata_exposed", "vcs_metadata_exposed",
		"config_file_exposed", "config_file_exposed", "config_file_exposed", "config_file_exposed", "config_file_exposed", "config_file_exposed",
		"log_file_exposed", "log_file_exposed", "log_file_exposed", "log_file_exposed", "log_file_exposed", "log_file_exposed", "log_file_exposed", "log_file_exposed",
		"phpinfo_exposed",
		"api_docs_exposed", "api_docs_exposed",
		"ci_config_exposed", "ci_config_exposed", "ci_config_exposed", "ci_config_exposed", "ci_config_exposed",
		"ide_config_exposed")
	want := map[string]map[string]string{
		"/sftp-config.json":         {"tool": "Sublime SFTP"},
		"/.vscode/sftp.json":        {"tool": "VS Code SFTP"},
		"/.ftpconfig":               {"tool": "Atom remote-ftp"},
		"/.bzr/branch-format":       {"system": "Bazaar"},
		"/CVS/Entries":              {"system": "CVS"},
		"/web.config":               {"kind": "web.config"},
		"/docker-compose.yml":       {"kind": "Docker Compose"},
		"/storage/logs/laravel.log": {"format": "Laravel"},
		"/error.log":                {"format": "nginx error log"},
		"/error_log":                {"format": "Apache error log"},
		"/php_errors.log":           {"format": "PHP error log"},
		"/access.log":               {"format": "access log"},
		"/log/development.log":      {"format": "Rails"},
		"/npm-debug.log":            {"format": "npm debug log"},
		"/yarn-error.log":           {"format": "Yarn"},
	}
	for _, f := range fs {
		if strings.Contains(f.Evidence.RedactedPayload, "hunter2") || strings.Contains(f.Evidence.RedactedPayload, "deploy.example.test") {
			t.Fatalf("a value leaked into the evidence: %s", f.Evidence.RedactedPayload)
		}
		if w, ok := want[f.Params["path"]]; ok {
			for k, v := range w {
				if f.Params[k] != v {
					t.Errorf("%s: %s = %q, want %q", f.Params["path"], k, f.Params[k], v)
				}
			}
		}
	}
}

// Each path answers something that looks close but is not the format.
func TestExposedFilesSecondListNegatives(t *testing.T) {
	page := html("<!doctype html><html><body>Our docs</body></html>")
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":                         html(`<!doctype html><title>Shop</title>`),
		"/data.sql":                 text("-- MySQL dump 10.13\nCREATE TABLE `users` (`id` int);\n"), // schema only
		"/database.sqlite":          bin("application/octet-stream", sqliteFile(4096, 1)),            // empty database
		"/db.sqlite":                bin("application/octet-stream", sqliteFile(1000, 9)),            // not a power of two
		"/database.db":              text("SQLite format 3 is a file format"),
		"/sftp-config.json":         bin("application/json", []byte(`{"type":"sftp","host":"x"}`)), // no user
		"/.vscode/sftp.json":        page,
		"/.ftpconfig":               text(`{"host":"x","user":"y"}`), // no protocol
		"/wp-config.bak":            html("<!doctype html><p>rendered</p>"),
		"/.config.php.swp":          bin("application/octet-stream", []byte("b0VIM 8.2\x00 just text, no source")),
		"/backup.tgz":               page,
		"/backup.7z":                text("7z archive coming soon"),
		"/.bzr/branch-format":       text("Bazaar is a version control system.\n"),
		"/.svn/entries":             text("12\n"), // 1.7+ stub: wc.db is the proof
		"/CVS/Entries":              text("Entries\nsee the manual\n"),
		"/web.config":               text("<configuration>\n</configuration>\n"), // no known section
		"/docker-compose.yml":       text("# Compose\nservices: see docs\n"),
		"/Dockerfile":               text("FROM here on, read the docs.\n"),
		"/config/database.yml":      text("production:\n  database: shop\n"), // no adapter
		"/appsettings.json":         bin("application/json", []byte(`{"Logging":{}}`)),
		"/.idea/dataSources.xml":    page,
		"/error.log":                text("2026/12/01 10:00:01 [error] 29#29: *1 just one line\n"), // one line only
		"/access.log":               page,
		"/storage/logs/laravel.log": text("Laravel logs are written here.\n"),
		"/npm-debug.log":            text("1 verbose cli x\n2 info using npm\n"), // no npm first line
		"/yarn-error.log":           text("Yarn version: 1.22\n"),
		"/test.php":                 html("<!doctype html><p>PHP test page</p>"),
		"/openapi.yaml":             text("openapi: 3.0.3\ninfo:\n  title: x\n"), // no paths
		"/.drone.yml":               text("kind: secret\nname: x\n"),
		"/buildspec.yml":            text("version: 1\nphases:\n"),
		"/.github/workflows/ci.yml": text("name: ci\non: push\n"),
		"/.idea/workspace.xml":      page,
	})
	requireKeys(t, run(t, ExposedFiles{}, srv.URL))
}

func TestExposedFilesSecondListPaths(t *testing.T) {
	seen := map[string]bool{}
	first := append(append(append(append(append([]string{}, dumpPaths...), sourceBackup...), archivePaths...), apiDocPaths...), phpinfoPaths...)
	for _, c := range ciConfigPaths {
		first = append(first, c.path)
	}
	first = append(first, "/.DS_Store", "/.svn/wc.db", "/.hg/requires")
	for _, p := range first {
		seen[p] = true
	}
	// the secret files (secret_files.go, probed first) and paths other checks own (info_leak, open_admin, cms_exposure)
	for _, p := range []string{"/.env", "/.git/HEAD", "/.git/config", "/.git/index", "/.aws/credentials", "/server-status", "/server-info", "/wp-content/debug.log", "/backup/"} {
		seen[p] = true
	}
	for _, m := range moreFiles {
		if seen[m.path] {
			t.Errorf("%s is listed twice or owned by another check", m.path)
		}
		seen[m.path] = true
		if !strings.HasPrefix(m.path, "/") || strings.ContainsAny(m.path, "?#*") {
			t.Errorf("%s is not a fixed path", m.path)
		}
	}
	if n := len(first) + len(moreFiles); n > 105 {
		t.Errorf("%d fixed paths: the list must fit the request budget left on a typical site", n)
	}
}

func TestSQLiteMatchReadsOnlyTheHeader(t *testing.T) {
	if _, _, ok := sqliteMatch(sqliteFile(4096, 2)[:100]); !ok {
		t.Fatal("a 100-byte header with two pages is enough")
	}
	if _, _, ok := sqliteMatch(bytes.Repeat([]byte{0}, 200)); ok {
		t.Fatal("zeros are not SQLite")
	}
}
