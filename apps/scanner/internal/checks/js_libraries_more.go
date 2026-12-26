package checks

// js_libraries, second set (2026-12): more libraries whose npm distribution
// files carry their exact version in their own banner comment. Each banner
// below was read from the real dist file at the lab's version; each pattern
// also needs the text around the version that only that banner has (the
// project URL or the next banner line), so a mention elsewhere ("needs
// Chart.js v2.9.3") is not a banner.
//
// Deliberately absent, because the dist file's banner does not give a
// version GuardHub can be certain of:
//   - marked (no version in the banner) and lodash (likewise);
//   - protobufjs (6.10.1's dist banner says v6.10.0);
//   - pdfjs-dist (the version is a code literal, not a banner);
//   - tinymce (retire.js, the lab's oracle, does not read its banner, so the lab
//     could not confirm it).
//
// Bundled and vendored copies count: the banner is searched anywhere in the
// first 256 KiB of a same-origin script, so a vendor bundle that keeps the
// libraries' /*! ... */ license comments is read library by library.

import "regexp"

var moreJSLibraries = []jsLibrary{
	{npm: "underscore", banner: regexp.MustCompile(`//\s+Underscore\.js ` + jsVersion + `\s*\n//\s+https?://underscorejs\.org`), cdnjs: "underscore.js"},
	{npm: "jquery-validation", banner: regexp.MustCompile(`/\*!\s*jQuery Validation Plugin - v` + jsVersion + ` - \d`), cdnjs: "jquery-validate"},
	{npm: "axios", banner: regexp.MustCompile(`/\*!? [Aa]xios v` + jsVersion + ` (?:\| \(c\) \d{4} by|Copyright \(c\) \d{4}) Matt Zabriskie`), cdnjs: "axios"},
	{npm: "chart.js", banner: regexp.MustCompile(`/\*!\s*\n\s*\* Chart\.js v` + jsVersion + `\s*\n\s*\* https://www\.chartjs\.org`), cdnjs: "Chart.js"},
	{npm: "select2", banner: regexp.MustCompile(`/\*! Select2 ` + jsVersion + ` \| https://github\.com/select2/select2/blob/master/LICENSE\.md \*/`), cdnjs: "select2"},
	{npm: "markdown-it", banner: regexp.MustCompile(`/\*! markdown-it ` + jsVersion + ` https://github\.com/markdown-it/markdown-it @license MIT \*/`), cdnjs: "markdown-it"},
	{npm: "ua-parser-js", banner: regexp.MustCompile(`\* UAParser\.js v` + jsVersion + `\s*\n\s*\* Lightweight JavaScript-based User-Agent string parser`), cdnjs: "UAParser.js"},
	{npm: "jszip", banner: regexp.MustCompile(`JSZip v` + jsVersion + ` - A JavaScript class for generating and reading zip files`), cdnjs: "jszip"},
	// the dist file is Latin-1: its "©" is one byte, read as U+FFFD (\S matches either)
	{npm: "datatables.net", banner: regexp.MustCompile(`/\*!\s*\n\s*DataTables ` + jsVersion + `\s*\n\s*\S{1,2}\d{4}-\d{4} SpryMedia Ltd`), cdnjs: "datatables"},
	{npm: "video.js", banner: regexp.MustCompile(`@license\s*\n\s*\* Video\.js ` + jsVersion + ` <https?://videojs\.com/?>`), cdnjs: "video.js"},
	{npm: "quill", banner: regexp.MustCompile(`\* Quill Editor v` + jsVersion + `\s*\n\s*\* https://quilljs\.com/`), cdnjs: "quill"},
	{npm: "swiper", banner: regexp.MustCompile(`/\*\*\s*\n\s*\* Swiper ` + jsVersion + `\s*\n\s*\* Most modern mobile touch slider`), cdnjs: "Swiper"},
	{npm: "react-dom", banner: regexp.MustCompile(`/\*\* @license React v` + jsVersion + `\s*\n\s*\* react-dom\.(?:production\.min|development)\.js`), cdnjs: "react-dom"},
	{npm: "bootstrap-select", banner: regexp.MustCompile(`\* Bootstrap-select v` + jsVersion + ` \(https?://(?:developer\.snapappointments\.com|silviomoreto\.github\.io)/bootstrap-select/?\)`), cdnjs: "bootstrap-select"},
	{npm: "highcharts", banner: regexp.MustCompile(`Highcharts JS v` + jsVersion + ` \(\d{4}-\d{2}-\d{2}\)\s*\n(?:[^\n]*\n){0,3}\s*\(c\) \d{4}-\d{4} Torstein Honsi`), cdnjs: "highcharts"},
}

func init() { jsLibraries = append(jsLibraries, moreJSLibraries...) }
