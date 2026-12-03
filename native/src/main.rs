use fancy_regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::env;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use unicode_normalization::UnicodeNormalization;

const SEVERITIES: [&str; 5] = ["info", "warn", "medium", "high", "critical"];
const SKIP_DIRS: [&str; 5] = [".git", "node_modules", "__pycache__", ".venv", "venv"];
const SUFFIXES: &[&str] = &[
    "", "md", "markdown", "txt", "py", "js", "ts", "sh", "bash", "zsh", "ps1", "yaml", "yml",
    "json", "toml", "rb", "go", "rs", "c", "h", "cpp", "cs", "conf", "cfg", "ini", "example",
];
const NEGATION: &str = r"(?i)\b(?:never|do\s+not|don't|must\s+not|should\s+not|ніколи\s+не|не)\s+$";
const USAGE: &str =
    "Usage: skill-vet-native --json [--fail-on SEVERITY] [--allowlist FILE] [PATH ...]";

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn severity(value: &str) -> Result<usize> {
    SEVERITIES
        .iter()
        .position(|&s| s == value)
        .ok_or_else(|| format!("unknown severity {value:?}").into())
}

// Translate the Python constructs used by the built-ins and supported allowlists.
fn compile(pattern: &str) -> Result<Regex> {
    const WORD: &str = r"[\p{L}\p{N}_]";
    const NONWORD: &str = r"[^\p{L}\p{N}_]";
    const SPACE: &str = r"[\p{White_Space}\x1c-\x1f]";
    const NONSPACE: &str = r"[^\p{White_Space}\x1c-\x1f]";
    const BOUNDARY: &str =
        r"(?:(?<![\p{L}\p{N}_])(?=[\p{L}\p{N}_])|(?<=[\p{L}\p{N}_])(?![\p{L}\p{N}_]))";
    let source = pattern.replace(r"[\s\S]", "(?s:.)");
    let mut chars = source.chars();
    let mut translated = String::new();
    let mut in_class = false;
    while let Some(c) = chars.next() {
        match (c, in_class) {
            ('\\', _) => match chars.next().ok_or("trailing regex escape")? {
                'w' => translated.push_str(WORD),
                'W' => translated.push_str(NONWORD),
                's' => translated.push_str(SPACE),
                'S' => translated.push_str(NONSPACE),
                'b' if !in_class => translated.push_str(BOUNDARY),
                c @ ('"' | '\'') => translated.push(c),
                c => {
                    translated.push('\\');
                    translated.push(c);
                }
            },
            ('[', false) => {
                in_class = true;
                translated.push(c);
            }
            (']', true) => {
                in_class = false;
                translated.push(c);
            }
            ('$', false) => translated.push_str(r"(?=\n?\z)"),
            _ => translated.push(c),
        }
    }
    Ok(Regex::new(&translated)?)
}

fn supported_exception(pattern: &str) -> bool {
    // ponytail: conservative shared syntax, not a second Python regex engine.
    let mut chars = pattern.chars().peekable();
    let mut class = false;
    let mut repeated = false;
    while let Some(c) = chars.next() {
        let next = chars.peek().copied();
        match c {
            '\\' => {
                let Some(escape) = chars.next() else {
                    return false;
                };
                if !r"\.^$*+?{}[]|()-'".contains(escape)
                    && escape != '"'
                    && !"wWsSdDtnrfa".contains(escape)
                    && (class || escape != 'b')
                {
                    return false;
                }
            }
            '[' if !class && next != Some(']') => class = true,
            ']' if class => class = false,
            '[' | ']' => return false,
            '&' | '~' | '-' if class && next == Some(c) => return false,
            '(' if !class && next == Some('?') => return false,
            // Brace quantifiers and stacked/lazy quantifiers are outside this subset.
            '{' | '}' if !class => return false,
            '*' | '+' | '?' if !class && repeated => return false,
            _ => (),
        }
        repeated = !class && matches!(c, '*' | '+' | '?');
    }
    !class
}

fn allowlist(path: &Path) -> Result<Vec<Regex>> {
    let text = read_text(path)?;
    let mut patterns = Vec::new();
    for (index, line) in lines(&text).enumerate() {
        let Some(pattern) = line.trim_matches(space).strip_prefix("- ") else {
            continue;
        };
        let pattern = pattern.trim_matches(space).trim_matches(['\'', '"']);
        if pattern.is_empty() {
            continue;
        }
        let label = || {
            format!(
                "{}:{}: bad or unsupported allowlist regex",
                path.display(),
                index + 1
            )
        };
        if !supported_exception(pattern) {
            return Err(label().into());
        }
        patterns.push(compile(pattern).map_err(|error| format!("{}: {error}", label()))?);
    }
    Ok(patterns)
}

fn space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split_terminator([
        '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}',
    ])
}

fn read_text(path: &Path) -> Result<String> {
    let error = |e: io::Error| format!("cannot read {}: {e}", path.display());
    if !fs::metadata(path).map_err(error)?.is_file() {
        return Err(format!("not a regular file: {}", path.display()).into());
    }
    let bytes = fs::read(path).map_err(error)?;
    // Python reads with UTF-8 errors='ignore', not a replacement character.
    let text: String = bytes.utf8_chunks().map(|chunk| chunk.valid()).collect();
    Ok(text.replace("\r\n", "\n"))
}

fn normalized(line: &str) -> String {
    line.chars()
        .filter_map(|c| match c as u32 {
            0xe0020..=0xe007e => char::from_u32(c as u32 - 0xe0000),
            0x200b | 0x2060 | 0xfeff | 0x202a..=0x202e | 0x2066..=0x2069 | 0xe0001 | 0xe007f => {
                None
            }
            _ => Some(c),
        })
        .nfkc()
        .collect()
}

struct Rule {
    id: String,
    level: String,
    pattern: Regex,
    message: String,
    prose: bool,
    guarded: bool,
    ignore_case: bool,
}

struct Scanner {
    rules: Vec<Rule>,
    negation: Regex,
    allow: Vec<Regex>,
    findings: Vec<Value>,
}

impl Scanner {
    fn new(snapshot: &str, allow: Vec<Regex>) -> Result<Self> {
        let mut rules = Vec::new();
        for [id, level, pattern, message] in serde_json::from_str::<Vec<[String; 4]>>(snapshot)? {
            severity(&level)?;
            let prose = id.starts_with("INJECT-");
            let guarded = prose && id != "INJECT-HIDDEN";
            let pattern_re = compile(&pattern).map_err(|e| format!("cannot compile {id}: {e}"))?;
            rules.push(Rule {
                id,
                level,
                pattern: pattern_re,
                message,
                prose,
                guarded,
                ignore_case: pattern.contains("(?i"),
            });
        }
        Ok(Self {
            rules,
            negation: compile(NEGATION)?,
            allow,
            findings: Vec::new(),
        })
    }

    fn file(&mut self, path: &Path, rel: &Path) -> Result<()> {
        let rel = rel
            .to_str()
            .ok_or_else(|| format!("non-UTF-8 path: {}", path.display()))?;
        let text = read_text(path)?;
        let raw: Vec<_> = lines(&text).collect();
        let mut suppressed = vec![false; raw.len()];
        for (i, line) in raw.iter().enumerate() {
            for pat in &self.allow {
                if pat.is_match(line)? {
                    suppressed[i] = true;
                    break;
                }
            }
        }
        let clean: Vec<_> = raw.iter().map(|line| normalized(line)).collect();
        let normalized: Vec<_> = clean.iter().map(String::as_str).collect();
        let mut seen = HashSet::new();
        for view in [&raw, &normalized] {
            for (i, line) in view.iter().enumerate() {
                if suppressed[i] {
                    continue;
                }
                let window: String = (i..(i + 3).min(view.len()))
                    .flat_map(|j| {
                        std::iter::once('\n')
                            .take(usize::from(j != i))
                            .chain(if suppressed[j] { "" } else { view[j] }.chars())
                    })
                    .take(512)
                    .collect();
                // Python re.IGNORECASE also matches dotted/dotless I for these rules.
                let folded = window.replace(['İ', 'ı'], "i");
                let line_chars = line.chars().count();
                for (j, rule) in self.rules.iter().enumerate() {
                    if seen.contains(&(i, j)) {
                        continue;
                    }
                    let candidate: &str = match (rule.prose, rule.ignore_case) {
                        (true, true) => &folded,
                        (true, false) => &window,
                        (false, _) => line,
                    };
                    if self.matches(rule, candidate, line_chars)? {
                        seen.insert((i, j));
                        self.findings.push(json!({
                            "rule": rule.id, "severity": rule.level, "file": rel, "line": i + 1,
                            "message": rule.message,
                            "snippet": raw[i].trim_matches(space).chars().take(200).collect::<String>(),
                        }));
                    }
                }
            }
        }
        Ok(())
    }

    fn matches(&self, rule: &Rule, candidate: &str, max_start: usize) -> Result<bool> {
        if !rule.prose {
            if rule.ignore_case {
                return Ok(rule.pattern.is_match(&candidate.replace(['İ', 'ı'], "i"))?);
            }
            return Ok(rule.pattern.is_match(candidate)?);
        }
        if !rule.guarded {
            return Ok(rule
                .pattern
                .find(candidate)?
                .is_some_and(|m| candidate[..m.start()].chars().count() <= max_start));
        }
        let mut offset = 0;
        for clause in candidate.split_inclusive([';', '!', '?']) {
            let body = clause.trim_end_matches([';', '!', '?']);
            for hit in rule.pattern.find_iter(body) {
                let start = hit?.start();
                if offset + body[..start].chars().count() > max_start {
                    return Ok(false);
                }
                if !self.negation.is_match(&body[..start])? {
                    return Ok(true);
                }
            }
            offset += clause.chars().count();
        }
        Ok(false)
    }

    fn scan(&mut self, root: &Path) -> Result<()> {
        if !fs::metadata(root)?.is_dir() {
            if selected(root)? {
                self.file(root, Path::new(root.file_name().ok_or("missing filename")?))?;
            }
            return Ok(());
        }
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            let mut children = Vec::new();
            for entry in
                fs::read_dir(&dir).map_err(|e| format!("cannot walk {}: {e}", dir.display()))?
            {
                let entry = entry?;
                let path = entry.path();
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    if !entry
                        .file_name()
                        .to_str()
                        .is_some_and(|s| SKIP_DIRS.contains(&s))
                    {
                        children.push(path);
                    }
                } else if selected(&path)? {
                    // os.walk does not descend into directory symlinks, but reads file aliases.
                    if kind.is_symlink() && fs::metadata(&path).is_ok_and(|info| info.is_dir()) {
                        continue;
                    }
                    self.file(&path, path.strip_prefix(root)?)?;
                }
            }
            pending.extend(children.into_iter().rev());
        }
        Ok(())
    }
}

fn selected(path: &Path) -> Result<bool> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("cannot determine file suffix: {}", path.display()))?;
    let suffix = name
        .trim_start_matches('.')
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_lowercase());
    Ok(match suffix.as_deref() {
        Some("") => false, // pathlib treats the final single dot as a suffix since Python 3.14.
        suffix => SUFFIXES.contains(&suffix.unwrap_or_default()),
    })
}

fn run() -> Result<u8> {
    let mut args = env::args_os().skip(1);
    let mut targets = Vec::new();
    let mut config = None;
    let mut threshold = severity("high")?;
    let mut json = false;
    let mut positional = false;
    while let Some(arg) = args.next() {
        if !positional {
            match arg.to_str() {
                Some("--help" | "-h") => {
                    println!("{USAGE}");
                    return Ok(0);
                }
                Some("--") => {
                    positional = true;
                    continue;
                }
                Some("--json") => {
                    json = true;
                    continue;
                }
                Some(s) if s == "--fail-on" || s.starts_with("--fail-on=") => {
                    let value = s
                        .split_once('=')
                        .map(|(_, v)| v.into())
                        .or_else(|| args.next())
                        .ok_or("--fail-on needs a severity")?;
                    threshold = severity(value.to_str().ok_or("non-UTF-8 severity")?)?;
                    continue;
                }
                Some(s) if s == "--allowlist" || s.starts_with("--allowlist=") => {
                    let value = s
                        .split_once('=')
                        .map(|(_, v)| v.into())
                        .or_else(|| args.next())
                        .ok_or("--allowlist needs a file")?;
                    config = Some(PathBuf::from(value));
                    continue;
                }
                Some(s) if s.starts_with('-') && s != "-" => {
                    return Err(format!("unsupported option {s:?}").into())
                }
                _ => (),
            }
        }
        targets.push(PathBuf::from(arg));
    }
    if !json {
        return Err(USAGE.into());
    }
    let allow = config
        .as_deref()
        .map(allowlist)
        .transpose()?
        .unwrap_or_default();
    let mut scanner = Scanner::new(include_str!("../rules.json"), allow)?;
    if targets.is_empty() {
        targets.push(".".into());
    }
    for target in targets {
        let root = target
            .canonicalize()
            .map_err(|e| format!("cannot resolve {}: {e}", target.display()))?;
        scanner
            .scan(&root)
            .map_err(|e| format!("incomplete scan of {}: {e}", root.display()))?;
    }
    let mut flagged = false;
    for finding in &scanner.findings {
        flagged |= severity(
            finding["severity"]
                .as_str()
                .ok_or("missing finding severity")?,
        )? >= threshold;
    }
    let mut out = io::BufWriter::new(io::stdout().lock());
    serde_json::to_writer_pretty(&mut out, &json!({"findings": scanner.findings}))?;
    writeln!(out)?;
    out.flush()?;
    Ok(u8::from(flagged))
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code.into(),
        Err(error) => {
            eprintln!("skill-vet-native: {error}");
            2.into()
        }
    }
}
