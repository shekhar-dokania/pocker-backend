#!/usr/bin/env python3
"""Cross-repo compliance copy linter for Ace Kicker (stdlib-only).

Scans user-facing copy surfaces for forbidden real-money / fiat / credit-agent
terminology and currency symbols. Lines containing `compliance-allow:` are
skipped.

Usage:
  python3 scripts/lint_compliance_copy.py --self-test
  python3 scripts/lint_compliance_copy.py --repo backend [--root /path/to/repo]
  python3 scripts/lint_compliance_copy.py --repo android --root /path/to/android
  python3 scripts/lint_compliance_copy.py --repo ios --root /path/to/ios
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Iterable, List, Pattern, Sequence, Tuple


ALLOW_MARKER = "compliance-allow:"

BLOCKED_WORD_TERMS: Sequence[str] = (
    "rake",
    "real money",
    "real-money",
    "cashout",
    "cash out",
    "cash-out",
    "agent",
    "union",
    "withdraw",
    "withdrawal",
    "deposit",
    "payout",
    "settlement",
    "debt",
    "owe",
    "owes",
    "owed",
    "upi",
    "inr",
    "usd",
)

BLOCKED_SYMBOLS: Sequence[str] = ("₹", "$", "€", "£")


def _compile_patterns() -> List[Tuple[str, Pattern[str]]]:
    patterns: List[Tuple[str, Pattern[str]]] = []
    for term in BLOCKED_WORD_TERMS:
        patterns.append((term, re.compile(rf"\b{re.escape(term)}\b", re.IGNORECASE)))
    for sym in BLOCKED_SYMBOLS:
        patterns.append((sym, re.compile(re.escape(sym))))
    return patterns


PATTERNS = _compile_patterns()

SKIP_DIRS = {
    ".git",
    ".build",
    "build",
    "DerivedData",
    "Pods",
    "target",
    "node_modules",
    "__pycache__",
}

# Kotlin interpolation forms like `$stack` or `${totalChips}` are not currency symbols.
KOTLIN_INTERPOLATION_RE = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*")

# Rust quoted string literals (normal strings and raw strings handled separately).
RUST_NORMAL_STR_RE = re.compile(r'"((?:\\.|[^"\\])*)"')
RUST_RAW_HTML_RE = re.compile(r'r(#*)"([\s\S]*?)"\1')

# SwiftUI user-visible literal extractors.
SWIFT_UI_PATTERNS: Sequence[Pattern[str]] = (
    re.compile(r'\b(?:Text|Label|Button|Section)\s*\(\s*"((?:\\.|[^"\\])*)"'),
    re.compile(r'\.navigationTitle\s*\(\s*"((?:\\.|[^"\\])*)"'),
    re.compile(r'\b(?:title|subtitle|message|placeholder|prompt)\s*:\s*"((?:\\.|[^"\\])*)"'),
)

# Android Compose & Notification UI literal extractors.
KOTLIN_UI_PATTERNS: Sequence[Pattern[str]] = (
    re.compile(r'\bText\s*\(\s*"((?:\\.|[^"\\])*)"'),
    re.compile(r'\bText\s*\(\s*text\s*=\s*"((?:\\.|[^"\\])*)"'),
    re.compile(
        r'\b(?:label|title|subtitle|message|text|contentDescription|placeholder|description)\s*=\s*"((?:\\.|[^"\\])*)"'
    ),
    re.compile(r'\b(?:setContentTitle|setContentText|setSubText)\s*\(\s*"((?:\\.|[^"\\])*)"'),
    re.compile(r'\bToast\.makeText\s*\([^,]+,\s*"((?:\\.|[^"\\])*)"'),
)

# Localizable.strings key = value entries.
LOCALIZABLE_LINE_RE = re.compile(r'^\s*"(?:\\.|[^"\\])*"\s*=\s*"((?:\\.|[^"\\])*)"\s*;')

HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
STYLE_SCRIPT_RE = re.compile(r"<(style|script)\b[^>]*>[\s\S]*?</\1>", re.IGNORECASE)
XML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    term: str
    snippet: str

    def format(self) -> str:
        snippet = self.snippet.strip()
        if len(snippet) > 160:
            snippet = snippet[:157] + "..."
        return f"{self.file}:{self.line}: [{self.term}] {snippet}"


def _rel_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _scan_text_for_terms(
    text: str,
    rel: str,
    line_no: int,
    raw_line: str,
    *,
    strip_kotlin_interp: bool = False,
) -> List[Finding]:
    if ALLOW_MARKER in raw_line:
        return []
    candidate = KOTLIN_INTERPOLATION_RE.sub("", text) if strip_kotlin_interp else text
    findings: List[Finding] = []
    for term, pat in PATTERNS:
        if pat.search(candidate):
            findings.append(Finding(rel, line_no, term, raw_line))
    return findings


def _strip_block_comments_preserving_lines(text: str, pattern: Pattern[str]) -> str:
    def repl(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    return pattern.sub(repl, text)


def _iter_rust_non_test_lines(content: str) -> Iterable[Tuple[int, str]]:
    """Yield (line_no, line) excluding `#[cfg(test)]` mod blocks."""
    lines = content.splitlines()
    in_test_mod = False
    pending_cfg_test = False
    brace_depth = 0
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if not in_test_mod:
            if re.search(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]", stripped):
                pending_cfg_test = True
                continue
            if pending_cfg_test:
                if stripped.startswith("#[") or stripped.startswith("//") or not stripped:
                    continue
                if "{" in line:
                    in_test_mod = True
                    brace_depth = line.count("{") - line.count("}")
                    pending_cfg_test = False
                    if brace_depth <= 0:
                        in_test_mod = False
                    continue
                if stripped.endswith(";"):
                    pending_cfg_test = False
                    continue
                pending_cfg_test = False
            yield idx, line
        else:
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0:
                in_test_mod = False
                brace_depth = 0


def _iter_rust_non_test_text(content: str) -> str:
    kept: List[str] = []
    last = 0
    for idx, line in _iter_rust_non_test_lines(content):
        while last < idx - 1:
            kept.append("")
            last += 1
        kept.append(line)
        last = idx
    return "\n".join(kept)


def _is_forbidden_definition_line(
    lines: Sequence[Tuple[int, str]],
) -> set[int]:
    """Identify line numbers inside `FORBIDDEN_*` consts or `match forbidden` blocks."""
    excluded: set[int] = set()
    in_forbidden_const = False
    in_match_forbidden = False
    match_depth = 0
    for idx, line in lines:
        stripped = line.strip()
        if not in_forbidden_const and re.search(r"\b(?:pub\s+)?const\s+FORBIDDEN_[A-Z0-9_]*", stripped):
            in_forbidden_const = True
            excluded.add(idx)
            if ";" in line:
                in_forbidden_const = False
            continue
        if in_forbidden_const:
            excluded.add(idx)
            if ";" in line:
                in_forbidden_const = False
            continue
        if not in_match_forbidden and re.search(r"\bmatch\s+forbidden\b", stripped):
            in_match_forbidden = True
            match_depth = line.count("{") - line.count("}")
            excluded.add(idx)
            if match_depth <= 0 and "{" in line:
                in_match_forbidden = False
            continue
        if in_match_forbidden:
            excluded.add(idx)
            match_depth += line.count("{") - line.count("}")
            if match_depth <= 0:
                in_match_forbidden = False
    return excluded


def _scan_html_file(path: Path, root: Path) -> List[Finding]:
    rel = _rel_path(path, root)
    raw = path.read_text(encoding="utf-8", errors="replace")
    raw_lines = raw.splitlines()
    # Preserve raw lines so `compliance-allow:` inside an HTML comment on the same line still works.
    cleaned = _strip_block_comments_preserving_lines(raw, HTML_COMMENT_RE)
    cleaned = _strip_block_comments_preserving_lines(cleaned, STYLE_SCRIPT_RE)
    findings: List[Finding] = []
    for idx, clean_line in enumerate(cleaned.splitlines(), 1):
        raw_line = raw_lines[idx - 1] if idx - 1 < len(raw_lines) else clean_line
        findings.extend(_scan_text_for_terms(clean_line, rel, idx, raw_line))
    return findings


def _scan_js_file(path: Path, root: Path) -> List[Finding]:
    rel = _rel_path(path, root)
    findings: List[Finding] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        for match in re.finditer(r'"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'|`((?:\\.|[^`\\])*)`', line):
            literal = next((g for g in match.groups() if g is not None), "")
            findings.extend(_scan_text_for_terms(literal, rel, idx, line))
    return findings


def _scan_http_api_html(path: Path, root: Path) -> List[Finding]:
    rel = _rel_path(path, root)
    raw = path.read_text(encoding="utf-8", errors="replace")
    non_test = _iter_rust_non_test_text(raw)
    raw_lines = raw.splitlines()
    findings: List[Finding] = []

    for match in re.finditer(r'r(#*)"([\s\S]*?)"\1', non_test):
        body = match.group(2)
        if "<!DOCTYPE html" not in body and "<html" not in body.lower():
            continue
        start_line = non_test[: match.start(2)].count("\n") + 1
        cleaned = _strip_block_comments_preserving_lines(body, HTML_COMMENT_RE)
        cleaned = _strip_block_comments_preserving_lines(cleaned, STYLE_SCRIPT_RE)
        for offset, clean_line in enumerate(cleaned.splitlines()):
            line_no = start_line + offset
            raw_line = raw_lines[line_no - 1] if line_no - 1 < len(raw_lines) else clean_line
            findings.extend(_scan_text_for_terms(clean_line, rel, line_no, raw_line))
    return findings


def _scan_rust_string_literals(
    path: Path, root: Path, *, exclude_forbidden_lists: bool = False
) -> List[Finding]:
    rel = _rel_path(path, root)
    raw = path.read_text(encoding="utf-8", errors="replace")
    non_test_lines = list(_iter_rust_non_test_lines(raw))
    excluded = _is_forbidden_definition_line(non_test_lines) if exclude_forbidden_lists else set()
    findings: List[Finding] = []
    for line_no, line in non_test_lines:
        if line_no in excluded:
            continue
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        # Avoid Rust attribute strings and macro definitions (`$name`).
        if stripped.startswith("#["):
            continue
        # Strip trailing line comment outside strings (simple heuristic only skips pure comment lines above).
        for m in RUST_NORMAL_STR_RE.finditer(line):
            findings.extend(_scan_text_for_terms(m.group(1), rel, line_no, line))
    return findings


def scan_backend(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    landing = root / "landing"
    if landing.is_dir():
        for html in sorted(landing.rglob("*.html")):
            findings.extend(_scan_html_file(html, root))
        for js in sorted(landing.rglob("*.js")):
            findings.extend(_scan_js_file(js, root))

    http_api = root / "crates" / "poker-server" / "src" / "http_api.rs"
    if http_api.is_file():
        findings.extend(_scan_http_api_html(http_api, root))

    notifications = root / "crates" / "poker-server" / "src" / "notifications.rs"
    if notifications.is_file():
        findings.extend(_scan_rust_string_literals(notifications, root))

    ledger_src = root / "crates" / "poker-ledger" / "src"
    if ledger_src.is_dir():
        for rs in sorted(ledger_src.rglob("*.rs")):
            exclude = rs.name == "compliance.rs"
            findings.extend(_scan_rust_string_literals(rs, root, exclude_forbidden_lists=exclude))

    auth_compliance = root / "crates" / "poker-auth" / "src" / "compliance.rs"
    if auth_compliance.is_file():
        findings.extend(
            _scan_rust_string_literals(auth_compliance, root, exclude_forbidden_lists=True)
        )

    return findings


def _scan_xml_strings(path: Path, root: Path) -> List[Finding]:
    rel = _rel_path(path, root)
    raw = path.read_text(encoding="utf-8", errors="replace")
    raw_lines = raw.splitlines()
    cleaned = _strip_block_comments_preserving_lines(raw, XML_COMMENT_RE)
    findings: List[Finding] = []
    for idx, clean_line in enumerate(cleaned.splitlines(), 1):
        raw_line = raw_lines[idx - 1] if idx - 1 < len(raw_lines) else clean_line
        if "<string " not in clean_line and "<item" not in clean_line and "</string>" not in clean_line:
            continue
        # Extract text content inside tags.
        inner = re.sub(r"<[^>]+>", " ", clean_line)
        findings.extend(_scan_text_for_terms(inner, rel, idx, raw_line))
    return findings


def _scan_kotlin_ui_file(path: Path, root: Path) -> List[Finding]:
    rel = _rel_path(path, root)
    findings: List[Finding] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        seen_terms: set[str] = set()
        for pat in KOTLIN_UI_PATTERNS:
            for match in pat.finditer(line):
                for finding in _scan_text_for_terms(
                    match.group(1), rel, idx, line, strip_kotlin_interp=True
                ):
                    if finding.term not in seen_terms:
                        seen_terms.add(finding.term)
                        findings.append(finding)
    return findings


def scan_android(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    res_dir = root / "app" / "src" / "main" / "res"
    if res_dir.is_dir():
        for xml in sorted(res_dir.glob("values*/strings.xml")):
            findings.extend(_scan_xml_strings(xml, root))

    kotlin_dir = root / "app" / "src" / "main" / "kotlin"
    if kotlin_dir.is_dir():
        visited: set[Path] = set()
        for kt in sorted(kotlin_dir.rglob("*.kt")):
            rel_parts = kt.relative_to(kotlin_dir).parts
            in_ui = "ui" in rel_parts
            is_notif_name = "notif" in kt.name.lower()
            is_notif_builder = False
            if not in_ui and not is_notif_name:
                text = kt.read_text(encoding="utf-8", errors="replace")
                is_notif_builder = (
                    "NotificationCompat.Builder" in text or "Notification.Builder" in text
                )
            if (in_ui or is_notif_name or is_notif_builder) and kt not in visited:
                visited.add(kt)
                findings.extend(_scan_kotlin_ui_file(kt, root))
    return findings


def _scan_swift_ui_file(path: Path, root: Path) -> List[Finding]:
    rel = _rel_path(path, root)
    findings: List[Finding] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        seen_terms: set[str] = set()
        for pat in SWIFT_UI_PATTERNS:
            for match in pat.finditer(line):
                for finding in _scan_text_for_terms(match.group(1), rel, idx, line):
                    if finding.term not in seen_terms:
                        seen_terms.add(finding.term)
                        findings.append(finding)
    return findings


def _scan_localizable_strings(path: Path, root: Path) -> List[Finding]:
    rel = _rel_path(path, root)
    findings: List[Finding] = []
    in_block_comment = False
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        stripped = line.strip()
        if in_block_comment:
            if "*/" in stripped:
                in_block_comment = False
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped:
                in_block_comment = True
            continue
        if stripped.startswith("//"):
            continue
        match = LOCALIZABLE_LINE_RE.match(line)
        if match:
            findings.extend(_scan_text_for_terms(match.group(1), rel, idx, line))
    return findings


def scan_ios(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    sources_dir = root / "Sources" / "ClubPokerApp"
    if sources_dir.is_dir():
        for swift in sorted(sources_dir.rglob("*.swift")):
            findings.extend(_scan_swift_ui_file(swift, root))

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            if fname == "Localizable.strings":
                findings.extend(_scan_localizable_strings(Path(dirpath) / fname, root))
    return findings


def run_repo_scan(repo: str, root: Path) -> List[Finding]:
    if repo == "backend":
        return scan_backend(root)
    if repo == "android":
        return scan_android(root)
    if repo == "ios":
        return scan_ios(root)
    raise ValueError(f"Unsupported repo: {repo}")


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="compliance-lint-test-") as tmp:
        base = Path(tmp)

        # 1. Backend fixture
        be = base / "backend"
        (be / "landing").mkdir(parents=True)
        (be / "landing" / "index.html").write_text(
            "\n".join(
                [
                    "<html><body>",
                    "<p>Clean club ledger and virtual chips.</p>",
                    "<p>Automated settlement cycle with cash-out.</p>",  # 2 hits: cash-out, settlement
                    "<p>No real money prizes. <!-- compliance-allow: legal disclaimer --></p>",
                    "<p>Brake checks pass; reagent is safe.</p>",  # word-boundary negatives
                    "<p>Fee is ₹100 or $5.</p>",  # 2 hits: ₹, $
                    "</body></html>",
                ]
            ),
            encoding="utf-8",
        )
        (be / "crates" / "poker-server" / "src").mkdir(parents=True)
        (be / "crates" / "poker-server" / "src" / "http_api.rs").write_text(
            "\n".join(
                [
                    "fn page() -> &'static str {",
                    '    r#"<!DOCTYPE html><html><body>',
                    "    <p>Rake free home game</p>",  # hit: rake
                    '    <p>No real-money gambling.</p> <!-- compliance-allow: disclaimer -->',
                    '    </body></html>"#',
                    "}",
                    "#[cfg(test)]",
                    "mod tests {",
                    '    fn bad() -> &\'static str { r#"<!DOCTYPE html><p>payout</p></html>"# }',
                    "}",
                ]
            ),
            encoding="utf-8",
        )
        (be / "crates" / "poker-ledger" / "src").mkdir(parents=True)
        (be / "crates" / "poker-ledger" / "src" / "compliance.rs").write_text(
            "\n".join(
                [
                    'pub const FORBIDDEN_FIAT_WORDS: &[&str] = &["rake", "debt"];',
                    'pub const PERMITTED_LEDGER_TERMS: &[&str] = &["Club Ledger", "owe nothing"];',  # hit: owe
                    "pub fn check(word: &str, forbidden: &str) -> bool {",
                    "    match forbidden {",
                    '        "inr" | "usd" => word == forbidden,',
                    "        _ => false,",
                    "    }",
                    "}",
                ]
            ),
            encoding="utf-8",
        )
        be_findings = scan_backend(be)
        be_terms = sorted((f.line, f.term) for f in be_findings)
        expected_be = sorted(
            [
                (3, "cash-out"),
                (3, "settlement"),
                (6, "₹"),
                (6, "$"),
                (3, "rake"),
                (2, "owe"),
            ]
        )
        assert be_terms == expected_be, f"backend self-test mismatch:\ngot:      {be_terms}\nexpected: {expected_be}"

        # 2. Android fixture
        an = base / "android"
        (an / "app" / "src" / "main" / "res" / "values").mkdir(parents=True)
        (an / "app" / "src" / "main" / "res" / "values" / "strings.xml").write_text(
            "\n".join(
                [
                    "<resources>",
                    '    <string name="ok">Virtual chips only</string>',
                    '    <string name="bad">Request withdrawal via UPI</string>',  # withdrawal, upi
                    '    <string name="ok2">No real money <!-- compliance-allow: disclaimer --></string>',
                    "</resources>",
                ]
            ),
            encoding="utf-8",
        )
        (an / "app" / "src" / "main" / "kotlin" / "com" / "app" / "ui").mkdir(parents=True)
        (an / "app" / "src" / "main" / "kotlin" / "com" / "app" / "ui" / "Screen.kt").write_text(
            "\n".join(
                [
                    'Text("Stack: $stack")',  # Kotlin interpolation must NOT trigger $
                    'Text("Balance: €10")',  # €
                    'Button(label = "Deposit now")',  # deposit
                    'Text("Union hub") // compliance-allow: test',
                ]
            ),
            encoding="utf-8",
        )
        an_findings = scan_android(an)
        an_terms = sorted((f.line, f.term) for f in an_findings)
        expected_an = sorted(
            [
                (3, "withdrawal"),
                (3, "upi"),
                (2, "€"),
                (3, "deposit"),
            ]
        )
        assert an_terms == expected_an, f"android self-test mismatch:\ngot:      {an_terms}\nexpected: {expected_an}"

        # 3. iOS fixture
        ios = base / "ios"
        (ios / "Sources" / "ClubPokerApp").mkdir(parents=True)
        (ios / "Sources" / "ClubPokerApp" / "View.swift").write_text(
            "\n".join(
                [
                    'Text("Chips In")',
                    'Label("Agent desk", systemImage: "person.badge.plus")',  # agent
                    'Button("Pay £5") {}',  # £
                    'Section("Net owed") {}',  # owed
                    'Text("No cashout") // compliance-allow: disclaimer',
                    '// Text("rake comment")',
                ]
            ),
            encoding="utf-8",
        )
        (ios / "Sources" / "ClubPokerApp" / "Localizable.strings").write_text(
            "\n".join(
                [
                    "/* payout comment */",
                    '"ok_key" = "Period Archive";',
                    '"bad_key" = "Players owes chips";',  # owes
                ]
            ),
            encoding="utf-8",
        )
        (ios / "ClubPoker.storekit").write_text('{"displayPrice": "$9.99"}', encoding="utf-8")
        ios_findings = scan_ios(ios)
        ios_terms = sorted((f.line, f.term) for f in ios_findings)
        expected_ios = sorted(
            [
                (2, "agent"),
                (3, "£"),
                (4, "owed"),
                (3, "owes"),
            ]
        )
        assert ios_terms == expected_ios, f"ios self-test mismatch:\ngot:      {ios_terms}\nexpected: {expected_ios}"

    print("lint_compliance_copy self-test: PASS (backend, android, ios fixtures)")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-repo compliance copy linter for Ace Kicker")
    parser.add_argument(
        "--repo",
        choices=("backend", "android", "ios"),
        help="Repository surface to scan",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root path (defaults to poker-backend root)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in linter unit tests and exit",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if not args.repo:
        parser.error("--repo is required unless --self-test is specified")

    root = args.root.resolve()
    if not root.is_dir():
        print(f"error: root directory does not exist: {root}", file=sys.stderr)
        return 2

    findings = run_repo_scan(args.repo, root)
    if findings:
        for finding in findings:
            print(finding.format())
        print(f"Found {len(findings)} compliance copy violation(s) in {args.repo}.", file=sys.stderr)
        return 1

    print(f"compliance copy lint ({args.repo}): PASS (0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
