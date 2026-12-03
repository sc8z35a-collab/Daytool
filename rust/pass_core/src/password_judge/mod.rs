//! Built-in real-time 4-level password judge (fully offline).
//!
//! | Level | Meaning | Registration |
//! |:--|:--|:--|
//! | Red「危険」 (`danger`) | format broken or trivially guessable | blocked |
//! | Orange「ブロック対象」 (`blocked`) | format OK but a weak pattern was found | blocked |
//! | Blue「OK」 (`ok`) | no weak pattern, 10^12+ guesses | allowed |
//! | Green「完全OK」 (`perfect`) | 16+ chars, balanced, 10^16+ guesses | allowed (recommended) |
//!
//! Guess counts come from zxcvbn with the app's banned words, a Japanese romaji list and a
//! weak-password list as extra dictionaries (both lists are plain text files compiled in,
//! replaceable at CI build time). Personal banned words are kept only as salted SHA-256
//! hashes. Input buffers are wiped after each evaluation.

use std::collections::HashSet;

use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{PassError, Result};

pub const MIN_LEN: usize = 12;
pub const MAX_LEN: usize = 24;

const ROMAJI_TXT: &str = include_str!("../../dict/ja_romaji.txt");
const WEAK_TXT: &str = include_str!("../../dict/weak_passwords.txt");

/// App / device words that must never appear (plan §4(d)).
pub const BANNED_WORDS: &[&str] = &[
    "daytool", "bucket", "bpass", "pass", "teppeki", "secua", "poco", "android", "password",
    "admin", "root", "vault", "secret", "xiaomi", "hyperos",
];

pub const SYMBOLS: &[u8] = b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Level {
    #[serde(rename = "danger")]
    DangerRed,
    #[serde(rename = "blocked")]
    BlockedOrange,
    #[serde(rename = "ok")]
    OkBlue,
    #[serde(rename = "perfect")]
    PerfectGreen,
}

impl Level {
    pub fn can_register(self) -> bool {
        matches!(self, Level::OkBlue | Level::PerfectGreen)
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgeResult {
    pub level: Level,
    pub can_register: bool,
    pub log10_guesses: f64,
    pub length: usize,
    pub has_upper: bool,
    pub has_lower: bool,
    pub has_digit: bool,
    pub has_symbol: bool,
    pub unique_ratio: f64,
    pub max_char_ratio: f64,
    /// Why the level is red / orange (empty for blue / green).
    pub reasons_ja: Vec<String>,
    /// What is missing for green (blue only).
    pub hints_ja: Vec<String>,
}

/// Salted hashes of the user's personal banned words.
#[derive(Clone, Default)]
pub struct BlockList {
    pub salt: [u8; 32],
    pub hashes: HashSet<[u8; 32]>,
}

impl Drop for BlockList {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.hashes.clear();
    }
}

impl BlockList {
    pub fn new(salt: [u8; 32]) -> Self {
        BlockList {
            salt,
            hashes: HashSet::new(),
        }
    }

    /// Normalizes (lowercase + l33t decode) and stores only the salted hash of `word`.
    pub fn add_word(&mut self, word: &str) -> Result<()> {
        const MAX_WORD_CHARS: usize = 128;
        const MAX_BLOCK_HASHES: usize = 4096;
        let mut norm = Zeroizing::new(word.trim().to_lowercase());
        let char_len = norm.chars().count();
        if char_len < 3 {
            return Err(PassError::InvalidInput(
                "禁止語は3文字以上にしてください".into(),
            ));
        }
        if char_len > MAX_WORD_CHARS {
            return Err(PassError::InvalidInput(
                "禁止語は128文字以内にしてください".into(),
            ));
        }
        let mut candidates: Vec<[u8; 32]> = Vec::with_capacity(3);
        for variant in leet_variants(&norm) {
            let h = salted_hash(&self.salt, &variant);
            if !candidates.contains(&h) {
                candidates.push(h);
            }
        }
        let h_norm = salted_hash(&self.salt, &norm);
        if !candidates.contains(&h_norm) {
            candidates.push(h_norm);
        }
        let new_count = candidates
            .iter()
            .filter(|h| !self.hashes.contains(*h))
            .count();
        if self.hashes.len().saturating_add(new_count) > MAX_BLOCK_HASHES {
            norm.zeroize();
            return Err(PassError::InvalidInput(
                "禁止語の登録上限に達しています".into(),
            ));
        }
        for h in candidates {
            self.hashes.insert(h);
        }
        norm.zeroize();
        Ok(())
    }

    pub fn hex_hashes(&self) -> Vec<String> {
        let mut v: Vec<String> = self.hashes.iter().map(|h| crate::util::hex(h)).collect();
        v.sort();
        v
    }

    pub fn from_hex(salt_hex: &str, hashes: &[String]) -> Result<Self> {
        const MAX_BLOCK_HASHES: usize = 4096;
        if hashes.len() > MAX_BLOCK_HASHES {
            return Err(PassError::Format("too many block hashes".into()));
        }
        if salt_hex.trim().len() != 64 {
            return Err(PassError::Format("block salt".into()));
        }
        let salt_raw = Zeroizing::new(crate::util::unhex(salt_hex)?);
        if salt_raw.len() != 32 {
            return Err(PassError::Format("block salt".into()));
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_raw);
        let mut list = BlockList::new(salt);
        for h in hashes {
            if h.trim().len() != 64 {
                return Err(PassError::Format("invalid block hash length".into()));
            }
            let raw = crate::util::unhex(h)?;
            if raw.len() != 32 {
                return Err(PassError::Format("invalid block hash length".into()));
            }
            let mut a = [0u8; 32];
            a.copy_from_slice(&raw);
            list.hashes.insert(a);
        }
        Ok(list)
    }

    fn matches_any_substring(&self, normalized_variants: &[Zeroizing<String>]) -> bool {
        if self.hashes.is_empty() {
            return false;
        }
        for v in normalized_variants {
            let chars: Zeroizing<Vec<char>> = Zeroizing::new(v.chars().collect());
            for start in 0..chars.len() {
                for end in (start + 3)..=chars.len() {
                    let sub: Zeroizing<String> = Zeroizing::new(chars[start..end].iter().collect());
                    if self.hashes.contains(&salted_hash(&self.salt, &sub)) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn salted_hash(salt: &[u8; 32], word: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"BPASS26/blockword/v1");
    h.update(salt);
    h.update(word.as_bytes());
    h.finalize().into()
}

fn word_list(txt: &str) -> Vec<&str> {
    txt.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn leet_char(c: char, one_as: char) -> char {
    match c {
        '0' => 'o',
        '1' => one_as,
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '7' | '+' => 't',
        '8' => 'b',
        '9' => 'g',
        '!' => 'i',
        '|' => 'l',
        _ => c,
    }
}

/// Lowercased l33t-decoded variants ('1' read as 'i' and as 'l').
fn leet_variants(lower: &str) -> Vec<Zeroizing<String>> {
    let a = Zeroizing::new(lower.chars().map(|c| leet_char(c, 'i')).collect::<String>());
    let b = Zeroizing::new(lower.chars().map(|c| leet_char(c, 'l')).collect::<String>());
    if *a == *b {
        vec![a]
    } else {
        vec![a, b]
    }
}

fn letters_only(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.chars().filter(|c| c.is_ascii_alphabetic()).collect())
}

fn max_run(chars: &[char]) -> usize {
    let mut best = 0;
    let mut run = 0;
    let mut prev = None;
    for &c in chars {
        if Some(c) == prev {
            run += 1;
        } else {
            run = 1;
            prev = Some(c);
        }
        best = best.max(run);
    }
    best
}

/// Longest run of consecutive alphabet / digit steps of +1 or -1 (case-insensitive).
fn longest_sequence(chars: &[char]) -> usize {
    let key = |c: char| -> Option<(u8, i32)> {
        if c.is_ascii_digit() {
            Some((0, c as i32))
        } else if c.is_ascii_alphabetic() {
            Some((1, c.to_ascii_lowercase() as i32))
        } else {
            None
        }
    };
    let mut best = 1usize.min(chars.len());
    let mut i = 0;
    while i + 1 < chars.len() {
        let (Some((ca, va)), Some((cb, vb))) = (key(chars[i]), key(chars[i + 1])) else {
            i += 1;
            continue;
        };
        let step = vb - va;
        if ca != cb || (step != 1 && step != -1) {
            i += 1;
            continue;
        }
        let mut len = 2;
        let mut j = i + 1;
        while j + 1 < chars.len() {
            match (key(chars[j]), key(chars[j + 1])) {
                (Some((c1, v1)), Some((c2, v2))) if c1 == ca && c2 == ca && v2 - v1 == step => {
                    len += 1;
                    j += 1;
                }
                _ => break,
            }
        }
        best = best.max(len);
        i = j;
    }
    best
}

const KB_ROWS: [&str; 4] = [
    "1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
];
const KB_ROWS_SHIFT: [&str; 4] = [
    "!@#$%^&*()_+",
    "QWERTYUIOP{}|",
    "ASDFGHJKL:\"",
    "ZXCVBNM<>?",
];

fn kb_pos(c: char) -> Option<(i32, i32)> {
    for (r, (row, srow)) in KB_ROWS.iter().zip(KB_ROWS_SHIFT.iter()).enumerate() {
        if let Some(col) = row.find(c).or_else(|| srow.find(c)) {
            return Some((r as i32, col as i32));
        }
    }
    None
}

/// Longest keyboard walk: each step moves to the neighbouring key in the same row or the
/// key straight above / below (qwer, asdf, poiu, 1qaz, !QAZ ...).
fn longest_keyboard_walk(chars: &[char]) -> usize {
    let mut best = if chars.is_empty() { 0 } else { 1 };
    let mut run = 1;
    for w in chars.windows(2) {
        let adjacent = match (kb_pos(w[0]), kb_pos(w[1])) {
            (Some((r1, c1)), Some((r2, c2))) => {
                (r1 == r2 && (c1 - c2).abs() == 1) || ((r1 - r2).abs() == 1 && c1 == c2)
            }
            _ => false,
        };
        if adjacent {
            run += 1;
            best = best.max(run);
        } else {
            run = 1;
        }
    }
    best
}

/// A substring of 3+ chars that appears again later without overlap ("abcabc", "Xy7..Xy7").
fn has_repeated_substring(chars: &[char]) -> bool {
    let n = chars.len();
    for len in (3..=n / 2).rev() {
        for i in 0..=(n - 2 * len) {
            for j in (i + len)..=(n - len) {
                if chars[i..i + len] == chars[j..j + len] {
                    return true;
                }
            }
        }
    }
    false
}

fn plausible_md(m: u32, d: u32) -> bool {
    (1..=12).contains(&m) && (1..=31).contains(&d)
}

/// Years 1900-2099 or full dates (YYYYMMDD, YYMMDD, MMDDYYYY, DDMMYYYY, separated forms).
fn has_date_like(s: &str) -> bool {
    let bytes = s.as_bytes();
    // Digit runs
    let mut runs: Vec<&str> = Vec::new();
    let mut start = None;
    for (i, b) in bytes.iter().enumerate() {
        if b.is_ascii_digit() {
            start.get_or_insert(i);
        } else if let Some(st) = start.take() {
            runs.push(&s[st..i]);
        }
    }
    if let Some(st) = start {
        runs.push(&s[st..]);
    }
    for run in &runs {
        let r = run.as_bytes();
        for w in r.windows(4) {
            let year: u32 = std::str::from_utf8(w).unwrap().parse().unwrap_or(0);
            if (1900..=2099).contains(&year) {
                return true;
            }
        }
        let num = |a: usize, b: usize| -> u32 { run[a..b].parse().unwrap_or(0) };
        if r.len() == 6
            && (plausible_md(num(2, 4), num(4, 6)) || plausible_md(num(0, 2), num(2, 4)))
        {
            return true;
        }
        if r.len() == 8
            && (plausible_md(num(4, 6), num(6, 8))
                || plausible_md(num(0, 2), num(2, 4))
                || plausible_md(num(2, 4), num(0, 2)))
        {
            return true;
        }
    }
    // Separated dates like 12/31/99, 2024-01-05, 1.2.2003
    let parts: Vec<&str> = s
        .split(|c: char| !c.is_ascii_digit() && c != '/' && c != '-' && c != '.' && c != '_')
        .collect();
    for p in parts {
        let nums: Vec<&str> = p
            .split(['/', '-', '.', '_'])
            .filter(|x| !x.is_empty())
            .collect();
        if nums.len() >= 3
            && nums
                .iter()
                .all(|x| x.len() <= 4 && x.chars().all(|c| c.is_ascii_digit()))
        {
            let v: Vec<u32> = nums.iter().map(|x| x.parse().unwrap_or(0)).collect();
            for w in v.windows(2) {
                if plausible_md(w[0], w[1]) || plausible_md(w[1], w[0]) {
                    return true;
                }
            }
        }
    }
    false
}

struct Dictionaries {
    romaji: Vec<&'static str>,
    weak: Vec<&'static str>,
}

fn dictionaries() -> &'static Dictionaries {
    static DICTS: std::sync::OnceLock<Dictionaries> = std::sync::OnceLock::new();
    DICTS.get_or_init(|| Dictionaries {
        romaji: word_list(ROMAJI_TXT),
        weak: word_list(WEAK_TXT),
    })
}

/// Evaluates a candidate master password / backup passphrase. `password` is wiped by the
/// caller; every copy made here is wiped before returning.
pub fn evaluate(password: &[u8], block: Option<&BlockList>) -> JudgeResult {
    const MAX_ANALYZE_CHARS: usize = 128;
    const MAX_ANALYZE_BYTES: usize = MAX_ANALYZE_CHARS * 4;
    if password.len() > MAX_ANALYZE_BYTES {
        return JudgeResult {
            level: Level::DangerRed,
            can_register: false,
            log10_guesses: 0.0,
            length: password.len(),
            has_upper: false,
            has_lower: false,
            has_digit: false,
            has_symbol: false,
            unique_ratio: 0.0,
            max_char_ratio: 0.0,
            reasons_ja: vec![format!(
                "{MIN_LEN}〜{MAX_LEN}文字にしてください（入力が長すぎます）"
            )],
            hints_ja: Vec::new(),
        };
    }

    let mut red: Vec<String> = Vec::new();
    let mut orange: Vec<String> = Vec::new();

    let text = match std::str::from_utf8(password) {
        Ok(t) => Zeroizing::new(t.to_string()),
        Err(_) => Zeroizing::new(String::from_utf8_lossy(password).into_owned()),
    };
    let chars: Zeroizing<Vec<char>> = Zeroizing::new(text.chars().collect());
    let length = chars.len();
    let printable = chars.iter().all(|&c| ('\u{21}'..='\u{7e}').contains(&c));
    let has_upper = chars.iter().any(|c| c.is_ascii_uppercase());
    let has_lower = chars.iter().any(|c| c.is_ascii_lowercase());
    let has_digit = chars.iter().any(|c| c.is_ascii_digit());
    let has_symbol = chars
        .iter()
        .any(|&c| c.is_ascii() && SYMBOLS.contains(&(c as u8)));

    let mut ascii_counts = Zeroizing::new([0u16; 128]);
    let mut non_ascii_counts: Zeroizing<Vec<(u32, u16)>> = Zeroizing::new(Vec::new());
    for &c in chars.iter() {
        let code = c as u32;
        if code < 128 {
            ascii_counts[code as usize] = ascii_counts[code as usize].saturating_add(1);
        } else if let Some(entry) = non_ascii_counts.iter_mut().find(|(k, _)| *k == code) {
            entry.1 = entry.1.saturating_add(1);
        } else {
            non_ascii_counts.push((code, 1));
        }
    }
    let unique_count = ascii_counts.iter().filter(|&&n| n > 0).count() + non_ascii_counts.len();
    let max_count = ascii_counts
        .iter()
        .copied()
        .chain(non_ascii_counts.iter().map(|&(_, n)| n))
        .max()
        .unwrap_or(0) as usize;
    let unique_ratio = if length == 0 {
        0.0
    } else {
        unique_count as f64 / length as f64
    };
    let max_char_ratio = if length == 0 {
        0.0
    } else {
        max_count as f64 / length as f64
    };

    if !(MIN_LEN..=MAX_LEN).contains(&length) {
        red.push(format!(
            "{MIN_LEN}〜{MAX_LEN}文字にしてください（現在 {length} 文字）"
        ));
    }
    if !printable {
        red.push(
            "使えるのは半角の英大文字・英小文字・数字・記号だけです（スペース・全角は不可）".into(),
        );
    }
    let mut missing = Vec::new();
    if !has_upper {
        missing.push("英大文字");
    }
    if !has_lower {
        missing.push("英小文字");
    }
    if !has_digit {
        missing.push("数字");
    }
    if !has_symbol {
        missing.push("記号");
    }
    if !missing.is_empty() {
        red.push(format!(
            "4種類の文字をすべて混ぜてください（不足: {}）",
            missing.join("・")
        ));
    }

    let run = max_run(&chars);
    if run >= 4 {
        red.push(format!("同じ文字が{run}回連続しています"));
    } else if run == 3 {
        orange.push("同じ文字が3回連続しています".into());
    }
    if max_char_ratio > 0.35 {
        red.push("1つの文字が全体の35%を超えています".into());
    } else if max_char_ratio > 0.25 {
        orange.push("1つの文字が全体の25%を超えています".into());
    }

    let mut log10_guesses = 0.0;
    // Skip expensive dictionary / zxcvbn / quadratic scans on vastly overlong (>128 char) inputs
    // that are already rejected as DangerRed above.
    if length > 0 && length <= MAX_ANALYZE_CHARS {
        let lower = Zeroizing::new(text.to_lowercase());
        let mut variants: Vec<Zeroizing<String>> = leet_variants(&lower);
        variants.push(Zeroizing::new(lower.to_string()));
        let letter_variants: Vec<Zeroizing<String>> =
            variants.iter().map(|v| letters_only(v)).collect();
        let dicts = dictionaries();

        if let Some(w) = BANNED_WORDS.iter().find(|w| {
            variants
                .iter()
                .chain(letter_variants.iter())
                .any(|v| v.contains(**w))
        }) {
            red.push(format!("推測されやすい語（{w} など）が含まれています"));
        }
        if let Some(w) = dicts
            .weak
            .iter()
            .find(|w| w.len() >= 5 && letter_variants.iter().any(|v| v.contains(**w)))
        {
            red.push(format!(
                "よく使われる弱いパスワードの語（{w} など）が含まれています"
            ));
        }
        if let Some(list) = block {
            if list.matches_any_substring(&variants) || list.matches_any_substring(&letter_variants)
            {
                red.push("登録した個人禁止語が含まれています".into());
            }
        }

        let mut user_inputs: Vec<&str> = BANNED_WORDS.to_vec();
        user_inputs.extend(dicts.romaji.iter().copied());
        user_inputs.extend(dicts.weak.iter().copied());
        let entropy = zxcvbn::zxcvbn(&text, &user_inputs);
        let l33t_hit = entropy.sequence().iter().any(|m| match &m.pattern {
            zxcvbn::matching::patterns::MatchPattern::Dictionary(d) => {
                d.l33t && m.token.chars().count() >= 4
            }
            _ => false,
        });
        log10_guesses = entropy.guesses_log10();

        if log10_guesses < 8.0 {
            red.push(format!(
                "推測に必要な回数が少なすぎます（約10^{log10_guesses:.1}回）"
            ));
        } else if log10_guesses < 12.0 {
            orange.push(format!(
                "推測されにくさが足りません（約10^{log10_guesses:.1}回、10^12回以上が必要）"
            ));
        }

        if longest_sequence(&chars) >= 4 {
            orange.push("連続した並び（abcd・1234 など）が含まれています".into());
        }
        if longest_keyboard_walk(&chars) >= 4 {
            orange.push("キーボードの並び（qwer・asdf・1qaz など）が含まれています".into());
        }
        if has_repeated_substring(&chars) {
            orange.push("同じ並びが繰り返されています（abcabc など）".into());
        }
        if has_date_like(&text) {
            orange.push("日付・西暦らしき数字が含まれています".into());
        }
        if l33t_hit {
            orange.push("記号・数字に置き換えた単語（p@ss など）が含まれています".into());
        }
        if let Some(w) = dicts
            .romaji
            .iter()
            .find(|w| w.len() >= 5 && letter_variants.iter().any(|v| v.contains(**w)))
        {
            orange.push(format!(
                "よく使われるローマ字の語（{w} など）が含まれています"
            ));
        }
    }

    if unique_ratio < 0.60 {
        orange.push(format!(
            "使っている文字の種類が少なすぎます（ユニーク率 {:.0}%）",
            unique_ratio * 100.0
        ));
    } else if unique_ratio < 0.65 {
        orange.push(format!(
            "ユニーク率を65%以上にしてください（現在 {:.0}%）",
            unique_ratio * 100.0
        ));
    }

    let mut hints = Vec::new();
    let level = if !red.is_empty() {
        Level::DangerRed
    } else if !orange.is_empty() {
        Level::BlockedOrange
    } else {
        let class_counts = [
            chars.iter().filter(|c| c.is_ascii_uppercase()).count(),
            chars.iter().filter(|c| c.is_ascii_lowercase()).count(),
            chars.iter().filter(|c| c.is_ascii_digit()).count(),
            chars
                .iter()
                .filter(|&&c| c.is_ascii() && SYMBOLS.contains(&(c as u8)))
                .count(),
        ];
        let balanced =
            class_counts.iter().all(|&n| n >= 2) && class_counts.iter().all(|&n| n * 2 <= length);
        if length < 16 {
            hints.push("16文字以上にすると緑（完全OK）になります".into());
        }
        if unique_ratio < 0.75 {
            hints.push("ユニーク率を75%以上にしてください".into());
        }
        if max_count > 2 {
            hints.push("同じ文字は2回までにしてください".into());
        }
        if !balanced {
            hints.push("4種類の文字をそれぞれ2文字以上、偏りなく混ぜてください".into());
        }
        if log10_guesses < 16.0 {
            hints.push(format!(
                "推測回数を10^16以上にしてください（現在 約10^{log10_guesses:.1}）"
            ));
        }
        if hints.is_empty() {
            Level::PerfectGreen
        } else {
            Level::OkBlue
        }
    };

    let mut reasons = red;
    reasons.extend(orange);
    JudgeResult {
        level,
        can_register: level.can_register(),
        log10_guesses: (log10_guesses * 100.0).round() / 100.0,
        length,
        has_upper,
        has_lower,
        has_digit,
        has_symbol,
        unique_ratio: (unique_ratio * 1000.0).round() / 1000.0,
        max_char_ratio: (max_char_ratio * 1000.0).round() / 1000.0,
        reasons_ja: reasons,
        hints_ja: if level == Level::OkBlue {
            hints
        } else {
            Vec::new()
        },
    }
}

fn uniform(n: u32) -> Result<u32> {
    if n == 0 {
        return Err(PassError::Crypto("uniform zero"));
    }
    // Rejection sampling: no modulo bias.
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let v = getrandom::u32().map_err(|_| PassError::Crypto("rng"))?;
        if v < zone {
            return Ok(v % n);
        }
    }
}

/// CSPRNG generator for a green「完全OK」password of `len` (16-24, default 20) characters.
pub fn generate_green(len: usize, block: Option<&BlockList>) -> Result<Zeroizing<String>> {
    let len = len.clamp(16, MAX_LEN);
    let classes: [&[u8]; 4] = [
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        b"abcdefghijklmnopqrstuvwxyz",
        b"0123456789",
        SYMBOLS,
    ];
    for _ in 0..500 {
        let per_class = len / 5; // 20 chars: 4 of each class guaranteed, the rest random
        let mut picks: Zeroizing<Vec<usize>> = Zeroizing::new(Vec::with_capacity(len));
        for (ci, _) in classes.iter().enumerate() {
            for _ in 0..per_class.max(2) {
                picks.push(ci);
            }
        }
        while picks.len() < len {
            picks.push(uniform(4)? as usize);
        }
        // Fisher-Yates shuffle of the class order.
        for i in (1..picks.len()).rev() {
            let j = uniform(i as u32 + 1)? as usize;
            picks.swap(i, j);
        }
        let mut out = Zeroizing::new(String::with_capacity(len));
        let mut counts = Zeroizing::new([0u8; 128]);
        for &ci in picks.iter() {
            let set = classes[ci];
            loop {
                let c = set[uniform(set.len() as u32)? as usize];
                if counts[c as usize] < 2 {
                    counts[c as usize] += 1;
                    out.push(c as char);
                    break;
                }
            }
        }
        if evaluate(out.as_bytes(), block).level == Level::PerfectGreen {
            return Ok(out);
        }
    }
    Err(PassError::Crypto("password generator did not converge"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lvl(p: &str) -> Level {
        evaluate(p.as_bytes(), None).level
    }

    #[test]
    fn red_format_rules() {
        assert_eq!(lvl("Ab1!xyz"), Level::DangerRed); // too short
        assert_eq!(lvl("Ab1!Xq9#Lm2$Wv7&Kp4*Zr8^Tj"), Level::DangerRed); // 26 > 24
        assert_eq!(lvl("Ab1 Xq9#Lm2$Wv7"), Level::DangerRed); // space
        assert_eq!(lvl("Ab1!Xq9#Lm2$Wvあ"), Level::DangerRed); // non-ASCII
        assert_eq!(lvl("abc1!xq9#lm2$wv7"), Level::DangerRed); // no upper
        assert_eq!(lvl("ABC1!XQ9#LM2$WV7"), Level::DangerRed); // no lower
        assert_eq!(lvl("Abcd!Xqz#Lmk$Wvt"), Level::DangerRed); // no digit
        assert_eq!(lvl("Abc1Xq9Lm2Wv7Kp4"), Level::DangerRed); // no symbol
    }

    #[test]
    fn red_banned_weak_and_monotone() {
        assert_eq!(lvl("MyDaytool#2Kx9qZ"), Level::DangerRed); // app word
        assert_eq!(lvl("P@ssw0rd!Kx9qZ7v"), Level::DangerRed); // l33t "password"
        assert_eq!(lvl("Qz7!aaaaK9#mLp2X"), Level::DangerRed); // 4 in a row
        assert_eq!(lvl("Xa1!aXa2!aXa3!aX"), Level::DangerRed); // 'a' > 35%... and repeats
        assert_eq!(lvl("Monkey!Dragon123"), Level::DangerRed); // weak words
    }

    #[test]
    fn red_personal_block_words_by_hash() {
        let mut list = BlockList::new([1u8; 32]);
        list.add_word("Taro").unwrap();
        assert!(list.add_word("ab").is_err());
        assert!(!list.hashes.is_empty());
        let good = "Kx9#vQ2!mTz7@Lp4";
        assert_ne!(
            evaluate(good.as_bytes(), Some(&list)).level,
            Level::DangerRed
        );
        let r = evaluate(b"Kx9#T4r0!mQz7@Lp", Some(&list)); // "t4r0" → "taro"
        assert_eq!(r.level, Level::DangerRed);
        assert!(r.reasons_ja.iter().any(|s| s.contains("個人禁止語")));
        // Only hashes are kept.
        assert!(!list.hex_hashes().iter().any(|h| h.contains("taro")));
    }

    #[test]
    fn orange_pattern_rules() {
        assert_eq!(longest_sequence(&"xAbcdX".chars().collect::<Vec<_>>()), 4);
        assert_eq!(longest_sequence(&"x9876x".chars().collect::<Vec<_>>()), 4);
        assert_eq!(
            longest_keyboard_walk(&"zQwerz".chars().collect::<Vec<_>>()),
            4
        );
        assert_eq!(
            longest_keyboard_walk(&"1qaz".chars().collect::<Vec<_>>()),
            4
        );
        assert!(has_repeated_substring(
            &"Xy7#Xy7#".chars().collect::<Vec<_>>()
        ));
        assert!(has_date_like("Ab#19870412"));
        assert!(has_date_like("k2024x"));
        assert!(has_date_like("x12/31/99y"));
        assert!(!has_date_like("Kx9#vQ2!mTz7@Lp4"));

        let cases = [
            "Kx9#Abcd!mTz7@Lp", // sequence
            "Kx9#Qwer!mTz7@Lp", // keyboard walk
            "Kx9#vQQQ!mTz7@Lp", // triple repeat
            "Kx9#vQ2!Kx9#vQ2!", // repeated block
            "Kx9#vQ2!2024Tz@L", // year
            "Sakura#Kx9vQ2!Tz", // romaji word
        ];
        for c in cases {
            let r = evaluate(c.as_bytes(), None);
            assert!(r.level <= Level::BlockedOrange, "{c}: {:?}", r);
            assert!(!r.can_register, "{c}");
        }
    }

    #[test]
    fn blue_and_green() {
        let blue = evaluate(b"Kx9#vQ2!mTz7@Lp", None); // 15 chars
        assert_eq!(blue.level, Level::OkBlue, "{blue:?}");
        assert!(blue.can_register);
        assert!(!blue.hints_ja.is_empty());

        let green = evaluate(b"Kx9#vQ2!mTz7@Lp4Rw%", None); // 19 chars
        assert_eq!(green.level, Level::PerfectGreen, "{green:?}");
        assert!(green.reasons_ja.is_empty());
        assert!(green.log10_guesses >= 16.0);
    }

    #[test]
    fn generator_always_green_and_unique() {
        for len in [16usize, 20, 24] {
            let a = generate_green(len, None).unwrap();
            let b = generate_green(len, None).unwrap();
            assert_eq!(a.chars().count(), len);
            assert_ne!(*a, *b);
            assert_eq!(evaluate(a.as_bytes(), None).level, Level::PerfectGreen);
        }
    }

    #[test]
    fn dictionaries_load() {
        let d = dictionaries();
        assert!(d.romaji.contains(&"sakura"));
        assert!(d.weak.contains(&"password"));
        assert!(!d.romaji.iter().any(|w| w.starts_with('#')));
    }
}
