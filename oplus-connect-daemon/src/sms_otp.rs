//! SMS verification code (OTP) extraction engine.
//!
//! Keyword list and bidirectional proximity heuristics are adapted from the
//! open-source `pppscn/SmsForwarder` Wiki (Li Yuebai's CN/EN OTP rules) and
//! `tianma8023/XposedSmsCode` / `jd1378/otphelper` extraction pipelines.

use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmsMessage {
    pub id: u64,
    pub date_ms: u64,
    pub address: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpMatch {
    pub code: String,
    pub sender: String,
    pub snippet: String,
    pub rule_source: &'static str,
}

#[derive(Debug, Default, Deserialize)]
struct CustomOtpRules {
    #[serde(default)]
    extra_keywords: Vec<String>,
    #[serde(default)]
    ignore_keywords: Vec<String>,
}

/// Chinese OTP keywords from `pppscn/SmsForwarder` Wiki & `XposedSmsCode`.
const CN_OTP_KEYWORDS: &[&str] = &[
    "验证码",
    "授权码",
    "校验码",
    "检验码",
    "确认码",
    "激活码",
    "动态码",
    "安全码",
    "验证代码",
    "校验代码",
    "检验代码",
    "激活代码",
    "确认代码",
    "动态代码",
    "安全代码",
    "登入码",
    "认证码",
    "识别码",
    "短信口令",
    "动态密码",
    "交易码",
    "上网密码",
    "动态口令",
    "随机码",
    "一次性密码",
    "驗證碼",
    "授權碼",
    "校驗碼",
    "檢驗碼",
    "確認碼",
    "激活碼",
    "動態碼",
    "驗證代碼",
    "校驗代碼",
    "檢驗代碼",
    "確認代碼",
    "激活代碼",
    "動態代碼",
    "登入碼",
    "認證碼",
    "識別碼",
];

/// English OTP keywords (matched case-insensitively on ASCII word boundaries).
const EN_OTP_KEYWORDS: &[&str] = &[
    "verification code",
    "security code",
    "login code",
    "sign-in code",
    "auth code",
    "one-time password",
    "one-time code",
    "passcode",
    "verification",
    "otp",
    "code",
    "pin",
];

/// Suffixes immediately after a number that indicate a non-OTP value (currency, time, data, etc.).
const NON_OTP_SUFFIXES: &[&str] = &[
    "元", "块", "角", "分", "小时", "分钟", "秒", "天", "日", "月", "年", "gb", "mb", "kb",
    "%", "折", "积分", "点", "号", "次", "条", "位",
];

/// Prefixes immediately before a number that indicate a non-OTP value (phone, order, card tail, money).
const NON_OTP_PREFIXES: &[&str] = &[
    "￥", "¥", "$", "尾号", "单号", "订单", "运单", "热线", "客服", "电话", "致电", "拨打",
    "满", "减", "约", "共", "第", "余额", "消费", "支出", "转入", "转出", "扣款", "还款",
    "话费", "流量",
];

fn custom_rules_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(|d| PathBuf::from(d).join("OPlusConnect").join("otp-rules.json"))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn load_custom_rules() -> CustomOtpRules {
    let Some(path) = custom_rules_path() else {
        return CustomOtpRules::default();
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return CustomOtpRules::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

/// Extracts `【Brand】` or `[Brand]` signature from an SMS body.
pub fn extract_sender_signature(body: &str, fallback_address: &str) -> String {
    for (open, close) in [('【', '】'), ('[', ']')] {
        let mut search = body;
        while let Some(start) = search.find(open) {
            let after_open = &search[start + open.len_utf8()..];
            let Some(end) = after_open.find(close) else {
                break;
            };
            let cand = after_open[..end].trim();
            let char_len = cand.chars().count();
            if (1..=24).contains(&char_len) && !cand.chars().all(|c| c.is_ascii_digit()) {
                return cand.to_string();
            }
            search = &after_open[end + close.len_utf8()..];
        }
    }
    let addr = fallback_address.trim();
    if addr.is_empty() {
        "短信".to_string()
    } else {
        addr.to_string()
    }
}

fn is_ascii_word_boundary(s: &str, idx: usize) -> bool {
    if idx == 0 || idx >= s.len() {
        return true;
    }
    let prev = s[..idx].chars().next_back();
    let next = s[idx..].chars().next();
    let is_word = |c: Option<char>| matches!(c, Some(ch) if ch.is_ascii_alphanumeric());
    !(is_word(prev) && is_word(next))
}

/// Finds all byte ranges `(start, end)` of valid OTP keyword hits.
fn find_keyword_spans(body: &str, extra_keywords: &[String]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut push_if_valid = |start: usize, end: usize| {
        // SmsForwarder rule: `(?<!回复)(验证码|...)`
        let prefix = body[..start].trim_end();
        if prefix.ends_with("回复") {
            return;
        }
        spans.push((start, end));
    };

    for kw in CN_OTP_KEYWORDS
        .iter()
        .copied()
        .chain(extra_keywords.iter().map(String::as_str))
    {
        if kw.is_empty() {
            continue;
        }
        let mut offset = 0;
        while let Some(pos) = body[offset..].find(kw) {
            let start = offset + pos;
            let end = start + kw.len();
            push_if_valid(start, end);
            offset = end;
        }
    }

    let lower = body.to_ascii_lowercase();
    for kw in EN_OTP_KEYWORDS {
        let mut offset = 0;
        while let Some(pos) = lower[offset..].find(kw) {
            let start = offset + pos;
            let end = start + kw.len();
            if is_ascii_word_boundary(&lower, start) && is_ascii_word_boundary(&lower, end) {
                push_if_valid(start, end);
            }
            offset = end;
        }
    }

    spans.sort_unstable();
    spans.dedup();
    spans
}

#[derive(Debug)]
struct Candidate {
    code: String,
    start: usize,
    end: usize,
    is_numeric: bool,
    had_google_prefix: bool,
}

fn is_inside_url_or_email(body: &str, start: usize, end: usize) -> bool {
    let before = &body[..start];
    let after = &body[end..];
    // Find current whitespace-delimited token around [start..end].
    let tok_start = before
        .rfind(|c: char| c.is_whitespace() || matches!(c, '，' | '。' | '；' | '：' | '(' | ')' | '（' | '）'))
        .map(|i| i + before[i..].chars().next().map_or(1, char::len_utf8))
        .unwrap_or(0);
    let tok_end = after
        .find(|c: char| c.is_whitespace() || matches!(c, '，' | '。' | '；' | '：' | '(' | ')' | '（' | '）'))
        .map(|i| end + i)
        .unwrap_or(body.len());
    let tok = body[tok_start..tok_end].to_ascii_lowercase();
    tok.contains("http://")
        || tok.contains("https://")
        || tok.contains("www.")
        || tok.contains(".com/")
        || tok.contains(".cn/")
        || tok.contains('@')
}

fn looks_like_date_or_time(body: &str, start: usize, end: usize) -> bool {
    let before = &body[..start];
    let after = &body[end..];
    let prev = before.chars().next_back();
    let next = after.chars().next();
    if matches!(prev, Some(':' | '/' | '.' | '-')) && before.len() >= 2 {
        let prev2 = before[..before.len() - prev.unwrap().len_utf8()].chars().next_back();
        if matches!(prev2, Some(c) if c.is_ascii_digit()) {
            return true;
        }
    }
    if matches!(next, Some(':' | '/' | '.')) {
        let next2 = after[next.unwrap().len_utf8()..].chars().next();
        if matches!(next2, Some(c) if c.is_ascii_digit()) {
            return true;
        }
    }
    // 4-digit year followed by `-MM` or `年`
    let slice = &body[start..end];
    if slice.len() == 4
        && (slice.starts_with("202") || slice.starts_with("203") || slice.starts_with("199"))
        && (after.starts_with('-') || after.starts_with('/') || after.starts_with('年'))
    {
        return true;
    }
    false
}

fn has_non_otp_context(body: &str, start: usize, end: usize) -> bool {
    if is_inside_url_or_email(body, start, end) || looks_like_date_or_time(body, start, end) {
        return true;
    }
    let before = body[..start].trim_end();
    let after = body[end..].trim_start();
    let after_lower = after.to_ascii_lowercase();

    for suf in NON_OTP_SUFFIXES {
        if after_lower.starts_with(suf) {
            return true;
        }
    }
    for pre in NON_OTP_PREFIXES {
        if before.ends_with(pre) {
            return true;
        }
    }
    false
}

fn collect_candidates(body: &str) -> Vec<Candidate> {
    let mut out = Vec::new();
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        // 1) Google prefix `G-123456`
        if i + 6 <= len
            && (bytes[i] == b'G' || bytes[i] == b'g')
            && bytes[i + 1] == b'-'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut j = i + 2;
            while j < len && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let dlen = j - (i + 2);
            if (4..=8).contains(&dlen) && (j == len || !bytes[j].is_ascii_alphanumeric()) {
                out.push(Candidate {
                    code: body[i + 2..j].to_string(),
                    start: i,
                    end: j,
                    is_numeric: true,
                    had_google_prefix: true,
                });
                i = j;
                continue;
            }
        }

        // 2) Grouped 6-digit `123 456` or `123-456`
        if i + 7 <= len
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && bytes[i..i + 3].iter().all(u8::is_ascii_digit)
            && (bytes[i + 3] == b' ' || bytes[i + 3] == b'-')
            && bytes[i + 4..i + 7].iter().all(u8::is_ascii_digit)
            && (i + 7 == len || !bytes[i + 7].is_ascii_alphanumeric())
            && !(i + 7 < len && bytes[i + 7] == b'-')
        {
            let start = i;
            let end = i + 7;
            if !has_non_otp_context(body, start, end) {
                let code = format!("{}{}", &body[i..i + 3], &body[i + 4..i + 7]);
                out.push(Candidate {
                    code,
                    start,
                    end,
                    is_numeric: true,
                    had_google_prefix: false,
                });
                i = end;
                continue;
            }
        }

        // 3) Contiguous ASCII alphanumeric token
        if bytes[i].is_ascii_alphanumeric() {
            let start = i;
            while i < len && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let end = i;
            let tok = &body[start..end];
            let all_digits = tok.bytes().all(|b| b.is_ascii_digit());
            let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
            let has_alpha = tok.bytes().any(|b| b.is_ascii_alphabetic());

            let valid = if all_digits {
                (4..=8).contains(&tok.len())
            } else {
                // SmsForwarder rule: 5-6 char mixed alphanumeric (must contain at least 1 digit + 1 letter)
                (5..=6).contains(&tok.len()) && has_digit && has_alpha
            };

            if valid && !has_non_otp_context(body, start, end) {
                out.push(Candidate {
                    code: tok.to_string(),
                    start,
                    end,
                    is_numeric: all_digits,
                    had_google_prefix: false,
                });
            }
            continue;
        }

        // Advance by one UTF-8 char
        let ch_len = body[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }

    out
}

fn char_distance(body: &str, a: usize, b: usize) -> usize {
    if a <= b {
        body[a..b].chars().count()
    } else {
        body[b..a].chars().count()
    }
}

fn compact_snippet(body: &str, max_chars: usize) -> String {
    let one_line: String = body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut chars = one_line.chars();
    let clipped: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{clipped}...")
    } else {
        clipped
    }
}

/// Extracts an OTP verification code from an SMS message if present.
pub fn extract_otp(msg: &SmsMessage) -> Option<OtpMatch> {
    let custom = load_custom_rules();
    extract_otp_with_rules(msg, &custom)
}

fn extract_otp_with_rules(msg: &SmsMessage, custom: &CustomOtpRules) -> Option<OtpMatch> {
    let body = msg.body.trim();
    if body.is_empty() {
        return None;
    }
    for ig in &custom.ignore_keywords {
        if !ig.is_empty() && body.contains(ig.as_str()) {
            return None;
        }
    }

    let kw_spans = find_keyword_spans(body, &custom.extra_keywords);
    if kw_spans.is_empty() {
        return None;
    }

    let candidates = collect_candidates(body);
    if candidates.is_empty() {
        return None;
    }

    // Score each candidate against the closest OTP keyword.
    // Lower score = higher confidence.
    let mut best: Option<(i32, &'static str, &Candidate)> = None;
    for cand in &candidates {
        for &(kw_start, kw_end) in &kw_spans {
            let (base, dist, rule) = if cand.start >= kw_end {
                let d = char_distance(body, kw_end, cand.start);
                (0i32, d, "smsforwarder_kw+after")
            } else if cand.end <= kw_start {
                let d = char_distance(body, cand.end, kw_start);
                (12i32, d, "smsforwarder_kw+before")
            } else {
                continue;
            };
            // Ignore candidates very far from any OTP keyword unless Google G- prefix.
            if !cand.had_google_prefix && dist > 64 {
                continue;
            }
            let mut score = base + (dist as i32);
            if cand.had_google_prefix {
                score -= 20;
            }
            if cand.is_numeric {
                score -= 6;
            }
            if cand.code.len() == 6 {
                score -= 4;
            } else if cand.code.len() == 4 {
                score -= 2;
            }
            if best.is_none_or(|(b_score, _, _)| score < b_score) {
                best = Some((score, rule, cand));
            }
        }
    }

    let (_, rule_source, chosen) = best?;
    let sender = extract_sender_signature(body, &msg.address);
    Some(OtpMatch {
        code: chosen.code.clone(),
        sender,
        snippet: compact_snippet(body, 64),
        rule_source,
    })
}

/// Parses `adb shell content query --uri content://sms/inbox --projection _id:date:address:body`
/// output into `SmsMessage` entries, preserving multi-line SMS bodies.
pub fn parse_content_query_rows(output: &str) -> Vec<SmsMessage> {
    let mut records: Vec<String> = Vec::new();
    for line in output.lines() {
        if line.starts_with("Row: ") {
            records.push(line.to_string());
        } else if let Some(last) = records.last_mut() {
            last.push('\n');
            last.push_str(line);
        }
    }

    let mut out = Vec::new();
    for rec in records {
        let Some(id_pos) = rec.find("_id=") else {
            continue;
        };
        let rest = &rec[id_pos + 4..];
        let Some(date_sep) = rest.find(", date=") else {
            continue;
        };
        let Ok(id) = rest[..date_sep].trim().parse::<u64>() else {
            continue;
        };
        let rest = &rest[date_sep + 7..];
        let Some(addr_sep) = rest.find(", address=") else {
            continue;
        };
        let Ok(date_ms) = rest[..addr_sep].trim().parse::<u64>() else {
            continue;
        };
        let rest = &rest[addr_sep + 10..];
        let Some(body_sep) = rest.find(", body=") else {
            continue;
        };
        let address = rest[..body_sep].trim().to_string();
        let body = rest[body_sep + 7..].trim().to_string();
        out.push(SmsMessage {
            id,
            date_ms,
            address,
            body,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sms(body: &str) -> SmsMessage {
        SmsMessage {
            id: 1,
            date_ms: 1700000000000,
            address: "10690000".into(),
            body: body.into(),
        }
    }

    #[test]
    fn extracts_standard_cn_otp() {
        let m = extract_otp_with_rules(
            &sms("【高德地图】您的验证码是839201，5分钟内有效，请勿泄露给他人。"),
            &CustomOtpRules::default(),
        )
        .unwrap();
        assert_eq!(m.code, "839201");
        assert_eq!(m.sender, "高德地图");
    }

    #[test]
    fn extracts_google_g_prefix_otp() {
        let m = extract_otp_with_rules(
            &sms("G-482910 is your Google verification code."),
            &CustomOtpRules::default(),
        )
        .unwrap();
        assert_eq!(m.code, "482910");
    }

    #[test]
    fn extracts_code_before_keyword_and_grouped() {
        let m = extract_otp_with_rules(
            &sms("【GitHub】123 456 为您的登录验证码，10分钟内有效。"),
            &CustomOtpRules::default(),
        )
        .unwrap();
        assert_eq!(m.code, "123456");
        assert_eq!(m.sender, "GitHub");
    }

    #[test]
    fn extracts_alphanumeric_otp() {
        let m = extract_otp_with_rules(
            &sms("【Steam】您的安全码为 A7K9P2，请勿告知他人。"),
            &CustomOtpRules::default(),
        )
        .unwrap();
        assert_eq!(m.code, "A7K9P2");
    }

    #[test]
    fn rejects_non_otp_carrier_and_bank_notices() {
        assert!(
            extract_otp_with_rules(
                &sms("【中国移动】尊敬的客户，截至2026年12月29日，您本月已使用流量12.5GB，余额88.50元。"),
                &CustomOtpRules::default(),
            )
            .is_none()
        );
        assert!(
            extract_otp_with_rules(
                &sms("【某商户】退订请回复验证码或TD，客服热线4001234567。"),
                &CustomOtpRules::default(),
            )
            .is_none()
        );
    }

    #[test]
    fn ignores_card_tail_and_picks_actual_otp() {
        let m = extract_otp_with_rules(
            &sms("【招商银行】您尾号8848的信用卡本次消费128.00元，动态验证码：592014，5分钟内有效。"),
            &CustomOtpRules::default(),
        )
        .unwrap();
        assert_eq!(m.code, "592014");
        assert_eq!(m.sender, "招商银行");
    }

    #[test]
    fn parses_multiline_content_query_rows() {
        let raw = "Row: 0 _id=820, date=1798545008111, address=1068001, body=【测试】第一行\n验证码：654321\nRow: 1 _id=819, date=1798545000000, address=10086, body=流量提醒";
        let rows = parse_content_query_rows(raw);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].id, 820);
        assert!(rows[0].body.contains("654321"));
        assert_eq!(rows[1].id, 819);
    }
}
