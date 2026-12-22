//! Parsing publication dates from RSS and Atom feeds for ordering.

/// Parse a publication date into a comparable `[year, month, day, h, m, s]`.
pub(super) fn timestamp(text: &str) -> Option<[u32; 6]> {
    let text = text.trim();
    rfc3339_timestamp(text).or_else(|| rfc822_timestamp(text))
}

/// Parse `YYYY-MM-DDThh:mm:ss` (the offset is ignored for ordering).
fn rfc3339_timestamp(text: &str) -> Option<[u32; 6]> {
    let year = parse_digits(text.get(0..4)?)?;
    (text.get(4..5)? == "-").then_some(())?;
    let month = parse_digits(text.get(5..7)?)?;
    (text.get(7..8)? == "-").then_some(())?;
    let day = parse_digits(text.get(8..10)?)?;
    let rest = text.get(10..)?;
    let rest = rest
        .strip_prefix('T')
        .or_else(|| rest.strip_prefix(' '))
        .unwrap_or(rest);
    let hour = parse_digits(rest.get(0..2)?)?;
    (rest.get(2..3)? == ":").then_some(())?;
    let minute = parse_digits(rest.get(3..5)?)?;
    (rest.get(5..6)? == ":").then_some(())?;
    let second = parse_digits(rest.get(6..8)?)?;
    Some([year, month, day, hour, minute, second])
}

/// Parse `[Weekday, ]DD Mon YYYY hh:mm:ss [zone]`.
fn rfc822_timestamp(text: &str) -> Option<[u32; 6]> {
    let text = match text.split_once(',') {
        Some((_, rest)) => rest.trim(),
        None => text.trim(),
    };
    let mut parts = text.split_whitespace();
    let day = parse_digits(parts.next()?)?;
    let month = month_number(parts.next()?)?;
    let year = parse_digits(parts.next()?)?;
    let year = match year {
        0..=49 => 2000 + year,
        50..=99 => 1900 + year,
        _ => year,
    };
    let mut clock = parts.next()?.split(':');
    let hour = parse_digits(clock.next()?)?;
    let minute = parse_digits(clock.next()?)?;
    let second = parse_digits(clock.next().unwrap_or("0"))?;
    Some([year, month, day, hour, minute, second])
}

/// Parse a run of ASCII digits.
fn parse_digits(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Map an English month name or abbreviation to its number.
fn month_number(name: &str) -> Option<u32> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let name = name.get(..3)?.to_ascii_lowercase();
    MONTHS
        .iter()
        .position(|month| *month == name.as_str())
        .map(|index| index as u32 + 1)
}
