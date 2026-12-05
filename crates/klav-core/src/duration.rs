//! Small duration parser shared by task requests and item expiry.
//!
//! The grammar is one or more `<number><unit>` pairs with ASCII digits and
//! single-letter units. The public callers decide which units and ranges are
//! valid for their own format.

/// Parses a duration in seconds with the offered `(unit, seconds)` table.
///
/// Returns `None` for empty input, trailing or missing digits, unknown units,
/// zero, or arithmetic overflow. This intentionally accepts repeated units
/// (`1h1h`), as the original task-duration parser did.
pub(crate) fn parse_seconds(text: &str, units: &[(char, u64)]) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut total: u64 = 0;
    let mut number = String::new();
    for c in trimmed.chars() {
        if c.is_ascii_digit() {
            number.push(c);
            continue;
        }
        let (_, unit) = units.iter().find(|(unit, _)| *unit == c)?;
        let n: u64 = number.parse().ok()?;
        number.clear();
        total = n.checked_mul(*unit)?.checked_add(total)?;
    }
    if !number.is_empty() || total == 0 {
        return None;
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::parse_seconds;

    #[test]
    fn parser_matches_the_task_grammar() {
        let units = [('s', 1), ('m', 60), ('h', 3600)];
        assert_eq!(parse_seconds("90s", &units), Some(90));
        assert_eq!(parse_seconds(" 1h30m ", &units), Some(5400));
        assert_eq!(parse_seconds("1d", &units), None);
        assert_eq!(parse_seconds("0s", &units), None);
        assert_eq!(parse_seconds("1", &units), None);
        assert_eq!(parse_seconds("h", &units), None);
        assert_eq!(parse_seconds("1x", &units), None);
    }
}
