//! ABAP `UTCLONG` (wire type code `p`).
//!
//! Eight bytes, little-endian, counting 100-nanosecond ticks. Measured against
//! a4h through `Z_ERPL_UTCLONG`, which returns the same instant both as the
//! raw value and as the INT8 a casting `ASSIGN` reads out of it:
//!
//! | ABAP literal | value |
//! |---|---|
//! | `0001-01-01 00:00:00.0000000` | 1 |
//! | `0001-01-01 00:00:00.0000001` | 2 |
//! | `1970-01-01 00:00:00.0000000` | 621_357_696_000_000_001 |
//! | `2026-08-23 11:34:56.1234560` | 639_232_544_961_234_561 |
//!
//! So the count is one-based, from `0001-01-01`. It is **not** the .NET tick
//! epoch: ABAP counts days in the *historical* calendar, Julian up to
//! 1582-10-04 and Gregorian from 1582-10-15, with the ten days the reform
//! dropped simply absent. Measured on a4h:
//!
//! | ABAP literal | value |
//! |---|---|
//! | `0100-03-01 00:00:00.0000000` | 31_293_216_000_000_001 |
//! | `1500-01-01 00:00:00.0000000` | 473_047_776_000_000_001 |
//! | `1582-10-04 00:00:00.0000000` | 499_163_904_000_000_001 |
//! | `1582-10-05 00:00:00.0000000` | rejected — the day does not exist |
//! | `1582-10-15 00:00:00.0000000` | 499_164_768_000_000_001 |
//!
//! 10-15 is exactly one day after 10-04. A proleptic-Gregorian conversion is
//! two days out for every modern date, which reads as a plausible date rather
//! than as a failure — which is why this is measured rather than assumed.
//!
//! Zero is the initial value, which ABAP itself renders as empty text (a
//! string template over an initial `utclong` yields nothing), so it maps to an
//! empty string rather than to a date no calendar has.

/// Width of a UTCLONG on the wire.
pub const UTCLONG_BYTES: usize = 8;

/// Ticks between `0001-01-01T00:00:00` and value 0: the count is one-based.
const EPOCH_OFFSET: i128 = 1;

/// Julian day number of `0001-01-01`, the day this count calls zero.
const JDN_EPOCH: i64 = 1_721_424;

/// Day index of 1582-10-04, the last Julian day. The next index is 1582-10-15.
const LAST_JULIAN_DAY: i64 = 577_736;

/// The years ABAP accepts, measured: `9999-12-31 23:59:59.9999999` converts to
/// 3_155_380_704_000_000_000, while `10000-01-01` and `0000-12-31` are both
/// refused outright.
///
/// Checked before any arithmetic, which is what keeps the calendar conversion
/// safe: `days_from_civil` adds 4800 to the year, so a year near `i64::MAX`
/// overflows there, and a year in the tens of thousands produces a tick count
/// past `u64::MAX` that wraps on the cast and decodes as a plausible unrelated
/// date. Neither is reachable once the range is enforced here.
const MIN_YEAR: i64 = 1;
const MAX_YEAR: i64 = 9999;

const TICKS_PER_SECOND: i128 = 10_000_000;
const TICKS_PER_DAY: i128 = 86_400 * TICKS_PER_SECOND;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UtclongError {
    /// Not `YYYY-MM-DD HH:MM:SS[.fffffff]`.
    Malformed,
    /// Parsed, but not a real instant — month 13, day 32, hour 24.
    OutOfRange,
    /// Fewer than eight bytes arrived.
    Truncated(usize),
}

impl core::fmt::Display for UtclongError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            UtclongError::Malformed => write!(
                f,
                "a UTCLONG is written YYYY-MM-DD HH:MM:SS.fffffff"
            ),
            UtclongError::OutOfRange => write!(f, "not a real instant"),
            UtclongError::Truncated(n) => {
                write!(f, "a UTCLONG needs {UTCLONG_BYTES} bytes, got {n}")
            }
        }
    }
}

/// Days from `0001-01-01` to `y-m-d` in ABAP's historical calendar.
///
/// Both branches go through the Julian day number, which is what makes the
/// reform a boundary rather than a special case: 1582-10-04 and 1582-10-15 are
/// consecutive JDNs, so consecutive day indices fall out of the arithmetic.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let (m, d) = (m as i64, d as i64);
    let jan_feb = (14 - m) / 12;
    let ys = y + 4800 - jan_feb;
    let ms = m + 12 * jan_feb - 3;
    let common = d + (153 * ms + 2) / 5 + 365 * ys + ys / 4;
    let jdn = if is_gregorian(y, m, d) {
        common - ys / 100 + ys / 400 - 32_045
    } else {
        common - 32_083
    };
    jdn - JDN_EPOCH
}

/// Whether a date falls on or after the reform, 1582-10-15.
fn is_gregorian(y: i64, m: i64, d: i64) -> bool {
    (y, m, d) >= (1582, 10, 15)
}

/// The inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let jdn = days + JDN_EPOCH;
    let (b, c) = if days > LAST_JULIAN_DAY {
        let a = jdn + 32_044;
        let b = (4 * a + 3) / 146_097;
        (b, a - 146_097 * b / 4)
    } else {
        (0, jdn + 32_082)
    };
    let dd = (4 * c + 3) / 1461;
    let e = c - 1461 * dd / 4;
    let mp = (5 * e + 2) / 153;
    let day = e - (153 * mp + 2) / 5 + 1;
    let month = mp + 3 - 12 * (mp / 10);
    let year = 100 * b + dd - 4800 + mp / 10;
    (year, month as u32, day as u32)
}

/// Encodes `YYYY-MM-DD HH:MM:SS[.fffffff]` as it goes on the wire.
///
/// Empty (or all-blank) text is the initial value, which is what ABAP sends
/// for an untouched `utclong`. `T` is accepted in place of the blank because
/// ISO 8601 writes it that way; the fraction may be shorter than seven digits
/// or absent.
pub fn encode(text: &str) -> Result<Vec<u8>, UtclongError> {
    let ticks = parse(text)?;
    Ok((ticks as u64).to_le_bytes().to_vec())
}

/// The wire value for `text`, as the unsigned count ABAP stores.
fn parse(text: &str) -> Result<i128, UtclongError> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(0);
    }

    let (date, rest) = text.split_once(['T', ' ']).ok_or(UtclongError::Malformed)?;
    let rest = rest.trim_start();
    let (time, frac, had_point) = match rest.split_once('.') {
        Some((t, f)) => (t, f, true),
        None => (rest, "", false),
    };

    let mut date = date.split('-');
    let y: i64 = num(date.next())?;
    let m: u32 = num(date.next())?;
    let d: u32 = num(date.next())?;
    if date.next().is_some() {
        return Err(UtclongError::Malformed);
    }

    let mut time = time.split(':');
    let hh: i128 = num(time.next())?;
    let mm: i128 = num(time.next())?;
    let ss: i128 = num(time.next())?;
    if time.next().is_some() {
        return Err(UtclongError::Malformed);
    }

    if !(MIN_YEAR..=MAX_YEAR).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&d)
        || !(0..24).contains(&hh)
        || !(0..60).contains(&mm)
        // ABAP has no leap seconds in a UTCLONG.
        || !(0..60).contains(&ss)
    {
        return Err(UtclongError::OutOfRange);
    }

    // A short fraction is a fraction, not an integer: `.5` is half a second.
    // Padding it out is the difference between 5_000_000 ticks and 5.
    //
    // `had_point && frac.is_empty()` is a trailing `.` with nothing after it,
    // which is malformed rather than "no fraction" -- the absent-fraction case
    // never reaches here with a point at all.
    if (had_point && frac.is_empty())
        || frac.len() > 7
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(UtclongError::Malformed);
    }
    let mut ticks_frac: i128 = if frac.is_empty() { 0 } else { num(Some(frac))? };
    for _ in frac.len()..7 {
        ticks_frac *= 10;
    }

    let days = days_from_civil(y, m, d);
    // Round-tripping the day catches both the days a month does not have --
    // 31 April parses, but comes back as 1 May -- and the ten days the
    // Gregorian reform deleted, which ABAP rejects too.
    if civil_from_days(days) != (y, m, d) {
        return Err(UtclongError::OutOfRange);
    }

    let ticks = days as i128 * TICKS_PER_DAY
        + ((hh * 3600 + mm * 60 + ss) * TICKS_PER_SECOND)
        + ticks_frac
        + EPOCH_OFFSET;
    // Zero is the initial value, so a real instant must never land on it, and
    // the count is one-based so nothing in range can. Belt and braces behind
    // the year check: the two together mean the `as u64` in `encode` cannot
    // wrap and cannot produce the empty-value sentinel.
    if ticks < 1 || ticks > u64::MAX as i128 {
        return Err(UtclongError::OutOfRange);
    }
    Ok(ticks)
}

fn num<T: core::str::FromStr>(part: Option<&str>) -> Result<T, UtclongError> {
    part.ok_or(UtclongError::Malformed)?
        .parse()
        .map_err(|_| UtclongError::Malformed)
}

/// Renders a wire value as `YYYY-MM-DD HH:MM:SS.fffffff`.
///
/// The initial value comes back as an empty string, which is what ABAP shows
/// for it.
pub fn decode(bytes: &[u8]) -> Result<String, UtclongError> {
    if bytes.len() < UTCLONG_BYTES {
        return Err(UtclongError::Truncated(bytes.len()));
    }
    let mut a = [0u8; UTCLONG_BYTES];
    a.copy_from_slice(&bytes[..UTCLONG_BYTES]);
    let raw = u64::from_le_bytes(a) as i128;
    if raw == 0 {
        return Ok(String::new());
    }

    let ticks = raw - EPOCH_OFFSET;
    // Euclidean division: an instant before day zero must borrow a day rather
    // than produce a negative time of day.
    let days = ticks.div_euclid(TICKS_PER_DAY) as i64;
    let rest = ticks.rem_euclid(TICKS_PER_DAY);
    let (y, m, d) = civil_from_days(days);
    let frac = rest % TICKS_PER_SECOND;
    let secs = rest / TICKS_PER_SECOND;
    Ok(format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{frac:07}",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    ))
}

/// The wire value as its raw tick count, for callers that want a number.
pub fn to_ticks(bytes: &[u8]) -> Result<u64, UtclongError> {
    if bytes.len() < UTCLONG_BYTES {
        return Err(UtclongError::Truncated(bytes.len()));
    }
    let mut a = [0u8; UTCLONG_BYTES];
    a.copy_from_slice(&bytes[..UTCLONG_BYTES]);
    Ok(u64::from_le_bytes(a))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The four instants measured on a4h (see the module docs).
    #[test]
    fn measured_instants_encode_to_the_bytes_a4h_returned() {
        let cases: [(&str, u64); 8] = [
            ("0001-01-01 00:00:00.0000000", 1),
            ("0001-01-01 00:00:00.0000001", 2),
            ("0100-03-01 00:00:00.0000000", 31_293_216_000_000_001),
            ("1500-01-01 00:00:00.0000000", 473_047_776_000_000_001),
            ("1582-10-04 00:00:00.0000000", 499_163_904_000_000_001),
            ("1582-10-15 00:00:00.0000000", 499_164_768_000_000_001),
            ("1970-01-01 00:00:00.0000000", 621_357_696_000_000_001),
            ("2026-08-23 11:34:56.1234560", 639_232_544_961_234_561),
        ];
        for (text, raw) in cases {
            let bytes = encode(text).expect(text);
            assert_eq!(bytes, raw.to_le_bytes().to_vec(), "encoding {text}");
            assert_eq!(decode(&bytes).unwrap(), text, "decoding {text}");
        }
    }

    #[test]
    fn the_captured_bytes_decode_to_the_captured_instant() {
        let bytes = vec![0x81, 0x86, 0x48, 0xe3, 0x9c, 0x02, 0xdf, 0x08];
        assert_eq!(decode(&bytes).unwrap(), "2026-08-23 11:34:56.1234560");
    }

    /// Zero is the initial value. ABAP renders it as nothing, so a date would
    /// be an invention.
    #[test]
    fn the_initial_value_is_empty_text_both_ways() {
        assert_eq!(decode(&[0; 8]).unwrap(), "");
        assert_eq!(encode("").unwrap(), vec![0; 8]);
        assert_eq!(encode("   ").unwrap(), vec![0; 8]);
    }

    #[test]
    fn iso_separator_and_short_fractions_are_accepted() {
        assert_eq!(
            encode("2026-08-23T11:34:56.123456").unwrap(),
            encode("2026-08-23 11:34:56.1234560").unwrap()
        );
        // A short fraction is scaled, not read as an integer.
        assert_eq!(
            encode("2026-08-23 11:34:56.5").unwrap(),
            encode("2026-08-23 11:34:56.5000000").unwrap()
        );
        assert_eq!(
            decode(&encode("2026-08-23 11:34:56").unwrap()).unwrap(),
            "2026-08-23 11:34:56.0000000"
        );
    }

    #[test]
    fn a_day_a_month_does_not_have_is_refused() {
        assert_eq!(encode("2026-04-31 00:00:00"), Err(UtclongError::OutOfRange));
        assert_eq!(encode("2026-02-29 00:00:00"), Err(UtclongError::OutOfRange));
        // 2024 is a leap year, so this one is real.
        assert!(encode("2024-02-29 00:00:00").is_ok());
        assert_eq!(encode("2026-13-01 00:00:00"), Err(UtclongError::OutOfRange));
        // The ten days the Gregorian reform deleted. ABAP rejects them too.
        for day in 5..=14 {
            let text = format!("1582-10-{day:02} 00:00:00");
            assert_eq!(encode(&text), Err(UtclongError::OutOfRange), "{text}");
        }
        assert_eq!(encode("nonsense"), Err(UtclongError::Malformed));
        assert_eq!(encode("2026-08-23 11:34:56.12345678"), Err(UtclongError::Malformed));
    }

    /// The range ABAP itself accepts, measured on a4h. Each of these was a
    /// bug: the year-0000 case encoded to eight zero bytes -- the *initial
    /// value* -- so a date became "no date at all"; the year-60000 case
    /// overflowed `u64` on the cast and came back as an unrelated date in
    /// 1544; and a year near `i64::MAX` panicked in the calendar arithmetic
    /// before any check could reject it.
    #[test]
    fn only_the_years_abap_accepts_are_encodable() {
        assert_eq!(
            encode("9999-12-31 23:59:59.9999999").unwrap(),
            3_155_380_704_000_000_000u64.to_le_bytes().to_vec()
        );
        for text in [
            "0000-12-31 23:59:59.9999999",
            "10000-01-01 00:00:00.0000000",
            "60000-01-01 00:00:00.0000000",
            "9223372036854775807-01-01 00:00:00",
        ] {
            assert_eq!(encode(text), Err(UtclongError::OutOfRange), "{text}");
        }
    }

    /// A trailing point with no digits is malformed, not "no fraction".
    #[test]
    fn a_bare_decimal_point_is_refused() {
        assert_eq!(
            encode("2026-08-23 11:34:56."),
            Err(UtclongError::Malformed)
        );
        // While an absent fraction stays acceptable.
        assert!(encode("2026-08-23 11:34:56").is_ok());
    }

    #[test]
    fn a_short_value_is_reported_rather_than_zero_filled() {
        assert_eq!(decode(&[0, 0, 0, 0]), Err(UtclongError::Truncated(4)));
    }

    /// Every day of a leap-year cycle round-trips, which is what would catch a
    /// civil-calendar conversion that is right near the epoch and drifts.
    #[test]
    fn a_full_leap_cycle_round_trips() {
        for day in 0..(366 * 8) {
            let ticks = (day + 700_000) as i128 * TICKS_PER_DAY
                + EPOCH_OFFSET
                + 739_000_000_000_000_i128 % TICKS_PER_DAY;
            let bytes = (ticks as u64).to_le_bytes();
            let text = decode(&bytes).unwrap();
            assert_eq!(encode(&text).unwrap(), bytes.to_vec(), "{text}");
        }
    }
}
