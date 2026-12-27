//! Certificate expiry: the date arithmetic, RFC 3339 formatting, and reading a certificate's
//! notAfter from its DER encoding. Pure functions, so tests can pin the clock.

pub const SECONDS_PER_DAY: i64 = 86_400;

/// How a certificate's expiry compares with the warning window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertState {
    /// Expires after the warning window.
    Ok,
    /// Still valid, but expires within the warning window.
    Expiring,
    /// `not_after` is in the past.
    Expired,
}

impl CertState {
    pub fn name(self) -> &'static str {
        match self {
            CertState::Ok => "ok",
            CertState::Expiring => "expiring",
            CertState::Expired => "expired",
        }
    }
}

/// What the check learned about one HTTPS URL's leaf certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertInfo {
    /// The leaf's notAfter, in Unix seconds.
    pub not_after: i64,
    /// Whole days left, rounded down; negative once expired.
    pub days_remaining: i64,
    pub state: CertState,
}

impl CertInfo {
    pub fn new(not_after: i64, now: i64, warn_days: u64) -> Self {
        CertInfo {
            not_after,
            days_remaining: days_remaining(not_after, now),
            state: cert_state(not_after, now, warn_days),
        }
    }
}

/// Whole days from `now` until `not_after`, rounded toward negative infinity, so a certificate
/// that expired one second ago has -1 days left, not 0.
pub fn days_remaining(not_after: i64, now: i64) -> i64 {
    (not_after - now).div_euclid(SECONDS_PER_DAY)
}

/// `Expired` once `now` is past `not_after`; `Expiring` when the time left is at most
/// `warn_days` days; `Ok` otherwise.
pub fn cert_state(not_after: i64, now: i64, warn_days: u64) -> CertState {
    if not_after < now {
        return CertState::Expired;
    }
    let window = i64::try_from(warn_days)
        .unwrap_or(i64::MAX)
        .saturating_mul(SECONDS_PER_DAY);
    if not_after - now <= window {
        CertState::Expiring
    } else {
        CertState::Ok
    }
}

/// Unix seconds as an RFC 3339 UTC timestamp, such as `2027-03-01T12:00:00Z`. Works for the
/// whole X.509 range (years 1950 to 9999).
pub fn format_unix(secs: i64) -> String {
    let days = secs.div_euclid(SECONDS_PER_DAY);
    let tod = secs.rem_euclid(SECONDS_PER_DAY);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        tod / 3600,
        tod % 3600 / 60,
        tod % 60
    )
}

/// The proleptic Gregorian date of a day count from 1970-01-01 (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Days from 1970-01-01 to a proleptic Gregorian date; the inverse of `civil_from_days`.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

const TAG_SEQUENCE: u8 = 0x30;
const TAG_INTEGER: u8 = 0x02;
const TAG_VERSION: u8 = 0xa0;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;

/// The notAfter of a DER-encoded X.509 certificate, in Unix seconds.
///
/// Walks `Certificate.tbsCertificate` past the version, serial number, signature algorithm, and
/// issuer to `validity`, and reads its second time. Nothing else in the certificate is checked:
/// rustls has already verified it.
pub fn not_after_from_der(der: &[u8]) -> Result<i64, String> {
    let (cert, _) = expect(der, TAG_SEQUENCE, "certificate")?;
    let (tbs, _) = expect(cert, TAG_SEQUENCE, "tbsCertificate")?;
    let mut rest = tbs;
    if rest.first() == Some(&TAG_VERSION) {
        rest = read_tlv(rest)?.2;
    }
    rest = expect(rest, TAG_INTEGER, "serial number")?.1;
    rest = expect(rest, TAG_SEQUENCE, "signature algorithm")?.1;
    rest = expect(rest, TAG_SEQUENCE, "issuer")?.1;
    let (validity, _) = expect(rest, TAG_SEQUENCE, "validity")?;
    let (_, _, after_not_before) = read_tlv(validity)?;
    let (tag, value, _) = read_tlv(after_not_before)?;
    parse_time(tag, value)
}

/// One element of type `tag`: its contents and what follows it.
fn expect<'a>(buf: &'a [u8], tag: u8, what: &str) -> Result<(&'a [u8], &'a [u8]), String> {
    let (t, value, rest) = read_tlv(buf)?;
    if t != tag {
        return Err(format!("unexpected DER tag 0x{t:02x} for the {what}"));
    }
    Ok((value, rest))
}

/// Splits one DER element off `buf`: its tag, its contents, and what follows it.
fn read_tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let truncated = || "truncated DER".to_string();
    let (&tag, buf) = buf.split_first().ok_or_else(truncated)?;
    let (&first, mut buf) = buf.split_first().ok_or_else(truncated)?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || buf.len() < n {
            return Err("unsupported DER length".to_string());
        }
        let len = buf[..n]
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        buf = &buf[n..];
        len
    };
    if buf.len() < len {
        return Err(truncated());
    }
    Ok((tag, &buf[..len], &buf[len..]))
}

/// A UTCTime (`YYMMDDHHMMSSZ`, years 1950 to 2049) or GeneralizedTime (`YYYYMMDDHHMMSSZ`).
fn parse_time(tag: u8, value: &[u8]) -> Result<i64, String> {
    let bad = || {
        format!(
            "unreadable certificate time {:?}",
            String::from_utf8_lossy(value)
        )
    };
    let (year, digits) = match (tag, value.len()) {
        (TAG_UTC_TIME, 13) => {
            let yy = two_digits(&value[0..2]).ok_or_else(bad)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &value[2..])
        }
        (TAG_GENERALIZED_TIME, 15) => {
            let hi = two_digits(&value[0..2]).ok_or_else(bad)?;
            let lo = two_digits(&value[2..4]).ok_or_else(bad)?;
            (hi * 100 + lo, &value[4..])
        }
        _ => return Err(bad()),
    };
    if digits[10] != b'Z' {
        return Err(bad());
    }
    let field = |i: usize| two_digits(&digits[i..i + 2]).ok_or_else(bad);
    let (month, day, hour, minute, second) =
        (field(0)?, field(2)?, field(4)?, field(6)?, field(8)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(bad());
    }
    let days = days_from_civil(year, month, day);
    Ok(days * SECONDS_PER_DAY + hour * 3600 + minute * 60 + second)
}

fn two_digits(b: &[u8]) -> Option<i64> {
    match b {
        [h @ b'0'..=b'9', l @ b'0'..=b'9'] => Some(i64::from(h - b'0') * 10 + i64::from(l - b'0')),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2027-01-01T00:00:00Z, computed independently: 20819 days after the epoch.
    const JAN1_2027: i64 = 1_798_761_600;

    #[test]
    fn days_remaining_rounds_down_and_goes_negative_once_expired() {
        assert_eq!(
            days_remaining(JAN1_2027 + 14 * SECONDS_PER_DAY, JAN1_2027),
            14
        );
        assert_eq!(
            days_remaining(JAN1_2027 + 14 * SECONDS_PER_DAY - 1, JAN1_2027),
            13
        );
        assert_eq!(days_remaining(JAN1_2027 + 1, JAN1_2027), 0);
        assert_eq!(days_remaining(JAN1_2027, JAN1_2027), 0);
        assert_eq!(days_remaining(JAN1_2027 - 1, JAN1_2027), -1);
        assert_eq!(days_remaining(JAN1_2027 - SECONDS_PER_DAY, JAN1_2027), -1);
        assert_eq!(
            days_remaining(JAN1_2027 - SECONDS_PER_DAY - 1, JAN1_2027),
            -2
        );
    }

    #[test]
    fn a_certificate_expiring_exactly_at_the_warning_edge_is_expiring() {
        let now = JAN1_2027;
        assert_eq!(
            cert_state(now + 14 * SECONDS_PER_DAY + 1, now, 14),
            CertState::Ok
        );
        assert_eq!(
            cert_state(now + 14 * SECONDS_PER_DAY, now, 14),
            CertState::Expiring
        );
        assert_eq!(cert_state(now + 1, now, 14), CertState::Expiring);
        assert_eq!(cert_state(now, now, 14), CertState::Expiring);
        assert_eq!(cert_state(now - 1, now, 14), CertState::Expired);
    }

    #[test]
    fn a_zero_day_window_only_flags_expired_certificates() {
        let now = JAN1_2027;
        assert_eq!(cert_state(now + 1, now, 0), CertState::Ok);
        assert_eq!(cert_state(now - 1, now, 0), CertState::Expired);
    }

    #[test]
    fn a_huge_warning_window_does_not_overflow() {
        assert_eq!(
            cert_state(JAN1_2027 + 1, JAN1_2027, u64::MAX),
            CertState::Expiring
        );
    }

    #[test]
    fn expiry_dates_format_as_rfc3339_utc_across_the_x509_range() {
        assert_eq!(format_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix(JAN1_2027), "2027-01-01T00:00:00Z");
        assert_eq!(format_unix(JAN1_2027 - 1), "2026-12-31T23:59:59Z");
        // Leap day.
        assert_eq!(format_unix(1_835_442_309), "2028-02-29T13:05:09Z");
        // The earliest X.509 UTCTime.
        assert_eq!(format_unix(-631_152_000), "1950-01-01T00:00:00Z");
        // The "no well-defined expiration" GeneralizedTime.
        assert_eq!(format_unix(253_402_300_799), "9999-12-31T23:59:59Z");
    }

    /// A minimal certificate shape: SEQUENCE { SEQUENCE { [version] serial alg issuer validity } }.
    fn fake_cert(not_after: &[u8], with_version: bool) -> Vec<u8> {
        fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if value.len() < 0x80 {
                out.push(value.len() as u8);
            } else {
                out.extend([0x82, (value.len() >> 8) as u8, value.len() as u8]);
            }
            out.extend_from_slice(value);
            out
        }
        let mut validity = tlv(TAG_UTC_TIME, b"260101000000Z");
        validity.extend(not_after);
        let mut tbs = Vec::new();
        if with_version {
            tbs.extend(tlv(TAG_VERSION, &tlv(TAG_INTEGER, &[2])));
        }
        tbs.extend(tlv(TAG_INTEGER, &[1, 2, 3]));
        tbs.extend(tlv(TAG_SEQUENCE, &[0x06, 0x01, 0x2a]));
        // A long issuer, so its length takes the long form.
        tbs.extend(tlv(TAG_SEQUENCE, &[0x31; 200]));
        tbs.extend(tlv(TAG_SEQUENCE, &validity));
        tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &tbs))
    }

    #[test]
    fn not_after_is_read_from_utc_and_generalized_times() {
        let utc = fake_cert(&[&[TAG_UTC_TIME, 13][..], b"280229130509Z"].concat(), true);
        assert_eq!(not_after_from_der(&utc), Ok(1_835_442_309));
        let old = fake_cert(&[&[TAG_UTC_TIME, 13][..], b"500101000000Z"].concat(), false);
        assert_eq!(not_after_from_der(&old), Ok(-631_152_000));
        let gen_time = fake_cert(
            &[&[TAG_GENERALIZED_TIME, 15][..], b"99991231235959Z"].concat(),
            true,
        );
        assert_eq!(not_after_from_der(&gen_time), Ok(253_402_300_799));
    }

    #[test]
    fn damaged_certificates_are_errors_not_panics() {
        let good = fake_cert(&[&[TAG_UTC_TIME, 13][..], b"280229130509Z"].concat(), true);
        for cut in 0..good.len() {
            assert!(not_after_from_der(&good[..cut]).is_err(), "cut at {cut}");
        }
        let bad_month = fake_cert(&[&[TAG_UTC_TIME, 13][..], b"281329130509Z"].concat(), true);
        assert!(not_after_from_der(&bad_month).is_err());
        let no_zone = fake_cert(&[&[TAG_UTC_TIME, 13][..], b"2802291305091"].concat(), true);
        assert!(not_after_from_der(&no_zone).is_err());
        assert!(not_after_from_der(&[0x30, 0x80]).is_err());
    }
}
