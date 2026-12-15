use std::cmp::Ordering;

use crate::{AuthResult, FieldValue};

mod powersort;
pub use powersort::sort_by;

#[derive(Default)]
pub(crate) struct Comparator {
    collator: backend::StringCollator,
}

impl Comparator {
    pub(crate) fn compare(&self, left: &FieldValue, right: &FieldValue) -> AuthResult<Ordering> {
        Ok(match (left, right) {
            (
                FieldValue::Null | FieldValue::Undefined,
                FieldValue::Null | FieldValue::Undefined,
            ) => Ordering::Equal,
            (FieldValue::Null | FieldValue::Undefined, _) => Ordering::Less,
            (_, FieldValue::Null | FieldValue::Undefined) => Ordering::Greater,
            (FieldValue::Date(_), FieldValue::Date(_)) => {
                let left = left.get_time_method("aValue")?;
                let right = right.get_time_method("bValue")?;
                (crate::query::field_number(&left)? - crate::query::field_number(&right)?)
                    .partial_cmp(&0.0)
                    .unwrap_or(Ordering::Equal)
            }
            (FieldValue::Number(left), FieldValue::Number(right)) => {
                (left - right).partial_cmp(&0.0).unwrap_or(Ordering::Equal)
            }
            (FieldValue::Bool(left), FieldValue::Bool(right)) => left.cmp(right),
            _ => {
                let left = left.display_utf16()?;
                let right = right.display_utf16()?;
                self.collator.compare(&left, &right)?
            }
        })
    }
}

#[cfg(feature = "rust_icu")]
mod backend {
    use std::cell::OnceCell;
    use std::cmp::Ordering;

    use rust_icu_sys::{UColAttribute, UColAttributeValue};
    use rust_icu_ucol::UCollator;
    use rust_icu_ustring::UChar;

    use super::default_locale;
    use crate::{AuthError, AuthResult, Utf16String};

    #[derive(Default)]
    pub(super) struct StringCollator {
        collator: OnceCell<Result<UCollator, String>>,
    }

    impl StringCollator {
        pub(super) fn compare(
            &self,
            left: &Utf16String,
            right: &Utf16String,
        ) -> AuthResult<Ordering> {
            let collator = self
                .collator
                .get_or_init(open_collator)
                .as_ref()
                .map_err(|error| AuthError::internal(error.clone()))?;
            // ICU takes signed 32-bit lengths. The wrapper asserts this precondition.
            for value in [left, right] {
                let _ = i32::try_from(value.as_utf16().len()).map_err(|_| {
                    AuthError::internal("Memory sort string exceeds the ICU length limit")
                })?;
            }
            Ok(collator.strcoll(
                &UChar::from(left.as_utf16().to_vec()),
                &UChar::from(right.as_utf16().to_vec()),
            ))
        }
    }

    fn open_collator() -> Result<UCollator, String> {
        let locale = default_locale()?;
        let collator = UCollator::try_from(locale).map_err(|error| {
            format!("Cannot initialize Memory sort collation for {locale}: {error}")
        })?;
        for (attribute, value) in [
            (
                UColAttribute::UCOL_STRENGTH,
                UColAttributeValue::UCOL_TERTIARY,
            ),
            (UColAttribute::UCOL_CASE_LEVEL, UColAttributeValue::UCOL_OFF),
            (UColAttribute::UCOL_CASE_FIRST, UColAttributeValue::UCOL_OFF),
            (
                UColAttribute::UCOL_NUMERIC_COLLATION,
                UColAttributeValue::UCOL_OFF,
            ),
            (
                UColAttribute::UCOL_NORMALIZATION_MODE,
                UColAttributeValue::UCOL_ON,
            ),
        ] {
            collator.set_attribute(attribute, value).map_err(|error| {
                format!("Cannot configure Memory sort collation for {locale}: {error}")
            })?;
        }
        // Intl.Collator without options retains the locale's punctuation handling.
        Ok(collator)
    }
}

#[cfg(all(feature = "icu_collator", not(feature = "rust_icu")))]
mod backend {
    use std::cell::OnceCell;
    use std::cmp::Ordering;

    use icu_collator::{
        Collator, CollatorBorrowed, CollatorPreferences,
        options::{CaseLevel, CollatorOptions, Strength},
        preferences::{CollationCaseFirst, CollationNumericOrdering},
    };
    use icu_locale_core::Locale;

    use super::default_locale;
    use crate::{AuthError, AuthResult, Utf16String};

    #[derive(Default)]
    pub(super) struct StringCollator {
        collator: OnceCell<Result<CollatorBorrowed<'static>, String>>,
    }

    impl StringCollator {
        pub(super) fn compare(
            &self,
            left: &Utf16String,
            right: &Utf16String,
        ) -> AuthResult<Ordering> {
            let collator = self
                .collator
                .get_or_init(open_collator)
                .as_ref()
                .map_err(|error| AuthError::internal(error.clone()))?;
            Ok(collator.compare_utf16(left.as_utf16(), right.as_utf16()))
        }
    }

    fn open_collator() -> Result<CollatorBorrowed<'static>, String> {
        let locale_str = default_locale()?;
        let locale: Locale = locale_str.parse().map_err(|error| {
            format!("Cannot parse Memory sort collation locale {locale_str}: {error}")
        })?;
        let mut prefs = CollatorPreferences::from(&locale);
        prefs.case_first = Some(CollationCaseFirst::False);
        prefs.numeric_ordering = Some(CollationNumericOrdering::False);

        let mut options = CollatorOptions::default();
        options.strength = Some(Strength::Tertiary);
        options.case_level = Some(CaseLevel::Off);

        // Intl.Collator without options retains the locale's punctuation handling.
        Collator::try_new(prefs, options).map_err(|error| {
            format!("Cannot initialize Memory sort collation for {locale_str}: {error}")
        })
    }
}

#[cfg(not(any(feature = "rust_icu", feature = "icu_collator")))]
mod backend {
    use std::cmp::Ordering;

    use crate::{AuthError, AuthResult, Utf16String};

    #[derive(Default)]
    pub(super) struct StringCollator;

    impl StringCollator {
        pub(super) fn compare(
            &self,
            _left: &Utf16String,
            _right: &Utf16String,
        ) -> AuthResult<Ordering> {
            Err(AuthError::config(
                "Memory string sorting requires either the `icu_collator` or `rust_icu` feature",
            ))
        }
    }
}

#[cfg(any(feature = "rust_icu", feature = "icu_collator"))]
fn default_locale() -> Result<&'static str, String> {
    use std::sync::OnceLock;

    static LOCALE: OnceLock<Result<String, String>> = OnceLock::new();
    LOCALE
        .get_or_init(platform_locale)
        .as_deref()
        .map_err(Clone::clone)
}

#[cfg(all(any(feature = "rust_icu", feature = "icu_collator"), unix))]
fn platform_locale() -> Result<String, String> {
    // JSCOnly reads the current LC_CTYPE locale. Environment variables do not select that locale.
    // SAFETY: A null second argument queries libc without changing the process locale.
    let locale = unsafe { libc::setlocale(libc::LC_CTYPE, std::ptr::null()) };
    let bytes = if locale.is_null() {
        &[][..]
    } else {
        // SAFETY: setlocale returns a libc-owned, NUL-terminated locale name for this query.
        unsafe { std::ffi::CStr::from_ptr(locale) }.to_bytes()
    };
    let name = bytes
        .split(|byte| matches!(byte, b'.' | b'@'))
        .next()
        .unwrap_or_default();
    if name.is_empty() || name.eq_ignore_ascii_case(b"C") || name.eq_ignore_ascii_case(b"POSIX") {
        // JSC maps the C/POSIX locale and an absent locale name to en-US.
        return Ok("en-US".into());
    }
    Ok(name
        .iter()
        .map(|byte| {
            if *byte == b'_' {
                '-'
            } else {
                char::from(*byte)
            }
        })
        .collect())
}

#[cfg(all(any(feature = "rust_icu", feature = "icu_collator"), windows))]
fn platform_locale() -> Result<String, String> {
    use windows_sys::Win32::Globalization::{
        GetLocaleInfoW, GetUserDefaultUILanguage, LOCALE_SISO639LANGNAME, LOCALE_SISO3166CTRYNAME,
    };

    fn locale_info(kind: u32, fallback: &str) -> Result<String, String> {
        // SAFETY: GetUserDefaultUILanguage takes no arguments and returns the user's UI language ID.
        let language = unsafe { GetUserDefaultUILanguage() };
        // SAFETY: A null buffer and zero length query the required UTF-16 buffer length.
        let length = unsafe { GetLocaleInfoW(u32::from(language), kind, std::ptr::null_mut(), 0) };
        if length == 0 {
            // JSC uses the supplied language/country default when Windows cannot resolve the value.
            return Ok(fallback.into());
        }
        let mut buffer = vec![0; length as usize];
        // SAFETY: The buffer contains the number of UTF-16 units requested by GetLocaleInfoW.
        let written =
            unsafe { GetLocaleInfoW(u32::from(language), kind, buffer.as_mut_ptr(), length) };
        if written == 0 {
            return Ok(fallback.into());
        }
        buffer.truncate(written.saturating_sub(1) as usize);
        String::from_utf16(&buffer).map_err(|error| format!("Invalid Windows UI locale: {error}"))
    }

    let language = locale_info(LOCALE_SISO639LANGNAME, "en")?;
    let country = locale_info(LOCALE_SISO3166CTRYNAME, "")?;
    Ok(if country.is_empty() {
        language
    } else {
        format!("{language}-{country}")
    })
}

#[cfg(all(
    any(feature = "rust_icu", feature = "icu_collator"),
    not(any(unix, windows))
))]
fn platform_locale() -> Result<String, String> {
    Err("Memory sort collation requires a Unix or Windows locale provider".into())
}

pub(crate) fn sort<T>(
    values: &mut [T],
    descending: bool,
    value: impl Fn(&T) -> AuthResult<FieldValue>,
) -> AuthResult<()> {
    let comparator = Comparator::default();
    sort_by(values, |left, right| {
        let order = comparator.compare(&value(left)?, &value(right)?)?;
        Ok(if descending { order.reverse() } else { order })
    })
}

#[cfg(all(test, not(feature = "rust_icu")))]
mod tests {
    use super::*;

    #[cfg(feature = "icu_collator")]
    #[test]
    fn icu_collator_replaces_unpaired_surrogates_with_fffd() -> AuthResult<()> {
        let comparator = Comparator::default();
        let high = FieldValue::from(crate::Utf16String::from_units(vec![0xD800]));
        let low = FieldValue::from(crate::Utf16String::from_units(vec![0xDC00]));
        let replacement = FieldValue::from("\u{FFFD}");
        assert_eq!(comparator.compare(&high, &low)?, Ordering::Equal);
        assert_eq!(comparator.compare(&high, &replacement)?, Ordering::Equal);
        assert_eq!(
            comparator.compare(&FieldValue::from("e"), &FieldValue::from("é"))?,
            Ordering::Less
        );
        Ok(())
    }

    #[cfg(not(feature = "icu_collator"))]
    #[test]
    fn missing_collation_feature_rejects_string_sort_but_keeps_scalars() -> AuthResult<()> {
        let comparator = Comparator::default();
        assert_eq!(
            comparator.compare(&FieldValue::Number(1.0), &FieldValue::Number(2.0))?,
            Ordering::Less
        );
        let result = comparator.compare(&FieldValue::from("a"), &FieldValue::from("b"));
        assert!(matches!(result, Err(crate::AuthError::Config(_))));
        Ok(())
    }
}
