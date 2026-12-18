// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

//! JSON bytes written as Python's `json.dumps(..., separators=(",", ":"))` writes them.
//!
//! runtime-config-signing/v1 signs the bytes the Python producer writes. serde_json
//! writes a float in its own shortest form (`1e-5`), and Python writes `repr(float)`
//! (`1e-05`), so the two differ for some numbers unless the float is written here.

use serde::Serialize;
use serde_json::ser::Formatter;
use std::io;

/// Compact JSON whose floats are written as Python's `repr(float)`. Every other
/// token keeps the trait's compact default, which matches Python's
/// `separators=(",", ":")`.
struct PythonFloatFormatter;

impl Formatter for PythonFloatFormatter {
    fn write_f32<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f32) -> io::Result<()> {
        self.write_f64(writer, f64::from(value))
    }

    fn write_f64<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f64) -> io::Result<()> {
        writer.write_all(python_float_repr(value).as_bytes())
    }
}

/// Serialize `value` as compact JSON with Python-equivalent float text.
pub fn to_python_json_vec<T: ?Sized + Serialize>(value: &T) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, PythonFloatFormatter);
    value.serialize(&mut serializer)?;
    Ok(out)
}

/// `repr(value)` as CPython writes a finite float: the shortest digits that
/// round-trip, positional for exponents -4 to 15, otherwise scientific with a
/// signed exponent of at least two digits. serde_json writes a non-finite
/// float as `null` before a formatter sees it, so `value` is always finite here.
pub fn python_float_repr(value: f64) -> String {
    debug_assert!(value.is_finite(), "python_float_repr takes a finite float");
    let (negative, digits, exponent) = shortest_digits(value);
    let sign = if negative { "-" } else { "" };
    let body = if (-4..16).contains(&exponent) {
        positional(&digits, exponent)
    } else {
        let (first, rest) = digits.split_at(1);
        let fraction = if rest.is_empty() {
            String::new()
        } else {
            format!(".{rest}")
        };
        let exp_sign = if exponent < 0 { '-' } else { '+' };
        format!("{first}{fraction}e{exp_sign}{:02}", exponent.unsigned_abs())
    };
    format!("{sign}{body}")
}

/// The shortest round-trip digits of a finite `value`, as `(negative, digits,
/// exponent)` with `value = ±d.ddd × 10^exponent`.
///
/// The digits are ryu's, which round an exact tie half to even as CPython's
/// repr does; Rust's `{:e}` rounds it half up. Only the layout is ryu's own,
/// so it is read back into digits and an exponent here.
fn shortest_digits(value: f64) -> (bool, String, i32) {
    let mut buffer = ryu::Buffer::new();
    let text = buffer.format_finite(value);
    let (negative, unsigned) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (mantissa, exponent) = match unsigned.split_once('e') {
        Some((mantissa, exponent)) => (
            mantissa,
            exponent
                .parse::<i32>()
                .expect("ryu writes an integer exponent"),
        ),
        None => (unsigned, 0),
    };
    let (int_part, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all = format!("{int_part}{fraction}");
    let leading = all.len() - all.trim_start_matches('0').len();
    let digits = all.trim_matches('0');
    if digits.is_empty() {
        return (negative, "0".to_string(), 0);
    }
    let exponent = exponent + int_part.len() as i32 - 1 - leading as i32;
    (negative, digits.to_string(), exponent)
}

fn positional(digits: &str, exponent: i32) -> String {
    if exponent < 0 {
        let zeros = "0".repeat(exponent.unsigned_abs() as usize - 1);
        return format!("0.{zeros}{digits}");
    }
    let int_len = exponent as usize + 1;
    if digits.len() <= int_len {
        let zeros = "0".repeat(int_len - digits.len());
        format!("{digits}{zeros}.0")
    } else {
        let (int_part, fraction) = digits.split_at(int_len);
        format!("{int_part}.{fraction}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Each right-hand side is CPython 3.12's `json.dumps(left)`.
    const PYTHON_REPRS: &[(f64, &str)] = &[
        (0.0, "0.0"),
        (-0.0, "-0.0"),
        (1.0, "1.0"),
        (-2.5, "-2.5"),
        (0.1, "0.1"),
        (1.0 / 3.0, "0.3333333333333333"),
        (0.0001, "0.0001"),
        (0.00012345, "0.00012345"),
        (1e-5, "1e-05"),
        (-1e-5, "-1e-05"),
        (2.5e-7, "2.5e-07"),
        (1.5e-100, "1.5e-100"),
        (5e-324, "5e-324"),
        (123456789012345.6, "123456789012345.6"),
        (1e15, "1000000000000000.0"),
        (9999999999999998.0, "9999999999999998.0"),
        (1e16, "1e+16"),
        (1.5e300, "1.5e+300"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (12.0, "12.0"),
        (100.25, "100.25"),
        (0.001, "0.001"),
        (123.0, "123.0"),
        // Exact ties between two shortest candidates (written as exact sums):
        // CPython rounds half to even.
        (192105556288664.0 + 0.125, "192105556288664.12"),
        (1994920829933021.0 + 0.25, "1994920829933021.2"),
    ];

    #[test]
    fn floats_are_written_as_python_repr() {
        for (value, expected) in PYTHON_REPRS {
            assert_eq!(python_float_repr(*value), *expected, "{value:e}");
        }
    }

    #[test]
    fn a_document_is_written_as_python_json_dumps() {
        let document = json!({
            "b": [1, 2.0, 1e-5, -3],
            "a": {"export_cap_watts": 0.00005, "name": "café"},
            "big": 18446744073709551615u64,
        });
        assert_eq!(
            String::from_utf8(to_python_json_vec(&document).unwrap()).unwrap(),
            r#"{"a":{"export_cap_watts":5e-05,"name":"café"},"b":[1,2.0,1e-05,-3],"big":18446744073709551615}"#
        );
    }
}
