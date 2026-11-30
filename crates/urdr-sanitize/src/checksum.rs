//! Checksum primitives (obfuscation.md, "Checksum primitives"). They work on
//! the value of a match (its group `value`, else the whole match) after the
//! Unicode step, so digits are ASCII; a value too short for a check fails it.

use urdr_config::config::{Checksum, Named, Step};

/// Whether `value` passes `checksum`.
pub fn passes(checksum: &Checksum, value: &str) -> bool {
    match checksum {
        Checksum::Named(Named::Luhn) => luhn(&digits(value)),
        Checksum::Named(Named::Mod97) => mod97(value),
        Checksum::Weighted { weighted: steps } => weighted(steps, &digits(value)),
    }
}

/// The ASCII digits of `value` as numbers.
pub fn digits(value: &str) -> Vec<u8> {
    value
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect()
}

/// Luhn over two digits or more.
pub fn luhn(digits: &[u8]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            let d = u32::from(d);
            if i % 2 == 1 {
                let doubled = d * 2;
                if doubled > 9 { doubled - 9 } else { doubled }
            } else {
                d
            }
        })
        .sum();
    digits.len() >= 2 && sum.is_multiple_of(10)
}

/// ISO 7064 mod 97-10 as IBAN uses it: letters and digits only, the first
/// four moved to the end, letters as 10 to 35, remainder 1.
pub fn mod97(value: &str) -> bool {
    let chars: Vec<u8> = value
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if chars.len() < 5 {
        return false;
    }
    let mut remainder = 0u32;
    for &c in chars[4..].iter().chain(&chars[..4]) {
        let number = if c.is_ascii_digit() {
            u32::from(c - b'0')
        } else {
            u32::from(c - b'A') + 10
        };
        let scale = if number >= 10 { 100 } else { 10 };
        remainder = (remainder * scale + number) % 97;
    }
    remainder == 1
}

/// Every step: the weighted sum of the digits from the first, modulo the
/// modulus, remapped, equals the number at `at`.
pub fn weighted(steps: &[Step], digits: &[u8]) -> bool {
    steps.iter().all(|step| {
        let width = step.width();
        let Some(check) = digits.get(step.at..step.at + width) else {
            return false;
        };
        let Some(weighed) = digits.get(..step.weights.len()) else {
            return false;
        };
        let sum: u64 = weighed
            .iter()
            .zip(&step.weights)
            .map(|(&d, &w)| u64::from(d) * u64::from(w))
            .sum();
        let remainder = (sum % u64::from(step.modulus)) as u32;
        let expected = step.remap.get(&remainder).copied().unwrap_or(remainder);
        let found = check.iter().fold(0u32, |n, &d| n * 10 + u32::from(d));
        !steps.is_empty() && found == expected
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn step(weights: &[u32], modulus: u32, remap: &[(u32, u32)], at: usize) -> Step {
        Step {
            weights: weights.to_vec(),
            modulus,
            remap: remap.iter().copied().collect::<BTreeMap<_, _>>(),
            at,
        }
    }

    /// A 10-digit ID with one check digit.
    fn ten() -> Vec<Step> {
        vec![step(&[2, 4, 10, 3, 5, 9, 4, 6, 8], 11, &[(10, 0)], 9)]
    }

    /// A 12-digit ID with two check digits, the second weighing the first.
    fn twelve() -> Vec<Step> {
        vec![
            step(&[7, 2, 4, 10, 3, 5, 9, 4, 6, 8], 11, &[(10, 0)], 10),
            step(&[3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8], 11, &[(10, 0)], 11),
        ]
    }

    /// An 11-digit ID whose last two digits are one check number.
    fn eleven() -> Vec<Step> {
        vec![step(&[9, 8, 7, 6, 5, 4, 3, 2, 1], 101, &[(100, 0)], 9)]
    }

    #[test]
    fn luhn_vectors() {
        assert!(luhn(&digits("4111 1111 1111 1111")));
        assert!(luhn(&digits("79927398713")));
        assert!(!luhn(&digits("4111111111111112")));
        assert!(!luhn(&digits("0")));
        assert!(!luhn(&[]));
    }

    #[test]
    fn mod97_vectors() {
        assert!(mod97("GB82WEST12345698765432"));
        assert!(mod97("gb82 west 1234 5698 7654 32"));
        assert!(!mod97("GB82WEST12345698765433"));
        assert!(!mod97("GB82"));
    }

    #[test]
    fn weighted_vectors() {
        // Computed apart from this code.
        assert!(weighted(&ten(), &digits("1234567894")));
        assert!(!weighted(&ten(), &digits("1234567895")));
        assert!(weighted(&twelve(), &digits("501234567802")));
        assert!(!weighted(&twelve(), &digits("501234567803")));
        assert!(!weighted(&twelve(), &digits("501234567812")));
        assert!(weighted(&eleven(), &digits("112-233-445 95")));
        assert!(!weighted(&eleven(), &digits("112-233-445 96")));
    }

    #[test]
    fn a_value_too_short_for_the_steps_fails() {
        // A regex of 9 to 12 digits, steps for 12, 10 digits in.
        for short in ["5012345678", "", "5"] {
            assert!(!weighted(&twelve(), &digits(short)), "{short:?}");
        }
        assert!(!weighted(&eleven(), &digits("1122334459")));
    }

    #[test]
    fn passes_takes_every_form() {
        assert!(passes(&Checksum::Named(Named::Luhn), "4111111111111111"));
        assert!(passes(
            &Checksum::Named(Named::Mod97),
            "GB82WEST12345698765432"
        ));
        assert!(passes(
            &Checksum::Weighted { weighted: ten() },
            "TAX 1234567894"
        ));
    }
}
