//! Label and column templates: text with `{name}` placeholders.

/// The names inside `{...}`, in order; an unclosed brace ends the scan.
pub fn placeholders(template: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            break;
        };
        names.push(&after[..end]);
        rest = &after[end + 1..];
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_names_in_order() {
        assert_eq!(placeholders("{key}_{till}_{seq}"), ["key", "till", "seq"]);
        assert_eq!(
            placeholders("warning {tag}:{code} {detail"),
            ["tag", "code"]
        );
        assert!(placeholders("no placeholders").is_empty());
    }
}
