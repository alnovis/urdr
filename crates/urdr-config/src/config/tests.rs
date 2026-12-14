use super::*;

const CONFIG: &str = r#"
phone_region = "DE"
disable = ["iban"]
text = "rules-only"

[categories]
"shop.v1.Order.buyer.name" = "name"

[[category]]
name = "tax_id_10"
regex = 'TAX\s*(?P<value>\d{10})'
checksum = { weighted = [
  { weights = [2, 4, 10, 3, 5, 9, 4, 6, 8], modulus = 11, remap = { 10 = 0 }, at = 9 },
] }
canonical = "digits"

[[category]]
name = "tax_id_12"
regex = '\b\d{12}\b'
checksum = { weighted = [
  { weights = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8], modulus = 11, remap = { 10 = 0 }, at = 10 },
  { weights = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8], modulus = 11, remap = { 10 = 0 }, at = 11 },
] }
canonical = "digits"

[[category]]
name = "insurance"
regex = '\b\d{3}-\d{3}-\d{3} \d{2}\b'
checksum = { weighted = [
  { weights = [9, 8, 7, 6, 5, 4, 3, 2, 1], modulus = 101, remap = { 100 = 0 }, at = 9 },
] }

[[category]]
name = "member_card"
regex = '\b\d{16}\b'
checksum = "luhn"
class = "contact"

[[category]]
name = "name"
canonical = "lower"
"#;

fn problems(text: &str) -> Vec<String> {
    match Config::from_toml(text) {
        Err(ConfigError::Invalid(problems)) => problems,
        other => panic!("invalid expected: {other:?}"),
    }
}

fn profile(extra: &str) -> Profile {
    Profile::from_toml(&format!("key = '^[0-9]+$'\nexample = \"1\"\n{extra}")).unwrap()
}

#[test]
fn a_full_config_loads() {
    let config = Config::from_toml(CONFIG).unwrap();
    assert_eq!(config.phone_region.as_deref(), Some("DE"));
    assert_eq!(config.disable, ["iban"]);
    assert_eq!(config.text, Some(TextMode::RulesOnly));
    assert_eq!(config.custom.len(), 5);
    let name = &config.custom[4];
    assert_eq!(
        (name.canonical, name.class),
        (Canonical::Lower, Class::Credential)
    );
    assert_eq!(
        config.custom[3].checksum,
        Some(Checksum::Named(Named::Luhn))
    );
    assert_eq!(config.custom[3].class, Class::Contact);
    let Some(Checksum::Weighted { weighted }) = &config.custom[1].checksum else {
        panic!("weighted expected");
    };
    assert_eq!(weighted[1].remap, BTreeMap::from([(10, 0)]));
}

#[test]
fn the_check_number_is_as_wide_as_its_largest_value() {
    let step = |modulus, remap: &[(u32, u32)]| Step {
        weights: vec![1],
        modulus,
        remap: remap.iter().copied().collect(),
        at: 1,
    };
    assert_eq!(step(11, &[(10, 0)]).width(), 1);
    assert_eq!(step(11, &[]).width(), 2);
    assert_eq!(step(101, &[(100, 0)]).width(), 2);
    assert_eq!(step(10, &[]).width(), 1);
}

#[test]
fn names_are_shaped_unique_and_not_reserved() {
    let found = problems(
        r#"
[[category]]
name = "Tax-ID"
[[category]]
name = "email"
[[category]]
name = "start"
[[category]]
name = "local"
[[category]]
name = "local"
"#,
    );
    assert_eq!(
        found,
        [
            "category 'Tax-ID': a name is a lower-case letter, then up to 31 lower-case letters, digits or '_'",
            "category 'email': name 'email' is reserved by urdr (a built-in category or an output mark); rename the category",
            "category 'start': name 'start' is reserved by urdr (a built-in category or an output mark); rename the category",
            "category 'local': declared twice",
        ]
    );
}

#[test]
fn detectors_and_checksums_are_checked_at_load() {
    let found = problems(
        r#"
[[category]]
name = "a"
checksum = "luhn"

[[category]]
name = "b"
regex = '(?P<label>TAX)\s*(?P<value>\d+)'

[[category]]
name = "c"
regex = '(?P<id>\d{9})'
checksum = { weighted = [
  { weights = [], modulus = 1, remap = { 1 = 0 }, at = 9 },
  { weights = [1, 1, 1], modulus = 11, at = 2 },
] }

[[category]]
name = "d"
regex = '('
checksum = { weighted = [{ weights = [], modulus = 10, at = 1 }] }

[[category]]
name = "e"
regex = '\d{9}'
checksum = { weighted = [] }
"#,
    );
    // A wrong group name still bounds the length; steps are checked under
    // a regex that does not compile too.
    assert_eq!(
        found[..4],
        [
            "category 'a': a checksum needs a regex: it checks what the regex matched",
            "category 'b': regex group 'label': the only named group a category takes is 'value'",
            "category 'c': regex group 'id': the only named group a category takes is 'value'",
            "category 'c': checksum step 1: no weights",
        ]
    );
    assert_eq!(
        found[4..8],
        [
            "category 'c': checksum step 1: modulus must be 2 or more",
            "category 'c': checksum step 1: remap key 1 never occurs: a sum modulo 1 is below it",
            "category 'c': checksum step 1: the check number ends at digit 10, but the regex matches at most 9 characters",
            "category 'c': checksum step 2: 3 weights reach the check digit at 2",
        ]
    );
    assert!(found[8].starts_with("category 'd': regex does not compile"));
    assert_eq!(
        found[9..],
        [
            "category 'd': checksum step 1: no weights",
            "category 'e': checksum: 'weighted' has no step",
        ]
    );
}

#[test]
fn the_length_bound_counts_characters() {
    assert_eq!(longest_match(r"\d{9}"), Some(9));
    assert_eq!(longest_match(r"\b\d{3}-\d{3}-\d{3} \d{2}\b"), Some(14));
    assert_eq!(longest_match(r"TAX\s*(?P<value>\d{10})"), None);
    assert_eq!(longest_match(r"\p{L}{3}\d{9}"), None);
}

#[test]
fn an_unbounded_regex_skips_the_length_check() {
    Config::from_toml(
        r#"
[[category]]
name = "long"
regex = '\d+'
checksum = { weighted = [{ weights = [1], modulus = 10, at = 30 }] }
"#,
    )
    .unwrap();
}

#[test]
fn malformed_values_fail_to_parse() {
    for bad in [
        "[[category]]\nname = \"a\"\nregex = 'x'\nchecksum = \"crc\"",
        "[[category]]\nname = \"a\"\nregex = 'x'\nchecksum = { weighted = [{ weights = [1], modulus = 10, remap = { x = 0 }, at = 1 }] }",
        "[[category]]\nname = \"a\"\ncanonical = \"upper\"",
        "[[category]]\nname = \"a\"\nclass = \"secret\"",
        "text = \"none\"",
        "[categories]\n\"a..b\" = \"name\"",
        "unknown = 1",
    ] {
        assert!(
            matches!(Config::from_toml(bad), Err(ConfigError::Toml(_))),
            "{bad}"
        );
    }
}

#[test]
fn only_detectors_can_be_turned_off() {
    assert_eq!(
        problems(r#"disable = ["opaque", "key", "ipv4", "card"]"#),
        [
            "disable: 'opaque' cannot be turned off: it is the last net for values nobody configured",
            "disable: 'key' is a rule, not a detector",
            "disable: 'ipv4' is not a built-in category",
        ]
    );
}

#[test]
fn region_and_field_categories_are_checked() {
    assert_eq!(
        problems(
            r#"
phone_region = "deu"
[categories]
"a" = "address"
"b" = "invalid"
"c" = "phone"
"#
        ),
        [
            "phone_region: 'deu' is not a two-letter region code",
            "categories: 'a': category 'address' is not declared",
            "categories: 'b': 'invalid' is an output mark, not a category",
        ]
    );
}

#[test]
fn a_profile_adds_categories_and_cannot_change_them() {
    let config = Config::from_toml(CONFIG).unwrap();
    let merged = config
        .categories_for(&profile(
            "[categories]\n\"shop.v1.Order.buyer.name\" = \"name\"\n\"order.email\" = \"email\"\n",
        ))
        .unwrap();
    assert_eq!(
        merged.keys().map(Path::as_str).collect::<Vec<_>>(),
        ["order.email", "shop.v1.Order.buyer.name"]
    );
    assert_eq!(
        config
            .categories_for(&profile(
                "[categories]\n\"shop.v1.Order.buyer.name\" = \"tax_id_10\"\n\"x\" = \"street\"\n"
            ))
            .unwrap_err(),
        [
            "categories: 'shop.v1.Order.buyer.name' is 'name' in config.toml and 'tax_id_10' in the profile; a profile can add a category, not change one",
            "categories: 'x': category 'street' is not declared",
        ]
    );
}

#[test]
fn the_stricter_text_mode_applies() {
    let strict = Config::from_toml("text = \"rules-only\"").unwrap();
    let open = Config::default();
    let full = profile("text = \"full\"");
    let rules = profile("text = \"rules-only\"");
    let unset = profile("");
    assert_eq!(strict.text_for(&full), TextMode::RulesOnly);
    assert_eq!(strict.text_for(&unset), TextMode::RulesOnly);
    assert_eq!(open.text_for(&rules), TextMode::RulesOnly);
    assert_eq!(open.text_for(&unset), TextMode::Full);
}

#[test]
fn the_stricter_quoted_values_apply() {
    let strict = Config::from_toml("quoted_values = \"hidden\"").unwrap();
    let open = Config::default();
    let shown = profile("quoted_values = \"shown\"");
    let hidden = profile("quoted_values = \"hidden\"");
    let unset = profile("");
    assert_eq!(strict.quoted_values_for(&shown), QuotedValues::Hidden);
    assert_eq!(strict.quoted_values_for(&unset), QuotedValues::Hidden);
    assert_eq!(open.quoted_values_for(&hidden), QuotedValues::Hidden);
    assert_eq!(open.quoted_values_for(&unset), QuotedValues::Shown);
    assert!(Config::from_toml("quoted_values = \"masked\"").is_err());
}

#[test]
fn a_profile_takes_allow_paths() {
    let profile = profile("allow = [\"trace_id\", \"body.items[].sku\", \"limits.*.used\"]\n");
    assert_eq!(profile.allow.len(), 3);
    assert!(Profile::from_toml("key = '^1$'\nexample = \"1\"\nallow = [\"a[]b\"]\n").is_err());
}
