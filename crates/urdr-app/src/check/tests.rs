use super::*;

const RULES: &str = r#"
[[rule]]
service = "crm"
match = '^stored'
bind = "follows"
outcome = "note"
label = "stored"
"#;

/// The profile `head` with a description, so a test sees only its own
/// findings.
fn run(config: &str, head: &str) -> Checked {
    run_bare(config, &format!("description = \"a test profile\"\n{head}"))
}

fn run_bare(config: &str, head: &str) -> Checked {
    let config = Config::from_toml(config).unwrap();
    let profile = Profile::from_toml(&format!("{head}\n{RULES}")).unwrap();
    check(&config, &profile)
}

fn phone_profile(example: &str) -> String {
    format!("key = '^[+0-9 ]+$'\nexample = \"{example}\"\nkey_category = \"phone\"")
}

#[test]
fn a_plain_profile_has_nothing_to_say() {
    assert_eq!(
        run("", "key = '^[0-9]+$'\nexample = \"1042\""),
        Checked::default()
    );
}

#[test]
fn a_profile_without_a_description_is_a_warning() {
    let checked = run_bare("", "key = '^[0-9]+$'\nexample = \"1042\"");
    assert!(checked.problems.is_empty());
    assert_eq!(
        checked.warnings,
        ["no description; the model chooses profiles by it"]
    );
}

#[test]
fn key_category_must_name_a_usable_category() {
    let cases = [
        (
            "opaque",
            "key_category: opaque is a fallback, not a key category; describe the key with a config category",
        ),
        (
            "key",
            "key_category: 'key' is an output mark, not a category",
        ),
        (
            "customer",
            "key_category: category 'customer' is not declared",
        ),
    ];
    for (category, expected) in cases {
        let head = format!("key = '^.+$'\nexample = \"x\"\nkey_category = \"{category}\"");
        assert_eq!(run("", &head).problems, [expected], "{category}");
    }
    let off = run(
        "disable = [\"email\"]",
        "key = '^.+$'\nexample = \"a@b.co\"\nkey_category = \"email\"",
    );
    assert_eq!(
        off.problems,
        ["key_category: built-in category 'email' is turned off in config.toml"]
    );
}

#[test]
fn the_example_must_pass_the_category_detector() {
    let checked = run(
        "",
        "key = '^.+$'\nexample = \"not-an-email\"\nkey_category = \"email\"",
    );
    assert_eq!(
        checked.problems,
        ["key_category: example 'not-an-email' does not pass the email detector"]
    );
    assert!(
        run(
            "",
            "key = '^.+$'\nexample = \"a@b.co\"\nkey_category = \"email\""
        )
        .problems
        .is_empty()
    );
}

#[test]
fn a_config_category_with_a_value_group_checks_its_checksum() {
    let config = r#"
[[category]]
name = "tax_id"
regex = 'TAX\s*(?P<value>[0-9]{10})'
checksum = { weighted = [{ weights = [2, 4, 10, 3, 5, 9, 4, 6, 8], modulus = 11, remap = { 10 = 0 }, at = 9 }] }
class = "contact"
"#;
    let head = |example: &str| {
        format!("key = '^[0-9]+$'\nexample = \"{example}\"\nkey_category = \"tax_id\"")
    };
    assert_eq!(run(config, &head("1234567894")), Checked::default());
    assert_eq!(
        run(config, &head("1234567895")).problems,
        ["key_category: example '1234567895' does not pass the tax_id detector"]
    );
}

#[test]
fn a_sensitive_key_describes_the_canonical_form() {
    // The user writes the number as they like; urdr searches by its E.164
    // form, so that is the form the key must describe.
    let written = "key = '^\\+49 [0-9 ]+$'\nexample = \"+49 30 1234567\"\nkey_category = \"phone\"";
    assert_eq!(
        run("", written).problems,
        [
            "key_category: example '+49 30 1234567' in canonical form '+49301234567' does not match key ^\\+49 [0-9 ]+$; for a key_category the key describes the canonical form"
        ]
    );
    let canonical =
        "key = '^\\+[0-9]{10,15}$'\nexample = \"+49301234567\"\nkey_category = \"phone\"";
    assert!(run("", canonical).problems.is_empty());
}

#[test]
fn a_phone_example_must_canonicalize() {
    // With a region the example must parse; without one a national number
    // gives a digit string, which is only a warning.
    assert_eq!(
        run("phone_region = \"DE\"", &phone_profile("03012345678")).problems,
        Vec::<String>::new()
    );
    assert_eq!(
        run("phone_region = \"DE\"", &phone_profile("030 12")).problems,
        [
            "key_category: example '030 12' does not pass the phone detector",
            "key_category: example '030 12' does not parse as a phone number of region DE, so the key's token would not match the number in messages",
        ]
    );
    let national = run("", &phone_profile("030 123 4567"));
    assert!(national.problems.is_empty(), "{national:?}");
    assert_eq!(
        national.warnings,
        [
            "key_category: example '030 123 4567' has no country code and config.toml sets no phone_region; the key's token is a digit string, not E.164, and differs from the same number written with +"
        ]
    );
    assert_eq!(
        run("", &phone_profile("+49 30 12345678")),
        Checked::default()
    );
}

#[test]
fn a_credential_key_cannot_start_locally_yet() {
    let checked = run(
        "",
        "key = '^[0-9 ]+$'\nexample = \"4111 1111 1111 1111\"\nkey_category = \"card\"",
    );
    assert!(checked.problems.is_empty(), "{checked:?}");
    assert_eq!(
        checked.warnings,
        [
            "key_category: 'card' is a credential: the key is asked only on a server page, which local mode gets in v1.x; this profile cannot start locally yet"
        ]
    );
}

#[test]
fn a_sensitive_looking_example_without_key_category_is_a_warning() {
    let checked = run("", "key = '^.+$'\nexample = \"bob@example.com\"");
    assert_eq!(
        checked.warnings,
        [
            "example: 'bob@example.com' looks like email; a sensitive key declares key_category = \"email\""
        ]
    );
    // A UUID order key is opaque, which is no key category: nothing to say.
    let uuid = run(
        "",
        "key = '^.+$'\nexample = \"123e4567-e89b-12d3-a456-426614174000\"",
    );
    assert_eq!(uuid, Checked::default());
}

#[test]
fn a_checksum_over_an_unbounded_regex_is_a_warning() {
    let category = |regex: &str| {
        format!(
            "[[category]]\nname = \"tax_id\"\nregex = '{regex}'\n\
             checksum = {{ weighted = [{{ weights = [2, 4, 10, 3, 5, 9, 4, 6, 8], modulus = 11, at = 9 }}] }}\n"
        )
    };
    let profile = "key = '^[0-9]+$'\nexample = \"1042\"";
    assert_eq!(
        run(&category("[0-9][0-9 ]*[0-9]"), profile).warnings,
        [
            "category 'tax_id': its regex has no length limit; after a failed checksum, candidates are tried up to 32 groups long"
        ]
    );
    assert!(
        run(&category("[0-9][0-9 ]{9,12}[0-9]"), profile)
            .warnings
            .is_empty()
    );
    assert!(
        run(&category(r"TAX\s*(?P<value>[0-9]{11})"), profile)
            .warnings
            .is_empty()
    );
}

#[test]
fn service_values_without_services_or_fields_have_no_effect() {
    let head = |extra: &str| {
        format!(
            "key = '^[0-9]+$'\nexample = \"1042\"\nallow = [\"version\"]\nservice_values = [\"version\"]\n{extra}"
        )
    };
    assert_eq!(run("", &head("")), Checked::default());
    assert_eq!(
        run("", &head("layout = [\"services\"]")),
        Checked::default()
    );
    assert_eq!(
        run("", &head("layout = [\"trace\"]")).warnings,
        ["service_values has no effect: layout has no services"]
    );
    let rules_only =
        "service_values has no effect: text is \"rules-only\", so no field reaches output";
    assert_eq!(
        run("", &head("text = \"rules-only\"")).warnings,
        [rules_only]
    );
    assert_eq!(
        run("text = \"rules-only\"", &head("")).warnings,
        [rules_only]
    );
}

/// A profile whose first rule reads `buyer.phone` into group `phone` of
/// type `typed` (none when empty), with `extra` after the key.
fn reading_phone(typed: &str, extra: &str) -> String {
    let types = if typed.is_empty() {
        String::new()
    } else {
        format!("[types]\nphone = {typed}\n")
    };
    format!(
        "key = '^[0-9]+$'\nexample = \"1042\"\n{extra}\n{types}\
         [[rule]]\nservice = \"crm\"\nmatch = '^called'\nbind = \"follows\"\noutcome = \"note\"\n\
         label = \"called\"\nfields.phone = {{ field = \"buyer.phone\" }}\n"
    )
}

#[test]
fn a_group_reading_a_protected_field_is_typed_by_its_category() {
    let config = "[categories]\n\"buyer.phone\" = \"phone\"";
    let warned = |typed: &str| run(config, &reading_phone(typed, "")).warnings;
    assert_eq!(
        warned("\"text\""),
        [
            "rule 1 fields.phone: reads buyer.phone, which category phone protects, but the group is typed text: the report shows it so while the message card shows a token; type it { category = \"phone\" }"
        ]
    );
    assert!(warned("\"int\"")[0].contains("the group is typed int:"));
    assert!(warned("{ category = \"email\" }")[0].contains("the group is typed category email:"));
    // Its own category, or no type, which never reaches the report.
    assert!(warned("{ category = \"phone\" }").is_empty());
    assert!(warned("").is_empty());
    // A category of the profile counts as one of config.toml.
    let own = run(
        "",
        &reading_phone("\"text\"", "[categories]\n\"buyer.phone\" = \"phone\""),
    );
    assert_eq!(own.warnings.len(), 1, "{:?}", own.warnings);
    // Only a path written as the category's is seen: no warning proves
    // nothing.
    assert!(
        run(
            "[categories]\n\"*.phone\" = \"phone\"",
            &reading_phone("\"text\"", "")
        )
        .warnings
        .is_empty()
    );
}

#[test]
fn a_link_reading_a_protected_field_is_named_whatever_its_type() {
    let profile = reading_phone(
        "{ category = \"phone\" }",
        "links = [{ group = \"phone\", profile = \"calls\" }]",
    );
    let checked = run("[categories]\n\"buyer.phone\" = \"phone\"", &profile);
    assert_eq!(
        checked.warnings,
        [
            "rule 1 fields.phone: reads buyer.phone, which category phone protects, and group phone is a link: the link prints its value as a key of the target profile"
        ]
    );
}

#[test]
fn a_gaps_value_reading_a_protected_field_is_named_whatever_its_type() {
    let config = "[categories]\n\"buyer.phone\" = \"phone\"";
    let gaps = "\n[[check]]\nkind = \"gaps\"\nvalue = \"phone\"\n";
    let warning = "rule 1 fields.phone: reads buyer.phone, which category phone protects, and group phone is the value of check 1 (gaps): the missing ranges print numbers between its values";
    let warned = |typed: &str| run(config, &format!("{}{gaps}", reading_phone(typed, ""))).warnings;
    // Its own category does not cover the ranges.
    assert_eq!(warned("{ category = \"phone\" }"), [warning]);
    let int = warned("\"int\"");
    assert_eq!(int.len(), 2, "{int:?}");
    assert_eq!(int[0], warning);
    assert!(int[1].contains("the group is typed int:"));
}

#[test]
fn config_and_profile_together() {
    let checked = run(
        "disable = [\"iban\", \"ip\"]\ntext = \"rules-only\"",
        "key = '^[0-9]+$'\nexample = \"1042\"\ntext = \"full\"\n[categories]\n\"buyer.name\" = \"name\"",
    );
    assert_eq!(
        checked.problems,
        ["categories: 'buyer.name': category 'name' is not declared"]
    );
    assert_eq!(
        checked.warnings,
        [
            "categories turned off in config.toml: iban, ip",
            "text: \"full\" has no effect: config.toml sets \"rules-only\"",
        ]
    );
}
