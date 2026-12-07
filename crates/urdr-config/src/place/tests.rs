use super::*;

const PROFILE: &str = r#"key = '^\d+$'
search = [{ contains = "{key}" }, { field = "order", equals = "{key}" }]

[categories]
"buyer.phone" = "phone"

[[rule]]
service = "checkout"
match = '(unclosed'
fields.order = { field = "attributes.id" }

[[rule]]
service = "email"
match = '(unclosed'
"#;

fn at(path: Vec<Step>) -> Option<(usize, usize)> {
    Positions::new(PROFILE).position(&Place::new("x", path))
}

// Check that a key points to its own start, and a key in an array of
// tables to that element's, so two rules with the same value differ.
#[test]
fn the_same_value_in_two_rules_has_two_positions() {
    assert_eq!(at(vec![key("key")]), Some((1, 1)));
    assert_eq!(
        at(vec![key("rule"), Step::Index(0), key("match")]),
        Some((9, 1))
    );
    assert_eq!(
        at(vec![key("rule"), Step::Index(1), key("match")]),
        Some((14, 1))
    );
}

// Check that a dotted key is one step per part, a quoted key with a dot is
// one step, and an inline array is indexed from 0.
#[test]
fn dotted_quoted_and_inline_keys_are_found() {
    assert_eq!(
        at(vec![
            key("rule"),
            Step::Index(0),
            key("fields"),
            key("order")
        ]),
        Some((10, 8))
    );
    assert_eq!(
        at(vec![key("categories"), key("buyer.phone")]),
        Some((5, 1))
    );
    assert_eq!(
        at(vec![key("search"), Step::Index(1), key("field")]),
        Some((2, 37))
    );
}

// Check that a missing field points to the element of the array that
// should hold it, not to the whole array: the parser spans an element of
// an array of tables as its header, `[[rule]]`. A path the file lacks from
// its first step, or an empty one, has no position.
#[test]
fn a_missing_field_points_to_its_own_element() {
    assert_eq!(at(vec![key("rule"), Step::Index(0)]), Some((7, 1)));
    assert_eq!(
        at(vec![key("rule"), Step::Index(1), key("bind")]),
        Some((12, 1))
    );
    assert_eq!(at(vec![key("expand"), key("field")]), None);
    assert_eq!(at(vec![]), None);
}

// Check that a file that does not parse has no positions, and that columns
// count characters.
#[test]
fn no_parse_no_position_and_columns_count_characters() {
    let broken = Positions::new("key = \n");
    assert_eq!(broken.position(&Place::new("key", vec![key("key")])), None);
    let text = "a = 1\nx = { \"\u{E9}\u{E9}\" = 1, b = 2 }\n";
    let positions = Positions::new(text);
    assert_eq!(
        positions.position(&Place::new("x", vec![key("x"), key("b")])),
        Some((2, 17))
    );
}

// Check that a problem prints as before places came: with its label, or
// as its text alone.
#[test]
fn a_problem_prints_its_label_and_text() {
    let labelled = Problem::new(Place::new("rule 2 match", vec![]), "unclosed group");
    assert_eq!(labelled.to_string(), "rule 2 match: unclosed group");
    let bare = Problem::new(Place::default(), "no description");
    assert_eq!(bare.to_string(), "no description");
}
