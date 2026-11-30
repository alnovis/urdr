use base64::engine::general_purpose::STANDARD as PADDED;
use serde_json::json;

use super::*;

fn t(s: &str) -> Tree<NormText> {
    Tree::Text(NormText::new(s))
}

fn decoded(layer: Layer, original: &str, inner: Tree<NormText>) -> Tree<NormText> {
    Tree::Decoded {
        layer,
        original: NormText::new(original),
        decoded: Box::new(inner),
    }
}

/// Decodes `input` and checks that no text left in the result decodes again.
fn check(input: &str) -> Parsed {
    let parsed = text(input);
    for leaf in parsed.tree.texts() {
        assert_eq!(text(leaf).tree, t(leaf), "decodes again: {leaf:?}");
    }
    parsed
}

fn count_opaque(tree: &Tree<NormText>, reason: OpaqueReason) -> usize {
    match tree {
        Tree::Opaque { reason: r, .. } => usize::from(*r == reason),
        Tree::Object(entries) => entries.iter().map(|(_, v)| count_opaque(v, reason)).sum(),
        Tree::Array(items) | Tree::Join(items) => {
            items.iter().map(|i| count_opaque(i, reason)).sum()
        }
        Tree::Decoded { decoded, .. } => count_opaque(decoded, reason),
        Tree::Text(_) | Tree::Number(_) | Tree::Bool(_) | Tree::Null => 0,
    }
}

/// The decoding primitives, apart from which strings are tried.
mod algorithms {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        let vectors = [
            ("", ""),
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYg==", "foob"),
            ("Zm9vYmE=", "fooba"),
            ("Zm9vYmFy", "foobar"),
        ];
        for (encoded, plain) in vectors {
            assert_eq!(base64_decoded(encoded).as_deref(), Some(plain.as_bytes()));
            let unpadded = encoded.trim_end_matches('=');
            assert_eq!(base64_decoded(unpadded).as_deref(), Some(plain.as_bytes()));
        }
    }

    #[test]
    fn base64_padding_must_complete_a_quantum() {
        assert_eq!(base64_decoded("Zm9vYg="), None);
        assert_eq!(base64_decoded("Zm9vY==="), None);
        assert_eq!(base64_decoded("Zm9vY"), None);
    }

    #[test]
    fn base64_trailing_bits_must_be_zero() {
        assert_eq!(base64_decoded("Zm9vYh=="), None);
        assert_eq!(base64_decoded("Zh"), None);
    }

    #[test]
    fn base64_alphabets_are_never_mixed() {
        assert_eq!(
            base64_decoded("-_-_").as_deref(),
            Some(&[0xfb, 0xff, 0xbf][..])
        );
        assert_eq!(
            base64_decoded("+/+/").as_deref(),
            Some(&[0xfb, 0xff, 0xbf][..])
        );
        assert_eq!(base64_decoded("+_+_"), None);
    }

    #[test]
    fn percent_decoding_is_all_or_nothing() {
        assert_eq!(percent_decoded("a%41"), Some(Some("aA".into())));
        assert_eq!(percent_decoded("a+b%20c"), Some(Some("a+b c".into())));
        assert_eq!(percent_decoded("100%"), None);
        assert_eq!(percent_decoded("plain"), None);
        assert_eq!(percent_decoded("%41%4"), Some(None));
        assert_eq!(percent_decoded("%41%zz"), Some(None));
        assert_eq!(percent_decoded("%FF"), Some(None));
    }

    #[test]
    fn unescape_resolves_json_escapes() {
        let bs = "\\";
        let pair = [bs, "ud83d", bs, "ude00"].concat();
        assert_eq!(
            unescape(&format!("{bs}\"a{bs}\" {pair}")).as_deref(),
            Some("\"a\" \u{1F600}")
        );
        let lone = [bs, "ud83d x"].concat();
        assert_eq!(unescape(&lone).as_deref(), Some("\u{FFFD} x"));
        assert_eq!(
            unescape(&format!("{bs}\"{bs}n{bs}t{bs}{bs}")).as_deref(),
            Some("\"\n\t\\")
        );
        assert_eq!(unescape(r"C:\users\new"), None);
    }

    #[test]
    fn unescape_resolves_bytes_that_spell_non_ascii_utf8() {
        // Protobuf text writes non-ASCII as octal bytes, C as \x bytes.
        assert_eq!(
            unescape(r#"user: "\320\234\320\221 \342\204\226 47""#).as_deref(),
            Some("user: \"\u{41c}\u{411} \u{2116} 47\"")
        );
        assert_eq!(
            unescape(r"name \xd0\x9c\xd0\x91").as_deref(),
            Some("name \u{41c}\u{411}")
        );
        // Escaped quotes and octal bytes in one text.
        assert_eq!(
            unescape(r#"a \"b\" \320\234"#).as_deref(),
            Some("a \"b\" \u{41c}")
        );
        // ASCII bytes alone change nothing; bytes that are not UTF-8 stay.
        assert_eq!(unescape(r"C:\123\x41"), None);
        assert_eq!(unescape(r"\377\376"), None);
        // Each run of escapes is judged apart: a binary field does not
        // keep the name next to it escaped.
        assert_eq!(
            unescape(r#"sign: "\377\376\001" name: "\320\234\320\221""#).as_deref(),
            Some("sign: \"\\377\\376\\001\" name: \"\u{41c}\u{411}\"")
        );
    }

    #[test]
    fn json_at_takes_structures_and_reports_what_it_read() {
        let (found, read) = json_at(r#"{"a":{"b":[1,{"c":2}]}} tail"#);
        assert_eq!(found.map(|(_, len)| len), Some(23));
        assert_eq!(read, 23);
        assert!(json_at(r#"[{"a":1}]"#).0.is_some());
        assert!(json_at("[1, 2]").0.is_none());
        let broken = r#"{"a":1, "b": tru"#;
        let (found, read) = json_at(broken);
        assert!(found.is_none());
        assert!(read > 0 && read <= broken.len());
        let (found, read) = json_at("{\"a\":\n\"x\" x}");
        assert!(found.is_none());
        assert_eq!(read, 11);
    }
}

mod candidates {
    use super::*;

    #[test]
    fn plain_text_stays_text() {
        assert_eq!(
            check("order 42 stored in 15 ms").tree,
            t("order 42 stored in 15 ms")
        );
    }

    #[test]
    fn json_inside_text() {
        assert_eq!(
            check(r#"order {"user":{"id":"u-1"}} done"#).tree,
            Tree::Join(vec![
                t("order "),
                decoded(
                    Layer::Json,
                    r#"{"user":{"id":"u-1"}}"#,
                    Tree::Object(vec![(
                        "user".into(),
                        Tree::Object(vec![("id".into(), t("u-1"))]),
                    )]),
                ),
                t(" done"),
            ])
        );
    }

    #[test]
    fn json_arrays_and_broken_json() {
        assert_eq!(
            check(r#"items [{"sku":"a"}]"#).tree,
            Tree::Join(vec![
                t("items "),
                decoded(
                    Layer::Json,
                    r#"[{"sku":"a"}]"#,
                    Tree::Array(vec![Tree::Object(vec![("sku".into(), t("a"))])]),
                ),
            ])
        );
        assert_eq!(check(r#"cut {"a": "b"#).tree, t(r#"cut {"a": "b"#));
    }

    #[test]
    fn scalars_and_flat_arrays_are_not_json_payloads() {
        assert_eq!(
            check("retry [1, 2] after 5 \"s\"").tree,
            t("retry [1, 2] after 5 \"s\"")
        );
    }

    #[test]
    fn escapes_inside_json_strings_are_not_a_layer() {
        assert_eq!(
            check(r#"{"msg":"say \"hi\""}"#).tree,
            decoded(
                Layer::Json,
                r#"{"msg":"say \"hi\""}"#,
                Tree::Object(vec![("msg".into(), t("say \"hi\""))]),
            )
        );
    }

    #[test]
    fn escaped_json_is_unescaped_then_parsed() {
        assert_eq!(
            check(r#"payload={\"a\":\"b\"}"#).tree,
            decoded(
                Layer::Escape,
                r#"payload={\"a\":\"b\"}"#,
                Tree::Join(vec![
                    t("payload="),
                    decoded(
                        Layer::Json,
                        r#"{"a":"b"}"#,
                        Tree::Object(vec![("a".into(), t("b"))]),
                    ),
                ]),
            )
        );
    }

    #[test]
    fn backslashes_without_escaped_quotes_stay() {
        assert_eq!(
            check(r"read C:\users\new\data").tree,
            t(r"read C:\users\new\data")
        );
    }

    #[test]
    fn url_encoding() {
        assert_eq!(
            check("GET /a?q=%D0%B8+x HTTP").tree,
            Tree::Join(vec![
                t("GET "),
                decoded(Layer::Url, "/a?q=%D0%B8+x", t("/a?q=\u{438}+x")),
                t(" HTTP"),
            ])
        );
    }

    #[test]
    fn the_unicode_step_runs_after_every_layer() {
        // A zero-width space appears only after URL decoding, and goes.
        assert_eq!(
            check("a%E2%80%8Bb").tree,
            decoded(Layer::Url, "a%E2%80%8Bb", t("ab"))
        );
    }

    #[test]
    fn a_bad_url_stretch_is_opaque_whole() {
        for bad in ["%FFx", "%41%4x", "a%41%zz"] {
            assert_eq!(
                check(&format!("name {bad}")).tree,
                Tree::Join(vec![
                    t("name "),
                    Tree::Opaque {
                        reason: OpaqueReason::Unparsed(Layer::Url),
                        original: bad.into(),
                    },
                ]),
                "{bad}"
            );
        }
    }

    #[test]
    fn rfc4648_vectors_under_the_length_threshold() {
        // Eight characters without padding are tried, six are not.
        assert_eq!(
            check("x Zm9vYmFy").tree,
            Tree::Join(vec![
                t("x "),
                decoded(Layer::Base64, "Zm9vYmFy", t("foobar")),
            ])
        );
        assert_eq!(check("x Zm9vYg== y").tree, t("x Zm9vYg== y"));
    }

    #[test]
    fn base64_runs_start_after_equals_not_after_dots() {
        let encoded = PADDED.encode("user@example.com");
        assert_eq!(
            check(&format!("token={encoded};")).tree,
            Tree::Join(vec![
                t("token="),
                decoded(Layer::Base64, &encoded, t("user@example.com")),
                t(";"),
            ])
        );
        // After a dot a run is part of a dotted word, not a token.
        assert_eq!(check("x.Zm9vYmFy").tree, t("x.Zm9vYmFy"));
    }

    #[test]
    fn an_invalid_base64_run_stays_whole() {
        // Mixed alphabets, a broken padding, nonzero trailing bits.
        for bad in ["Zm9v+mFy_mFy", "Zm9vYmFyYg=", "Zm9vYmFyYh=="] {
            assert_eq!(check(&format!("v {bad}")).tree, t(&format!("v {bad}")));
        }
    }

    #[test]
    fn base64_to_binary_stays_text_and_keeps_its_printable_runs() {
        let parsed = check("NullPointerException in OrderServiceImpl");
        assert_eq!(parsed.tree, t("NullPointerException in OrderServiceImpl"));
        assert_eq!(parsed.binary.len(), 2);
        let blob = PADDED.encode(b"\x00\x01\x02phone +79135551234\xff\xfe");
        let parsed = check(&format!("blob {blob}"));
        assert_eq!(parsed.tree, t(&format!("blob {blob}")));
        assert_eq!(parsed.binary, [vec!["phone +79135551234".to_string()]]);
    }

    #[test]
    fn the_original_stays_in_the_raw_tree() {
        let encoded = PADDED.encode("a@b.co x");
        let Tree::Decoded { original, .. } = text(&encoded).tree else {
            panic!("decoded expected");
        };
        assert_eq!(original, encoded);
    }

    #[test]
    fn past_depth_three_a_candidate_is_opaque() {
        let one = PADDED.encode("user@example.com");
        let two = PADDED.encode(&one);
        let three = PADDED.encode(&two);
        let four = PADDED.encode(&three);
        assert_eq!(
            check(&four).tree,
            decoded(
                Layer::Base64,
                &four,
                decoded(
                    Layer::Base64,
                    &three,
                    decoded(
                        Layer::Base64,
                        &two,
                        Tree::Opaque {
                            reason: OpaqueReason::Depth,
                            original: one.into(),
                        },
                    ),
                ),
            )
        );
    }

    #[test]
    fn fields_are_one_object() {
        let fields = BTreeMap::from([
            ("a".to_string(), json!("x")),
            ("b\u{FF11}".to_string(), json!(1)),
        ]);
        assert_eq!(
            super::super::fields(&fields).tree,
            Tree::Object(vec![
                ("a".into(), t("x")),
                ("b1".into(), Tree::Number(1.into())),
            ])
        );
    }

    #[test]
    fn json_strings_of_a_value_are_decoded() {
        let fields = json!({"payload": "{\"a\":1}", "n": 7, "user": "u\u{FF11}"});
        assert_eq!(
            value(&fields).tree,
            Tree::Object(vec![
                ("n".into(), Tree::Number(7.into())),
                (
                    "payload".into(),
                    decoded(
                        Layer::Json,
                        "{\"a\":1}",
                        Tree::Object(vec![("a".into(), Tree::Number(1.into()))]),
                    ),
                ),
                ("user".into(), t("u1")),
            ])
        );
    }
}

/// Base64 only as a whole token or a URL path segment (found by the
/// property test of spelling variants: a run cut out of an email).
mod tokens {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    #[test]
    fn no_run_inside_an_email() {
        let email = "ICVAISNA.AAA1@AAAA.ORG";
        assert_eq!(
            check(&format!("value: {email} end")).tree,
            t(&format!("value: {email} end"))
        );
    }

    #[test]
    fn a_word_that_decodes_to_noise_stays_text() {
        // ICVAISNA decodes to " %@!#@".
        assert_eq!(check("value ICVAISNA end").tree, t("value ICVAISNA end"));
    }

    #[test]
    fn a_token_may_end_a_sentence_or_a_query_value() {
        let encoded = PADDED.encode("user@example.com");
        assert_eq!(
            check(&format!("blob {encoded}.")).tree,
            Tree::Join(vec![
                t("blob "),
                decoded(Layer::Base64, &encoded, t("user@example.com")),
                t("."),
            ])
        );
        assert_eq!(
            check(&format!("?a=1&b={encoded}&c=2")).tree,
            Tree::Join(vec![
                t("?a=1&b="),
                decoded(Layer::Base64, &encoded, t("user@example.com")),
                t("&c=2"),
            ])
        );
    }

    #[test]
    fn a_path_segment_of_base64url_decodes() {
        let encoded = URL_SAFE_NO_PAD.encode("ivan@mail.example");
        let link = format!("https://shop.example/unsubscribe/{encoded}?x=1");
        assert_eq!(
            check(&link).tree,
            Tree::Join(vec![
                t("https://shop.example/unsubscribe/"),
                decoded(Layer::Base64, &encoded, t("ivan@mail.example")),
                t("?x=1"),
            ])
        );
    }

    #[test]
    fn an_ordinary_path_stays_text() {
        let path = "GET /api/v1/ordersList/details/summary";
        let parsed = check(path);
        assert_eq!(parsed.tree, t(path));
        assert!(parsed.binary.is_empty());
    }
}

mod jwt {
    use super::*;

    fn segment(bytes: &[u8]) -> String {
        URL_SAFE.encode(bytes)
    }

    fn header() -> String {
        segment(br#"{"alg":"HS256","typ":"JWT"}"#)
    }

    fn token() -> String {
        format!(
            "{}.{}.{}",
            header(),
            segment(br#"{"sub":"user@example.com"}"#),
            segment(b"\x01\x02\x03signature\xff")
        )
    }

    fn header_tree() -> Tree<NormText> {
        Tree::Object(vec![("alg".into(), t("HS256")), ("typ".into(), t("JWT"))])
    }

    /// The parts of a JWT found as the whole of `input`.
    fn parts(input: &str) -> Vec<(NormText, Tree<NormText>)> {
        match check(input).tree {
            Tree::Decoded {
                layer: Layer::Jwt,
                decoded,
                ..
            } => match *decoded {
                Tree::Object(entries) => entries,
                other => panic!("object expected: {other:?}"),
            },
            other => panic!("jwt expected: {other:?}"),
        }
    }

    #[test]
    fn a_jwt_is_one_layer_with_three_parts() {
        let token = token();
        let signature = token.rsplit('.').next().unwrap().to_string();
        assert_eq!(
            check(&format!("Bearer {token}")).tree,
            Tree::Join(vec![
                t("Bearer "),
                decoded(
                    Layer::Jwt,
                    &token,
                    Tree::Object(vec![
                        ("header".into(), header_tree()),
                        (
                            "payload".into(),
                            Tree::Object(vec![("sub".into(), t("user@example.com"))]),
                        ),
                        (
                            "signature".into(),
                            Tree::Opaque {
                                reason: OpaqueReason::Binary,
                                original: signature.into(),
                            },
                        ),
                    ]),
                ),
            ])
        );
    }

    #[test]
    fn an_empty_signature_keeps_the_jwt() {
        let none = segment(br#"{"alg":"none"}"#);
        let parts = parts(&format!("{none}.{}.", segment(br#"{"sub":"x"}"#)));
        assert_eq!(parts[2], ("signature".into(), t("")));
    }

    #[test]
    fn damaged_parts_are_opaque_and_the_jwt_stays() {
        let h = header();
        let cases = [
            ("abcde", OpaqueReason::Unparsed(Layer::Base64)),
            (&*segment(b"hello"), OpaqueReason::Unparsed(Layer::Json)),
            (&*segment(b"\xff\xfe\xfd"), OpaqueReason::Binary),
        ];
        for (payload, reason) in cases {
            let parts = parts(&format!("{h}.{payload}.c2ln"));
            assert_eq!(
                parts[1].1,
                Tree::Opaque {
                    reason,
                    original: payload.into()
                },
                "{payload}"
            );
        }
        let parts = parts(&format!("{h}.{}.a", segment(b"{}")));
        assert_eq!(
            parts[2].1,
            Tree::Opaque {
                reason: OpaqueReason::Unparsed(Layer::Base64),
                original: "a".into()
            }
        );
    }

    #[test]
    fn dotted_names_and_more_segments_are_not_jwt() {
        assert_eq!(
            check("at com.example.OrderService.store").tree,
            t("at com.example.OrderService.store")
        );
        // Not a JWT, and its dotted segments are parts of one word, not
        // base64 tokens; long ones are left to the opaque detector.
        let five = format!("{}.YQ.YQ", token());
        assert_eq!(text(&five).tree.layers(), []);
    }

    #[test]
    fn a_jwt_is_found_inside_other_layers() {
        let token = token();
        let url = format!("/cb?x=%20&t={token}");
        assert_eq!(text(&url).tree.layers(), [Layer::Url, Layer::Jwt]);
        let inside = PADDED.encode(format!("token {token}"));
        assert_eq!(
            text(&inside).tree.layers()[..2],
            [Layer::Base64, Layer::Jwt]
        );
        let field = format!(r#"{{"auth":"{token}"}}"#);
        assert_eq!(text(&field).tree.layers()[..2], [Layer::Json, Layer::Jwt]);
        let both = PADDED.encode(&url);
        assert_eq!(
            text(&both).tree.layers()[..3],
            [Layer::Base64, Layer::Url, Layer::Jwt]
        );
    }

    #[test]
    fn a_jwt_below_the_depth_limit_is_opaque_whole() {
        let token = token();
        let deep = PADDED.encode(PADDED.encode(format!("/cb?x=%20&t={token}")));
        let tree = text(&deep).tree;
        assert_eq!(tree.layers(), [Layer::Base64, Layer::Base64, Layer::Url]);
        assert_eq!(count_opaque(&tree, OpaqueReason::Depth), 1);
    }
}

mod basic {
    use super::*;

    #[test]
    fn basic_credentials_are_one_layer_before_decoding() {
        // "user:pass", which no detector would catch once decoded.
        assert_eq!(
            check("Authorization: Basic dXNlcjpwYXNz").tree,
            Tree::Join(vec![
                t("Authorization: Basic "),
                decoded(Layer::Basic, "dXNlcjpwYXNz", t("user:pass")),
            ])
        );
        assert_eq!(
            text("auth=basic  dXNlcjpwYXNz").tree.layers(),
            [Layer::Basic]
        );
    }

    #[test]
    fn the_word_basic_alone_does_not_make_credentials() {
        // No colon inside, binary bytes, not base64, or a longer word.
        let no_colon = PADDED.encode("username");
        for input in [
            format!("basic {no_colon}"),
            "basic configuration".to_string(),
            "basic auth".to_string(),
            "nonbasic dXNlcjpwYXNz".to_string(),
        ] {
            assert!(
                !text(&input).tree.layers().contains(&Layer::Basic),
                "{input}"
            );
        }
    }
}

mod limits {
    use super::*;

    #[test]
    fn nodes_past_the_limit_are_opaque() {
        let many = format!("[{}{{}}]", "{},".repeat(MAX_NODES + 100));
        let tree = text(&many).tree;
        assert!(count_opaque(&tree, OpaqueReason::Limit) >= 100);
    }

    #[test]
    fn work_past_the_limit_is_opaque() {
        let long = "a".repeat(MAX_WORK + 1);
        let encoded = PADDED.encode(&long);
        assert_eq!(
            text(&encoded).tree,
            decoded(
                Layer::Base64,
                &encoded,
                Tree::Opaque {
                    reason: OpaqueReason::Limit,
                    original: long.into()
                }
            )
        );
    }

    #[test]
    fn odd_input_does_not_panic() {
        let bs = "\\";
        for input in [
            "%",
            "%%%",
            "=",
            "==",
            ".",
            "..",
            "a..",
            ".a.",
            "{",
            "[",
            "{\"",
            &[bs, "u"].concat(),
            &[bs, "ud83d", bs, "u"].concat(),
            &[bs, "\""].concat(),
            "\u{FF5B}\"a\":1\u{FF5D}",
            "eyJ.eyJ.",
            &"{\"a\":".repeat(500),
            &"[".repeat(500),
        ] {
            let _ = text(input);
        }
    }
}
