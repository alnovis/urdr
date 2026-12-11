use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::*;
use crate::token::Widths;

fn tokens() -> Tokenizer {
    Tokenizer::new(b"master", [7; 8])
}

fn detectors(config: &str) -> Detectors {
    Detectors::new(&Config::from_toml(config).unwrap()).unwrap()
}

/// The scan of `text` after the Unicode step written out, tokens at 12 hex
/// digits.
fn out(detectors: &Detectors, text: &str, key: Option<&str>) -> String {
    let key = key.map(NormText::new);
    let scan = detectors.scan(&NormText::new(text), key.as_ref(), &tokens());
    let mut widths = Widths::default();
    for piece in &scan.pieces {
        if let Piece::Token(token) = piece {
            widths.add(token);
        }
    }
    scan.pieces
        .iter()
        .map(|piece| match piece {
            Piece::Text(text) => text.to_string(),
            Piece::Token(token) => widths.text(token).to_string(),
            Piece::Key => "<key>".into(),
        })
        .collect()
}

fn plain(text: &str) -> String {
    out(&detectors(""), text, None)
}

/// The token a value gets, written out.
fn token(category: &str, canonical: &str) -> String {
    let token = tokens().token(category, canonical);
    let mut widths = Widths::default();
    widths.add(&token);
    widths.text(&token).to_string()
}

fn jwt() -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256"}"#),
        URL_SAFE_NO_PAD.encode(br#"{"sub":"u-1"}"#),
        URL_SAFE_NO_PAD.encode(b"\x01\x02signature")
    )
}

mod categories {
    use super::*;

    #[test]
    fn jwt_whole() {
        let jwt = jwt();
        assert_eq!(
            plain(&format!("t={jwt};")),
            format!("t={};", token("jwt", &jwt))
        );
        let five = format!("{jwt}.YWJj.YWJj");
        assert!(!plain(&five).contains("<jwt:"));
    }

    #[test]
    fn bearer_and_basic_values() {
        let value = "abcDEF123456ghiJKL789";
        assert_eq!(
            plain(&format!("Authorization: Bearer {value}")),
            format!("Authorization: Bearer {}", token("bearer", value))
        );
        assert_eq!(
            plain("Authorization: Basic dXNlcjpwYXNz"),
            format!("Authorization: Basic {}", token("bearer", "dXNlcjpwYXNz"))
        );
        assert_eq!(plain("a basic configuration"), "a basic configuration");
        // A JWT after Bearer is a JWT.
        let jwt = jwt();
        assert_eq!(
            plain(&format!("Bearer {jwt}")),
            format!("Bearer {}", token("jwt", &jwt))
        );
    }

    #[test]
    fn connection_credentials_and_host() {
        assert_eq!(
            plain("dsn postgres://app:s3cret@db.internal:5432/orders?ssl=1"),
            format!(
                "dsn postgres://{}/orders?ssl=1",
                token("connection", "app:s3cret@db.internal:5432")
            )
        );
        assert_eq!(
            plain("redis://:pass@cache/0"),
            format!("redis://{}/0", token("connection", ":pass@cache"))
        );
    }

    #[test]
    fn secret_after_a_key_name() {
        assert_eq!(
            plain("login ok password=hunter2 next"),
            format!("login ok password={} next", token("secret", "hunter2"))
        );
        assert_eq!(
            plain(r#"{"db_password": "pw1", "x_api_key": "k1"}"#),
            format!(
                r#"{{"db_password": "{}", "x_api_key": "{}"}}"#,
                token("secret", "pw1"),
                token("secret", "k1")
            )
        );
        assert_eq!(plain("tokens 3 left"), "tokens 3 left");
    }

    #[test]
    fn a_person_after_a_personal_key_name() {
        // Quoted: the whole name, words and all; the canonical form is
        // lower case with single spaces.
        assert_eq!(
            plain(r#"fullName: "Ada  Lovelace" kind: "SALE""#),
            format!(
                r#"fullName: "{}" kind: "SALE""#,
                token("person", "ada lovelace")
            )
        );
        // By ending: compound names, the main form in logs.
        assert_eq!(
            plain(r#"{"customerLastName": "Lovelace", "passportNumber": "AB1234567"}"#),
            format!(
                r#"{{"customerLastName": "{}", "passportNumber": "{}"}}"#,
                token("person", "lovelace"),
                token("person", "ab1234567")
            )
        );
        // Unquoted: to a separator or the next key, all words of the name.
        assert_eq!(
            plain("payerName=Lovelace Ada shift=5"),
            format!("payerName={} shift=5", token("person", "lovelace ada"))
        );
        assert_eq!(
            plain("headPerson: Byron Ada King, dept: 7"),
            format!("headPerson: {}, dept: 7", token("person", "byron ada king"))
        );
        // An ending counts at the end of any word of the key.
        assert_eq!(
            plain(r#"customerLastNameOld: "Byron""#),
            format!(r#"customerLastNameOld: "{}""#, token("person", "byron"))
        );
        let d = detectors("");
        assert!(d.is_person_key("customer_last_name_old"));
        assert!(d.is_person_key("billingAddressLine"));
        assert!(!d.is_person_key("pinnedAt"));
        // Whole only: inside a longer name it means something else.
        assert_eq!(
            plain(r#"ipAddress: "lab" addressBook: "2""#),
            r#"ipAddress: "lab" addressBook: "2""#
        );
        // Bare `name` and `user` are no person keys; unset values stay.
        assert_eq!(
            plain(r#"name: "Milk" user: "Shop 7""#),
            r#"name: "Milk" user: "Shop 7""#
        );
        assert_eq!(plain("surname: null"), "surname: null");
    }

    #[test]
    fn person_keys_from_config_and_turning_the_category_off() {
        let more =
            detectors("person_keys = [\"courier_name\"]\nperson_key_endings = [\"nickname\"]");
        assert_eq!(
            out(&more, r#"courierName: "Oleg""#, None),
            format!(r#"courierName: "{}""#, token("person", "oleg"))
        );
        assert!(more.is_person_key("COURIER-NAME"));
        assert!(more.is_person_key("buyerNickname"));
        assert!(!more.is_person_key("mainCourierName"));
        let off = detectors("disable = [\"person\"]");
        assert_eq!(out(&off, r#"fullName: "Ada""#, None), r#"fullName: "Ada""#);
        assert!(!off.is_person_key("fullName"));
    }

    #[test]
    fn keys_of_one_domain_come_from_config() {
        const DOMAIN: &str = "person_keys = [\"operator\", \"cashier\"]\n\
                              person_key_endings = [\"inn\"]";
        let text =
            r#"operator: "Ada Byron" cashier=Ada Lovelace operatorInnToTransfer: "500100732259""#;
        // Without config: a role may hold a login, an id is a number.
        assert_eq!(out(&detectors(""), text, None), text);
        assert_eq!(
            out(&detectors(DOMAIN), text, None),
            format!(
                r#"operator: "{}" cashier={} operatorInnToTransfer: "{}""#,
                token("person", "ada byron"),
                token("person", "ada lovelace"),
                token("person", "500100732259")
            )
        );
        let d = detectors(DOMAIN);
        assert!(d.is_person_key("buyerINNCode"));
        assert!(!d.is_person_key("innerValue"));
        // Whole keys stay whole.
        assert!(!d.is_person_key("operatorMessage"));
    }

    #[test]
    fn a_hex_dump_goes_whole_and_short_hex_stays() {
        let dump = "05 00 8C 05 F4 03 04 00 92 AA 07 6B FA 03 0A 00 35 38";
        assert_eq!(
            plain(&format!("Data: {dump}")),
            format!("Data: {}", token("opaque", dump))
        );
        // A MAC address and a short run are not dumps.
        assert_eq!(plain("mac 00:1A:2B:3C:4D:5E"), "mac 00:1A:2B:3C:4D:5E");
        assert_eq!(plain("bytes 01 02 03"), "bytes 01 02 03");
    }

    #[test]
    fn email_with_letters_of_any_script() {
        // A Cyrillic letter in the domain: a homoglyph of Latin "a".
        let address = "alice@ex\u{430}mple.com";
        assert_eq!(
            plain(&format!("to {address}.")),
            format!("to {}.", token("email", address))
        );
        assert_eq!(
            plain("Alice@Example.COM"),
            token("email", "alice@example.com")
        );
    }

    #[test]
    fn iban_with_mod97() {
        assert_eq!(
            plain("pay GB82 WEST 1234 5698 7654 32 now"),
            format!("pay {} now", token("iban", "GB82WEST12345698765432"))
        );
        // A failed checksum is no IBAN; the string is still opaque.
        assert_eq!(
            plain("GB82WEST12345698765433"),
            token("opaque", "GB82WEST12345698765433")
        );
    }

    #[test]
    fn card_with_luhn() {
        assert_eq!(
            plain("card 4111 1111 1111 1111 ok"),
            format!("card {} ok", token("card", "4111111111111111"))
        );
        assert_eq!(plain("id 4111111111111112"), "id 4111111111111112");
    }

    /// `digits` with the Luhn check digit appended.
    fn with_luhn(digits: &str) -> String {
        (0..10)
            .map(|d| format!("{digits}{d}"))
            .find(|n| crate::checksum::luhn(&crate::checksum::digits(n)))
            .unwrap()
    }

    #[test]
    fn a_card_fits_a_scheme_by_its_first_digits_and_length() {
        // Test numbers of the schemes: Visa, Mastercard, American Express,
        // Diners Club, JCB, Discover, and a Mir-range number.
        for card in [
            "4111111111111111",
            "5555555555554444",
            "378282246310005",
            "30569309025904",
            "3530111333300000",
            "6011111111111117",
            &with_luhn("220012345678901"),
        ] {
            assert_eq!(plain(card), token("card", card), "{card}");
        }
        // Luhn passes, but no scheme starts so or is this long: industry 0,
        // 7, 8 or 9, American Express of 16, Mastercard of 19, UATP of 13.
        for id in [
            with_luhn("000123456789012"),
            with_luhn("734012345678901"),
            with_luhn("912345678901234"),
            with_luhn("340123456789012"),
            with_luhn("510123456789012345"),
            with_luhn("170123456789"),
        ] {
            assert!(!plain(&id).contains("<card:"), "{id}");
        }
    }

    #[test]
    fn phone_shapes_and_never_bare_digits() {
        assert_eq!(
            plain("call +49 30 12345678"),
            format!("call {}", token("phone", "+493012345678"))
        );
        for shaped in [
            "(913) 555-12-34",
            "8 (913) 555-12-34",
            "913 555 1234",
            "913-555-12-34",
            "913.555.1234",
        ] {
            assert!(
                plain(&format!("tel {shaped}")).starts_with("tel <phone:"),
                "{shaped}"
            );
        }
        for not_phone in ["1042-7-418-0001", "order 9135551234", "v 913-555-1234-5"] {
            assert_eq!(plain(not_phone), not_phone);
        }
    }

    #[test]
    fn phone_region_adds_national_numbers_and_e164() {
        let de = detectors("phone_region = \"DE\"");
        assert_eq!(
            out(&de, "ring 03012345678", None),
            format!("ring {}", token("phone", "+493012345678"))
        );
        assert_eq!(plain("ring 03012345678"), "ring 03012345678");
        // A shaped number without the region keeps its digits.
        assert_eq!(plain("030 123 4567"), token("phone", "0301234567"));
    }

    #[test]
    fn ip_addresses() {
        assert_eq!(
            plain("from 10.0.0.12 via 2001:DB8::1"),
            format!(
                "from {} via {}",
                token("ip", "10.0.0.12"),
                token("ip", "2001:db8::1")
            )
        );
        for not_ip in ["999.1.1.1", "v1.2.3.4.5", "fmt::Display", "at 12:30:45"] {
            assert_eq!(plain(not_ip), not_ip);
        }
    }

    #[test]
    fn config_category_with_value_group_and_checksum() {
        let tax = detectors(
            r#"
[[category]]
name = "tax_id"
regex = 'TAX\s*(?P<value>[0-9]{10})'
checksum = { weighted = [{ weights = [2, 4, 10, 3, 5, 9, 4, 6, 8], modulus = 11, remap = { 10 = 0 }, at = 9 }] }
"#,
        );
        let expected = token("tax_id", "1234567894");
        assert_eq!(out(&tax, "TAX 1234567894", None), format!("TAX {expected}"));
        assert_eq!(out(&tax, "TAX1234567894", None), format!("TAX{expected}"));
        assert_eq!(out(&tax, "TAX 1234567895", None), "TAX 1234567895");
    }

    #[test]
    fn opaque_strings() {
        let hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b";
        assert_eq!(plain(hash), token("opaque", hash));
        let uuid = "123e4567-e89b-12d3-a456-426614174000";
        assert_eq!(plain(uuid), token("opaque", uuid));
        assert_eq!(
            plain("user_id=Xk9mQ2vL8pR4tY7wZ1nB3"),
            format!("user_id={}", token("opaque", "Xk9mQ2vL8pR4tY7wZ1nB3"))
        );
        for readable in [
            "NullPointerException in OrderServiceImpl",
            "12345678901234567890123",
        ] {
            assert_eq!(plain(readable), readable);
        }
    }

    #[test]
    fn names_of_words_and_numbers_are_not_opaque() {
        for name in [
            "http-nio-8080-exec-10",
            "pool-3-thread-12-worker-77",
            "kafka_consumer_7_partition_12",
            "orderEventsConsumerWorker7",
        ] {
            assert_eq!(plain(name), name);
        }
        // Parts that are no words: mixed letters and digits, short or
        // jumping case.
        for random in [
            "tok_8Zq2LmX9vR4kP7wN3sT6",
            "worker-Xk9mQ2vL8pR4tY7wZ1nB3",
            "xK-492-bTq_7-QwErTy-88812",
        ] {
            assert!(plain(random).contains("<opaque:"), "{random}");
        }
    }

    #[test]
    fn names_kubernetes_generated_stay_readable() {
        for name in [
            // Deployment: template hash and random suffix.
            "census-sync-api-7d9f8b6c5d-x7k2p",
            // CronJob: the scheduled minute and random suffix.
            "census-sync-job-binks-29409840-x7k2p",
            // generateName alone.
            "orders-migration-job-q8z4w",
        ] {
            assert!(!plain_name(name), "{name}");
            assert_eq!(plain(name), name);
        }
        // A tail outside the Kubernetes alphabet (vowels, 0, 1, 3) or of
        // another length, or a base that is no name, stays opaque.
        for random in [
            "census-sync-api-7d9f8b6c5d-xa7kp",
            "census-sync-api-7d9f8b6c5d-x7k2pq",
            "census-sync-api-7d9f8b6c3d-x7k2p",
            "Xk9mQ2vL8pR4tY7wZ-7d9f8b6c5d-x7k2p",
        ] {
            assert!(plain(random).contains("<opaque:"), "{random}");
        }
    }

    #[test]
    fn opaque_runs_split_at_path_and_reference_separators() {
        let hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b4f1b9f86d081884c7d659a2f";
        assert_eq!(
            plain(&format!("image registry/team/app:1.4@sha256:{hash}")),
            format!(
                "image registry/team/app:1.4@sha256:{}",
                token("opaque", hash)
            )
        );
        let pod = "9f86d081884c7d659a2feaa0c55ad01x";
        assert_eq!(
            plain(&format!("/var/lib/kubelet/pods/{pod}/volumes")),
            format!("/var/lib/kubelet/pods/{}/volumes", token("opaque", pod))
        );
        // A base64 run with slashes goes whole: its pieces would pass.
        let blob = "Zk9vQmFyQmF6/Q3V4UXV1eA+R2FycGx5V2FsZG8xMjM0NTY3ODkw";
        assert_eq!(plain(blob), token("opaque", blob));
        // A path of words and numbers whose length lets it decode as base64
        // is still a path.
        let path = "nov/endpoint/v105/ofds/ofd1/kkts/9014908713030373/fss/\
                    9014908713030372/documents/1796907928/1776/107";
        assert!(base64_run(path));
        assert_eq!(plain(path), path);
    }

    #[test]
    fn digits_of_other_scripts_after_the_unicode_step() {
        // Arabic-Indic and full-width digits.
        let card: String = "4111111111111111"
            .chars()
            .map(|c| char::from_u32(0x0660 + c.to_digit(10).unwrap()).unwrap())
            .collect();
        assert_eq!(plain(&card), token("card", "4111111111111111"));
        assert_eq!(
            plain("+\u{FF14}\u{FF19} 30 12345678"),
            token("phone", "+493012345678")
        );
    }
}

mod rules {
    use super::*;

    #[test]
    fn a_match_inside_a_higher_one_is_dropped() {
        // The email shape inside the connection string goes with it.
        assert_eq!(
            plain("smtp://bob:pw@mail.example.com"),
            format!("smtp://{}", token("connection", "bob:pw@mail.example.com"))
        );
    }

    #[test]
    fn a_partial_overlap_merges_into_the_higher_category() {
        // The opaque run starts inside the email's top-level domain.
        let text = "a@example.com9f8e7d6c5b4a39281706aa";
        let scan = detectors("").scan(&NormText::new(text), None, &tokens());
        assert_eq!(scan.merged, 1);
        assert_eq!(plain(text), token("email", text));
    }

    #[test]
    fn the_requested_key_is_written_as_key() {
        assert_eq!(
            out(
                &detectors(""),
                "from alice@example.com to bob@example.com",
                Some("Alice@Example.com")
            ),
            format!("from <key> to {}", token("email", "bob@example.com"))
        );
    }

    #[test]
    fn forged_tokens_are_escaped_by_syntax() {
        assert_eq!(
            plain("<email:000000000000> <foo_1:0123456789abcdef> <KEY> <invalid> <omitted> <b:12>"),
            "<!email:000000000000> <!foo_1:0123456789abcdef> <!KEY> <!invalid> <!omitted> <b:12>"
        );
        // The mark of a value the report hides, written in a log.
        assert_eq!(
            plain("value <hidden> and <Hidden>"),
            "value <!hidden> and <!Hidden>"
        );
    }

    #[test]
    fn turned_off_categories_are_not_searched() {
        let off = detectors("disable = [\"email\", \"ip\"]");
        assert!(!off.named().contains(&"email"));
        assert_eq!(
            out(&off, "alice@example.com 10.0.0.1", None),
            "alice@example.com 10.0.0.1"
        );
        assert_eq!(off.named().last(), Some(&"opaque"));
    }

    #[test]
    fn an_unknown_region_is_refused() {
        let config = Config::from_toml("phone_region = \"QQ\"").unwrap();
        assert_eq!(
            Detectors::new(&config).err().as_deref(),
            Some("phone_region: 'QQ' is not a region")
        );
    }

    #[test]
    fn secret_key_names() {
        for secret in [
            "password",
            "DB_PASSWORD",
            "client-secret",
            "refresh_token",
            "x-api-key",
            "apikey",
            "aws_secret_access_key",
            "minio_access_key",
            "ssh_private_key",
            "gpg-passphrase",
            "credentials",
            "Authorization",
            "Set-Cookie",
            "PWD",
        ] {
            assert!(is_secret_key(secret), "{secret}");
        }
        for other in [
            "tokens",
            "passwordless",
            "token_count",
            "password_changed_at",
            "user",
            "cookies_enabled",
        ] {
            assert!(!is_secret_key(other), "{other}");
        }
    }

    #[test]
    fn unset_and_masked_values_are_no_secrets() {
        for unset in [
            "null",
            "NONE",
            "undefined",
            "nil",
            "",
            "***",
            "xxxx",
            "<REDACTED>",
            "\u{2022}\u{2022}",
        ] {
            assert!(is_unset(unset), "{unset:?}");
        }
        for value in ["nullable_hunter2", "x1", "hunter2"] {
            assert!(!is_unset(value), "{value}");
        }
        assert_eq!(plain("token=null password=***"), "token=null password=***");
        assert_eq!(
            plain("password=nullable_hunter2"),
            format!("password={}", token("secret", "nullable_hunter2"))
        );
    }

    #[test]
    fn secret_keys_by_their_ending_and_values_apart() {
        assert_eq!(
            plain("aws_secret_access_key=AKIAxyz cwd PWD=/home/user"),
            format!(
                "aws_secret_access_key={} cwd PWD={}",
                token("secret", "AKIAxyz"),
                token("secret", "/home/user")
            )
        );
        // The value of url does not swallow the token key inside it.
        assert_eq!(
            plain("url=http://x/cb?token=abc&n=1"),
            format!("url=http://x/cb?token={}&n=1", token("secret", "abc"))
        );
        assert_eq!(plain("token_count=3"), "token_count=3");
    }

    #[test]
    fn header_values_run_to_the_end_of_the_line() {
        assert_eq!(
            plain("Cookie: sid=a1; theme=dark\nnext"),
            format!("Cookie: {}\nnext", token("secret", "sid=a1; theme=dark"))
        );
        let digest = "Digest username=\"u\", response=\"r\"";
        assert_eq!(
            plain(&format!("Authorization: {digest}")),
            format!("Authorization: {}", token("secret", digest))
        );
        assert_eq!(
            plain(r#"{"Cookie": "sid=a1; theme=dark", "n": 1}"#),
            format!(
                r#"{{"Cookie": "{}", "n": 1}}"#,
                token("secret", "sid=a1; theme=dark")
            )
        );
        let value = "abcDEF123456ghiJKL789";
        assert_eq!(
            plain(&format!("Authorization: Bearer {value}")),
            format!("Authorization: Bearer {}", token("bearer", value))
        );
    }
}

mod nodes {
    use super::*;
    use urdr_decode::tree;

    /// The first JWT or Basic node of a decoded text.
    fn atomic(node: &Tree<NormText>) -> Option<&Tree<NormText>> {
        match node {
            Tree::Decoded {
                layer: Layer::Jwt | Layer::Basic,
                ..
            } => Some(node),
            Tree::Decoded { decoded, .. } => atomic(decoded),
            Tree::Join(parts) | Tree::Array(parts) => parts.iter().find_map(atomic),
            Tree::Object(entries) => entries.iter().find_map(|(_, v)| atomic(v)),
            _ => None,
        }
    }

    #[test]
    fn a_jwt_node_gives_the_text_detectors_token() {
        let jwt = jwt();
        let decoded = tree::text(&format!("Bearer {jwt}")).tree;
        let node = atomic(&decoded).unwrap();
        let from_node = node_token(node, &tokens()).unwrap();
        let mut widths = Widths::default();
        widths.add(&from_node);
        assert_eq!(widths.text(&from_node).to_string(), token("jwt", &jwt));
        assert_eq!(plain(&jwt), token("jwt", &jwt));
    }

    #[test]
    fn a_basic_node_gives_the_text_detectors_token() {
        let decoded = tree::text("Authorization: Basic dXNlcjpwYXNz").tree;
        let node = atomic(&decoded).unwrap();
        let from_node = node_token(node, &tokens()).unwrap();
        let mut widths = Widths::default();
        widths.add(&from_node);
        assert_eq!(
            format!("Authorization: Basic {}", widths.text(&from_node)),
            plain("Authorization: Basic dXNlcjpwYXNz")
        );
    }

    #[test]
    fn other_nodes_are_not_replaced_whole() {
        assert_eq!(node_token(&Tree::Text("x".into()), &tokens()), None);
    }
}

/// A checked category whose regex took more than the value (found by the
/// fuzz target `sanitize`).
mod checked {
    use super::*;

    #[test]
    fn a_phone_between_numbers() {
        assert_eq!(
            plain("22222222 +493090182736 222222222"),
            format!("22222222 {} 222222222", token("phone", "+493090182736"))
        );
    }

    #[test]
    fn a_card_after_a_group_of_digits() {
        let card = token("card", "4539148803436467");
        assert_eq!(plain("1111 4539 1488 0343 6467"), format!("1111 {card}"));
        assert_eq!(plain("4539 1488 0343 6467 1111"), format!("{card} 1111"));
    }

    const TAX: &str = r#"
[[category]]
name = "tax_id"
regex = '[0-9][0-9 ]*[0-9]'
checksum = { weighted = [{ weights = [2, 4, 10, 3, 5, 9, 4, 6, 8], modulus = 11, remap = { 10 = 0 }, at = 9 }] }
"#;

    #[test]
    fn a_config_category_with_a_greedy_regex() {
        let tax = detectors(TAX);
        let expected = token("tax_id", "1234567894");
        assert_eq!(out(&tax, "77 1234567894", None), format!("77 {expected}"));
    }

    // The checksum reads the positions up to `at`; a longer candidate that
    // passes is covered whole, more than the value but nothing less.
    #[test]
    fn an_unbounded_regex_over_many_groups_ends_and_hides_the_value() {
        let tax = detectors(TAX);
        let text = format!("{}1234567894", "1 ".repeat(5_000));
        let shown = out(&tax, &text, None);
        assert!(shown.starts_with("1 1 1 "));
        assert!(!shown.contains("1234567894"));
        assert!(shown.ends_with('>') && shown.contains("<tax_id:"));
    }
}

/// The name rule is universal only if it lets almost no secret through,
/// whatever data it was found on: at most 1 string in 10 000 may pass as a
/// name. Counted over all generated strings, not only those the opaque rule
/// would hide, so the rate is an upper bound.
///
/// The threat modelled is a secret or a random identifier of value (a
/// session id, an API key, a content hash) read as a name and printed. The
/// generators are uniform random strings and the shapes real secrets come
/// in: vendor prefixes, an AWS key id, a word joined to a random part.
/// Random identifiers that carry no secret (a Kubernetes pod suffix, a
/// ReplicaSet hash) are not part of the model and do not belong here.
mod universality {
    use super::*;

    const STRINGS: usize = 200_000;
    const MAX_RATE: f64 = 1e-4;
    const SEED: u64 = 0x9E37_79B9_7F4A_7C15;

    const ALPHABETS: [(&str, &str); 4] = [
        (
            "base64",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        ),
        (
            "base64url",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        ),
        ("hex", "0123456789abcdef"),
        (
            "alphanumeric",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        ),
    ];

    /// xorshift64: the same strings on every run, no dependency.
    struct Random(u64);

    impl Random {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        /// Fills `buffer` from the ASCII `alphabet`, one byte per draw.
        fn fill<'b>(&mut self, alphabet: &[u8], buffer: &'b mut [u8]) -> &'b str {
            for byte in buffer.iter_mut() {
                *byte = alphabet[self.next() as usize % alphabet.len()];
            }
            std::str::from_utf8(buffer).expect("the alphabets are ASCII")
        }
    }

    #[test]
    fn the_name_rule_lets_almost_no_random_string_through() {
        let mut random = Random(SEED);
        let mut rates = Vec::new();
        let mut over = Vec::new();
        for (name, alphabet) in ALPHABETS {
            for len in [20, 32, 64] {
                let mut buffer = vec![0u8; len];
                let passed = (0..STRINGS)
                    .filter(|_| is_name(random.fill(alphabet.as_bytes(), &mut buffer)))
                    .count();
                let rate = passed as f64 / STRINGS as f64;
                rates.push(format!("{name} {len}: {passed} of {STRINGS}"));
                if rate > MAX_RATE {
                    over.push(format!("{name} {len}: {rate:.1e}"));
                }
            }
        }
        println!("{}", rates.join("\n"));
        assert!(
            over.is_empty(),
            "over {MAX_RATE:e} with seed {SEED:#x}: {over:?}"
        );
    }

    const MIXED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const UPPER_DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const DIGITS: &[u8] = b"0123456789";
    const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    /// A secret in one of the shapes real ones come in.
    fn secret(random: &mut Random, shape: &str) -> String {
        let mut part = |alphabet: &[u8], len: usize| {
            let mut buffer = vec![0u8; len];
            random.fill(alphabet, &mut buffer).to_string()
        };
        match shape {
            "sk_live_" => format!("sk_live_{}", part(MIXED, 24)),
            "ghp_" => format!("ghp_{}", part(MIXED, 36)),
            "xoxb-" => format!(
                "xoxb-{}-{}-{}",
                part(DIGITS, 12),
                part(DIGITS, 13),
                part(MIXED, 24)
            ),
            "AKIA" => format!("AKIA{}", part(UPPER_DIGITS, 16)),
            "word_random" => format!("session_{}", part(BASE64URL, 24)),
            "word-random" => format!("token-{}", part(BASE64URL, 32)),
            other => unreachable!("no shape {other}"),
        }
    }

    #[test]
    fn the_name_rule_lets_almost_no_secret_shape_through() {
        let mut random = Random(SEED);
        let mut rates = Vec::new();
        let mut over = Vec::new();
        for shape in [
            "sk_live_",
            "ghp_",
            "xoxb-",
            "AKIA",
            "word_random",
            "word-random",
        ] {
            let passed = (0..STRINGS)
                .filter(|_| is_name(&secret(&mut random, shape)))
                .count();
            let rate = passed as f64 / STRINGS as f64;
            rates.push(format!("{shape}: {passed} of {STRINGS}"));
            if rate > MAX_RATE {
                over.push(format!("{shape}: {rate:.1e}"));
            }
        }
        println!("{}", rates.join("\n"));
        assert!(
            over.is_empty(),
            "over {MAX_RATE:e} with seed {SEED:#x}: {over:?}"
        );
    }
}
