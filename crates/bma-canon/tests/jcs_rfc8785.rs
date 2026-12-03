//! RFC 8785 samples: the section 3.2.2 example, the section 3.2.3 sorting example and the
//! Appendix B number table, plus the string escapes of section 3.2.2.2.

#![cfg(test)]

use bma_canon::{Json, canonicalize, format_number, parse_json_text};

fn canonical_of(text: &str) -> String {
    canonicalize(&parse_json_text(text, "value").unwrap(), "value").unwrap()
}

#[test]
fn section_3_2_2_sample() {
    let input = r#"{
      "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
      "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
      "literals": [null, true, false]
    }"#;
    let expected = concat!(
        r#"{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"#,
        r#""string":"€$\u000f\nA'B\"\\\\\"/"}"#
    );
    assert_eq!(canonical_of(input), expected);
}

#[test]
fn section_3_2_3_keys_sort_by_utf16_code_units() {
    let input = r#"{
      "\u20ac": "Euro Sign",
      "\r": "Carriage Return",
      "\ufb33": "Hebrew Letter Dalet With Dagesh",
      "1": "One",
      "\ud83d\ude00": "Emoji: Grinning Face",
      "\u0080": "Control",
      "\u00f6": "Latin Small Letter O With Diaeresis"
    }"#;
    let expected = concat!(
        "{\"\\r\":\"Carriage Return\",\"1\":\"One\",",
        "\"\u{80}\":\"Control\",\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",",
        "\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",",
        "\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
    );
    assert_eq!(canonical_of(input), expected);
}

#[test]
fn utf16_order_puts_an_astral_character_before_a_high_bmp_one() {
    // By bytes or code points U+1F600 sorts after U+FB33; by UTF-16 units (0xD83D) before it.
    let object = Json::Object(vec![
        ("\u{fb33}".to_owned(), Json::Null),
        ("\u{1f600}".to_owned(), Json::Null),
    ]);
    let expected = "{\"\u{1f600}\":null,\"\u{fb33}\":null}";
    assert_eq!(canonicalize(&object, "value").unwrap(), expected);
}

#[test]
fn appendix_b_numbers() {
    let table: [(u64, &str); 24] = [
        (0x0000_0000_0000_0000, "0"),
        (0x8000_0000_0000_0000, "0"),
        (0x0000_0000_0000_0001, "5e-324"),
        (0x8000_0000_0000_0001, "-5e-324"),
        (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
        (0xffef_ffff_ffff_ffff, "-1.7976931348623157e+308"),
        (0x4340_0000_0000_0000, "9007199254740992"),
        (0xc340_0000_0000_0000, "-9007199254740992"),
        (0x4430_0000_0000_0000, "295147905179352830000"),
        (0x44b5_2d02_c7e1_4af5, "9.999999999999997e+22"),
        (0x44b5_2d02_c7e1_4af6, "1e+23"),
        (0x44b5_2d02_c7e1_4af7, "1.0000000000000001e+23"),
        (0x444b_1ae4_d6e2_ef4e, "999999999999999700000"),
        (0x444b_1ae4_d6e2_ef4f, "999999999999999900000"),
        (0x444b_1ae4_d6e2_ef50, "1e+21"),
        (0x3eb0_c6f7_a0b5_ed8c, "9.999999999999997e-7"),
        (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
        (0x41b3_de43_5555_5553, "333333333.3333332"),
        (0x41b3_de43_5555_5554, "333333333.33333325"),
        (0x41b3_de43_5555_5555, "333333333.3333333"),
        (0x41b3_de43_5555_5556, "333333333.3333334"),
        (0x41b3_de43_5555_5557, "333333333.33333343"),
        (0xbecb_f647_612f_3696, "-0.0000033333333333333333"),
        (0x4314_3ff3_c1cb_0959, "1424953923781206.2"),
    ];
    for (bits, expected) in table {
        let value = f64::from_bits(bits);
        assert_eq!(
            format_number(value).as_deref(),
            Some(expected),
            "{bits:#018x}"
        );
        assert_eq!(canonicalize(&Json::Number(value), "n").unwrap(), expected);
    }
}

#[test]
fn number_edges_named_by_the_plan() {
    assert_eq!(canonical_of("1e21"), "1e+21");
    assert_eq!(canonical_of("1e20"), "100000000000000000000");
    assert_eq!(canonical_of("-0"), "0");
    assert_eq!(canonical_of("0.000001"), "0.000001");
    assert_eq!(canonical_of("1e-7"), "1e-7");
    assert_eq!(canonical_of("123e-20"), "1.23e-18");
}

#[test]
fn non_finite_numbers_are_refused() {
    for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let fault = canonicalize(&Json::Array(vec![Json::Number(value)]), "n").unwrap_err();
        assert_eq!(
            (fault.field(), fault.reason()),
            ("n[0]", "number is not finite")
        );
    }
    // 1e400 reads as Infinity, as in ECMAScript, and then has no JSON form.
    let fault = canonicalize(&parse_json_text("1e400", "n").unwrap(), "n").unwrap_err();
    assert_eq!(fault.reason(), "number is not finite");
}

#[test]
fn strings_use_the_minimal_escapes() {
    let every_control: String = (0u8..0x20).map(char::from).collect();
    let expected = concat!(
        r#""\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000b\f\r\u000e\u000f"#,
        r#"\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001a\u001b\u001c"#,
        r#"\u001d\u001e\u001f""#
    );
    assert_eq!(
        canonicalize(&Json::String(every_control), "s").unwrap(),
        expected
    );
    let rest = "\"\\/\u{7f}é\u{2028}😀";
    assert_eq!(
        canonicalize(&Json::String(rest.to_owned()), "s").unwrap(),
        "\"\\\"\\\\/\u{7f}é\u{2028}😀\""
    );
}

#[test]
fn a_key_present_twice_has_no_canonical_form() {
    let object = Json::Object(vec![
        ("a".to_owned(), Json::Null),
        ("a".to_owned(), Json::Null),
    ]);
    let fault = canonicalize(&object, "value").unwrap_err();
    assert_eq!((fault.field(), fault.reason()), ("value", "duplicate key"));
}
