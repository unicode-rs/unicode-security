// Copyright 2012-2015 The Rust Project Developers. See the COPYRIGHT
// file at the top-level directory of this distribution and at
// http://rust-lang.org/COPYRIGHT.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

#[test]
fn test_general_security_profile_identifier_allowed() {
    use crate::GeneralSecurityProfile;
    assert_eq!(GeneralSecurityProfile::identifier_allowed('A'), true);
    assert_eq!('A'.identifier_allowed(), true);
    assert_eq!(GeneralSecurityProfile::identifier_allowed('0'), true);
    assert_eq!('0'.identifier_allowed(), true);
    assert_eq!(GeneralSecurityProfile::identifier_allowed('_'), true);
    assert_eq!('_'.identifier_allowed(), true);
    assert_eq!(GeneralSecurityProfile::identifier_allowed('\x00'), false);
    assert_eq!('\x00'.identifier_allowed(), false);
    // U+00B5 MICRO SIGN
    assert_eq!(GeneralSecurityProfile::identifier_allowed('µ'), false);
    assert_eq!('µ'.identifier_allowed(), false);
    // U+2160 ROMAN NUMERAL ONE
    assert_eq!(GeneralSecurityProfile::identifier_allowed('Ⅰ'), false);
    assert_eq!('Ⅰ'.identifier_allowed(), false);
}

#[test]
fn test_general_security_profile_identifier_type() {
    use crate::general_security_profile::IdentifierType;
    use crate::GeneralSecurityProfile;

    // Single-valued entries
    assert_eq!('a'.identifier_type(), Some(IdentifierType::Recommended));
    assert_eq!(
        '\u{0180}'.identifier_type(),
        Some(IdentifierType::Technical)
    );
    assert_eq!('\u{0138}'.identifier_type(), Some(IdentifierType::Obsolete));

    // Multi-valued entries return the first value listed in IdentifierType.txt
    assert_eq!(
        '\u{018d}'.identifier_type(),
        Some(IdentifierType::Technical)
    );
    assert_eq!(
        '\u{028c}'.identifier_type(),
        Some(IdentifierType::Uncommon_Use)
    );
    assert_eq!(
        '\u{0375}'.identifier_type(),
        Some(IdentifierType::Technical)
    );

    for c in '\0'..=char::MAX {
        if c.identifier_allowed() {
            assert!(
                matches!(
                    c.identifier_type(),
                    Some(IdentifierType::Inclusion | IdentifierType::Recommended)
                ),
                "allowed char U+{:04X} had unexpected identifier_type {:?}",
                c as u32,
                c.identifier_type()
            );
        }
    }
}

#[test]
fn test_mixed_script() {
    use crate::MixedScript;
    assert_eq!("".is_single_script(), true);
    assert_eq!("".resolve_script_set().is_empty(), false);
    assert_eq!("".resolve_script_set().is_all(), true);
    assert_eq!("A".is_single_script(), true);
    assert_eq!("A".resolve_script_set().is_empty(), false);
    assert_eq!("A".resolve_script_set().is_all(), false);
    assert_eq!("A0".is_single_script(), true);
    assert_eq!("A0".resolve_script_set().is_empty(), false);
    assert_eq!("A0".resolve_script_set().is_all(), false);
    assert_eq!("0.".is_single_script(), true);
    assert_eq!("0.".resolve_script_set().is_empty(), false);
    assert_eq!("0.".resolve_script_set().is_all(), true);
    assert_eq!("福".is_single_script(), true);
    assert_eq!("福".resolve_script_set().is_empty(), false);
    assert_eq!("福".resolve_script_set().is_all(), false);
    assert_eq!("冬の雪".is_single_script(), true);
    assert_eq!("冬の雪".resolve_script_set().is_empty(), false);
    assert_eq!("冬の雪".resolve_script_set().is_all(), false);
    assert_eq!("幻ㄒㄧㄤ".is_single_script(), true);
    assert_eq!("幻ㄒㄧㄤ".resolve_script_set().is_empty(), false);
    assert_eq!("幻ㄒㄧㄤ".resolve_script_set().is_all(), false);
    assert_eq!("日出은".is_single_script(), true);
    assert_eq!("日出은".resolve_script_set().is_empty(), false);
    assert_eq!("日出은".resolve_script_set().is_all(), false);
    assert_eq!("夏の幻ㄒㄧㄤ".is_single_script(), false);
    assert_eq!("夏の幻ㄒㄧㄤ".resolve_script_set().is_empty(), true);
    assert_eq!("夏の幻ㄒㄧㄤ".resolve_script_set().is_all(), false);
}

#[test]
fn test_confusable_detection() {
    use crate::skeleton;
    use std::string::String;
    assert_eq!(&skeleton("").collect::<String>(), "");
    assert_eq!(&skeleton("ｓ").collect::<String>(), "s");
    assert_eq!(&skeleton("ｓｓｓ").collect::<String>(), "sss");
    assert_eq!(&skeleton("ｓ؜ｓ؜ｓ").collect::<String>(), "sss");
    assert_eq!(&skeleton("ﶛ").collect::<String>(), "نمى");
    assert_eq!(&skeleton("ﶛﶛ").collect::<String>(), "نمىنمى");
}

#[test]
fn test_potential_mixed_script_detection() {
    use crate::{is_potential_mixed_script_confusable_char, skeleton, GeneralSecurityProfile};
    use std::collections::BTreeMap;
    use std::string::String;
    use std::vec::Vec;
    use unicode_script::Script;

    assert!(is_potential_mixed_script_confusable_char('A'));
    assert!(!is_potential_mixed_script_confusable_char('D'));

    // Canonically decomposable pairs sharing a skeleton across scripts.
    assert!(is_potential_mixed_script_confusable_char('\u{00e1}')); // á (Latn)
    assert!(is_potential_mixed_script_confusable_char('\u{03ac}')); // ά (Grek)
    assert!(is_potential_mixed_script_confusable_char('\u{00eb}')); // ë (Latn)
    assert!(is_potential_mixed_script_confusable_char('\u{0451}')); // ё (Cyrl)
    assert!(is_potential_mixed_script_confusable_char('\u{00ef}')); // ï (Latn)
    assert!(is_potential_mixed_script_confusable_char('\u{03ca}')); // ϊ (Grek)
    assert!(is_potential_mixed_script_confusable_char('\u{0457}')); // ї (Cyrl)

    // Any two identifier-allowed characters from distinct non-ignored scripts
    // that have the same skeleton must both be flagged as potentially mixed-script confusable.
    let mut by_skeleton: BTreeMap<String, Vec<(char, Script)>> = BTreeMap::new();
    let mut buf = [0u8; 4];
    for c in '\0'..=char::MAX {
        if c.identifier_allowed() {
            let sk: String = skeleton(c.encode_utf8(&mut buf)).collect();
            by_skeleton
                .entry(sk)
                .or_default()
                .push((c, Script::from(c)));
        }
    }

    let is_ignored = |s: Script| matches!(s, Script::Common | Script::Inherited | Script::Unknown);
    for chars in by_skeleton.values() {
        for &(a, sa) in chars {
            for &(b, sb) in chars {
                if sa != sb && !is_ignored(sa) && !is_ignored(sb) {
                    assert!(
                        is_potential_mixed_script_confusable_char(a),
                        "U+{:04X} ({:?}) confusable with U+{:04X} ({:?})",
                        a as u32,
                        sa,
                        b as u32,
                        sb,
                    );
                }
            }
        }
    }
}

#[test]
fn test_augmented_script_set_fmt_debug() {
    use crate::mixed_script::AugmentedScriptSet;
    let augmented_script_sets = vec![
        AugmentedScriptSet::default(),
        AugmentedScriptSet::from('0'),
        AugmentedScriptSet::from('a'),
        AugmentedScriptSet::from('μ'),
        AugmentedScriptSet::from('汉'),
        AugmentedScriptSet::from('ひ'),
        AugmentedScriptSet::from('カ'),
        AugmentedScriptSet::from('한'),
        AugmentedScriptSet::from("汉ひ"),
        AugmentedScriptSet::from("汉a"),
        AugmentedScriptSet::from("汉μ"),
        AugmentedScriptSet::from("〆切"),
    ];
    let debug_output = vec![
        "AugmentedScriptSet {ALL}",
        "AugmentedScriptSet {ALL}",
        "AugmentedScriptSet {Latn}",
        "AugmentedScriptSet {Grek}",
        "AugmentedScriptSet {Hanb, Jpan, Kore, Hani}",
        "AugmentedScriptSet {Jpan, Hira}",
        "AugmentedScriptSet {Jpan, Kana}",
        "AugmentedScriptSet {Kore, Hang}",
        "AugmentedScriptSet {Jpan}",
        "AugmentedScriptSet {∅}",
        "AugmentedScriptSet {∅}",
        "AugmentedScriptSet {Hanb, Jpan, Kore, Hani}",
    ];

    for (ss, output) in augmented_script_sets.into_iter().zip(debug_output) {
        assert_eq!(format!("{:?}", ss), output);
    }
}

#[test]
fn test_augmented_script_set_fmt_display() {
    use crate::mixed_script::AugmentedScriptSet;
    let augmented_script_sets = vec![
        AugmentedScriptSet::default(),
        AugmentedScriptSet::from('0'),
        AugmentedScriptSet::from('a'),
        AugmentedScriptSet::from('μ'),
        AugmentedScriptSet::from('汉'),
        AugmentedScriptSet::from('ひ'),
        AugmentedScriptSet::from('カ'),
        AugmentedScriptSet::from('한'),
        AugmentedScriptSet::from("汉ひ"),
        AugmentedScriptSet::from("汉a"),
        AugmentedScriptSet::from("汉μ"),
        AugmentedScriptSet::from("〆切"),
    ];
    let debug_output = vec![
        "All",
        "All",
        "Latin",
        "Greek",
        "Han with Bopomofo, Japanese, Korean, Han",
        "Japanese, Hiragana",
        "Japanese, Katakana",
        "Korean, Hangul",
        "Japanese",
        "Empty",
        "Empty",
        "Han with Bopomofo, Japanese, Korean, Han",
    ];

    for (ss, output) in augmented_script_sets.into_iter().zip(debug_output) {
        assert_eq!(format!("{}", ss), output);
    }
}
