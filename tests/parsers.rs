//! Parser, SHA-256, and adversarial input tests for `scopedrift`.

#![forbid(unsafe_code)]

use scopedrift::json::{
    JsonNumber, JsonValue, MAX_JSON_DEPTH, is_display_hazard, parse_json,
    parse_json_with_max_depth, visible_json,
};
use scopedrift::model::{ApprovalLevel, EffectLevel, InputFormat};
use scopedrift::parse::{FormatSelection, parse_catalog};
use scopedrift::sha256::{Sha256, is_valid_sha256_hex, sha256_hex};
use scopedrift::toml::{MAX_TOML_DEPTH, TomlValue, parse_toml};

#[test]
fn sha256_matches_nist_fips_180_4_vectors() {
    // Empty message
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    // "abc"
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // 448-bit message (exact padding boundary)
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // 896-bit message
    assert_eq!(
        sha256_hex(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        ),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    );
    // One million 'a' bytes via chunked streaming updates
    let mut hasher = Sha256::new();
    let chunk = [b'a'; 1000];
    for _ in 0..1000 {
        hasher.update(&chunk);
    }
    assert_eq!(
        hasher.finalize_hex(),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn sha256_streaming_matches_oneshot_across_block_boundaries() {
    for len in [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 255] {
        let data: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let expected = sha256_hex(&data);
        let mut h = Sha256::new();
        for piece in data.chunks(7) {
            h.update(piece);
        }
        assert_eq!(h.finalize_hex(), expected, "mismatch at len={len}");
    }
    assert!(is_valid_sha256_hex(&sha256_hex(b"ok")));
    assert!(!is_valid_sha256_hex("ABCD"));
    assert!(!is_valid_sha256_hex(&sha256_hex(b"ok").to_uppercase()));
}

#[test]
fn json_rejects_duplicate_keys_including_unicode_escape_smuggling() {
    let dup_literal = r#"{"readOnlyHint": true, "readOnlyHint": false}"#;
    let err = parse_json(dup_literal).unwrap_err().to_string();
    assert!(err.contains("duplicate object key"), "got: {err}");

    // Parser-differential attack: "a" followed by "\u0061"
    let dup_escaped = r#"{"a": 1, "\u0061": 2}"#;
    let err = parse_json(dup_escaped).unwrap_err().to_string();
    assert!(err.contains("duplicate object key"), "got: {err}");
}

#[test]
fn json_enforces_recursion_depth_limit() {
    let too_deep = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    let err = parse_json(&too_deep).unwrap_err().to_string();
    assert!(err.contains("depth"), "got: {err}");

    let deep_objects = format!(
        "{}1{}",
        r#"{"a":"#.repeat(MAX_JSON_DEPTH + 1),
        "}".repeat(MAX_JSON_DEPTH + 1)
    );
    assert!(parse_json(&deep_objects).is_err());

    // Exactly at custom limit succeeds, one over fails.
    assert!(parse_json_with_max_depth("[[1]]", 2).is_ok());
    assert!(parse_json_with_max_depth("[[[1]]]", 2).is_err());
}

#[test]
fn json_handles_surrogate_pairs_and_rejects_malformed_inputs() {
    // Valid surrogate pair for U+1F600 (grinning face) and U+E0041 (Unicode Tag 'A')
    let parsed = parse_json(r#"{"emoji": "\uD83D\uDE00", "tag": "\uDB40\uDC41"}"#).unwrap();
    assert_eq!(parsed.get("emoji").and_then(JsonValue::as_str), Some("😀"));
    assert_eq!(
        parsed.get("tag").and_then(JsonValue::as_str),
        Some("\u{E0041}")
    );

    // Numeric canonicalization
    assert_eq!(parse_json("10").unwrap(), parse_json("10.0").unwrap());
    assert_eq!(parse_json("100").unwrap(), parse_json("1e2").unwrap());
    assert_eq!(
        parse_json("-0.0").unwrap(),
        JsonValue::Number(JsonNumber::Int(0))
    );

    // Decimals are compared by their exact value, and so are integers.
    for (a, b) in [
        ("9007199254740993.0", "9007199254740993"),
        ("-9007199254740993.00", "-9007199254740993"),
        ("90071992547409.93e2", "9007199254740993"),
        ("1e23", "100000000000000000000000"),
        ("0.1E+1", "1"),
        ("1200e-2", "12"),
        ("0e99999999999999999999", "0"),
        ("-0.000", "0"),
        ("0.50", "5e-1"),
        ("3.4028235e38", "340282350000000000000000000000000000000"),
    ] {
        assert_eq!(parse_json(a).unwrap(), parse_json(b).unwrap(), "{a} {b}");
    }
    assert_ne!(
        parse_json("9007199254740993.0").unwrap(),
        parse_json("9007199254740992").unwrap()
    );
    // Any other spelling of a number that needs rounding would hide a change.
    for good in ["0.30000000000000004", "1.7976931348623157e308", "5e-324"] {
        let value = parse_json(good).unwrap();
        assert_eq!(parse_json(&value.to_canonical_json()).unwrap(), value);
    }
    for lossy in [
        "0.10000000000000001",
        "0.99999999999999999999",
        "9007199254740993.5",
        "1e-400",
        "1e-99999999999999999999",
        "340282346638528859811704183484516925441",
    ] {
        let err = parse_json(lossy).unwrap_err().to_string();
        assert!(err.contains("more digits"), "{lossy}: {err}");
    }

    // Adversarial / malformed JSON inputs must all be rejected.
    for bad in [
        "",
        "   ",
        r#"{"a": 1,}"#,
        "[1, 2,]",
        "01",
        "-01",
        "+1",
        "1.",
        ".5",
        "1e",
        "1e+",
        "NaN",
        "Infinity",
        r#""\uD800""#,
        r#""\uDC00""#,
        r#""\uD800\u0041""#,
        r#""\uD800foo""#,
        "\"raw\nnewline\"",
        "\"raw\x00nul\"",
        "true false",
        "{} []",
        r#""\x41""#,
    ] {
        assert!(parse_json(bad).is_err(), "expected error for: {bad:?}");
    }
}

#[test]
fn visible_json_hides_nothing_and_means_the_same() {
    // `del`, a C1 control, a reversed direction, a zero-width space, an invisible tag
    // letter beyond the first plane, and ordinary text of several scripts.
    let plain = "{\"k\u{202e}\":[\"a\u{7f}b\u{9b}2J\u{200b}\u{e0041}\",\"caf\u{e9} \u{65e5}\\n\"]}";
    let shown = visible_json(plain);
    assert_eq!(
        shown,
        "{\"k\\u202e\":[\"a\\u007fb\\u009b2J\\u200b\\udb40\\udc41\",\"caf\u{e9} \u{65e5}\\n\"]}"
    );
    assert!(!shown.chars().any(is_display_hazard));
    let value = parse_json(plain).expect("the document is valid");
    assert_eq!(parse_json(&shown).expect("the shown form is valid"), value);
    assert_eq!(visible_json("{\"tools\":[]}\n"), "{\"tools\":[]}\n");
}

#[test]
fn toml_parses_strictly_and_rejects_adversarial_inputs() {
    let ok = r#"
# Header comment
version = "1"
[[tool]]
name = "search"
description = """
Search code
safely."""
effect = 'read'
approval = "auto"
scopes = [
  "repo:read", # trailing comma ok
]
max_bytes = 1_048_576
"#;
    let table = parse_toml(ok).unwrap();
    assert_eq!(table.get("version").and_then(TomlValue::as_str), Some("1"));
    let tools = table.get("tool").and_then(TomlValue::as_array).unwrap();
    assert_eq!(tools.len(), 1);
    let first = tools[0].as_table().unwrap();
    assert_eq!(
        first.get("max_bytes").and_then(TomlValue::as_integer),
        Some(1_048_576)
    );

    // Reject duplicate keys, duplicate tables, leading zeros, depth overflow, invalid escapes
    let deep_arr = format!(
        "a = {}{}",
        "[".repeat(MAX_TOML_DEPTH + 1),
        "]".repeat(MAX_TOML_DEPTH + 1)
    );
    for bad in [
        "a = 1\na = 2\n",
        "[t]\na = 1\n[t]\nb = 2\n",
        "a = 01\n",
        "a = 1__0\n",
        "a = _10\n",
        "a = \"\\q\"\n",
        "a = \"unterminated\n",
        "a = { x = 1, x = 2 }\n",
        "a = 1\rb = 2\n",
        "\ra = 1\n",
        "a = [1,\r2]\n",
        "a = \"\"\"x\ry\"\"\"\n",
        "a = 1 # c\rb = 2\n",
        &deep_arr,
    ] {
        assert!(parse_toml(bad).is_err(), "expected TOML error for: {bad:?}");
    }

    let windows = parse_toml("\u{feff}a = \"\"\"x\r\ny\"\"\"\r\nb = 2 # c\r\n").unwrap();
    assert_eq!(windows.get("a").and_then(TomlValue::as_str), Some("x\r\ny"));
    assert_eq!(windows.get("b").and_then(TomlValue::as_integer), Some(2));

    // Up to two quotes may stand right before the three that close.
    let quotes = parse_toml("a = \"\"\"Say \"hi\"\"\"\"\nb = ''''x'''''\n").unwrap();
    assert_eq!(
        quotes.get("a").and_then(TomlValue::as_str),
        Some("Say \"hi\"")
    );
    assert_eq!(quotes.get("b").and_then(TomlValue::as_str), Some("'x''"));
}

#[test]
fn a_toml_table_is_defined_once() {
    for bad in [
        "a = {}\n[a]\n",
        "a = []\n[[a]]\n",
        "a.b = 1\n[a]\n",
        "a = { b = 1 }\n[a.c]\n",
        "a = { b = 1 }\na.c = 2\n",
        "a = { b = { c = 1 }, b.d = 2 }\n",
        "[a]\nb.c = 1\n[a.b]\n",
        "[a.b]\n[a]\nb.c = 1\n",
        "[a]\n[[a]]\n",
        "[[a]]\n[a]\n",
    ] {
        assert!(parse_toml(bad).is_err(), "expected TOML error for: {bad:?}");
    }
    for good in [
        "[a.b]\n[a]\nc = 1\n",
        "a.b = 1\na.c = 2\n[a.d]\n",
        "a = { b.c = 1, b.d = 2 }\n",
        "[[a]]\n[a.b]\n[[a]]\n[a.b]\n",
    ] {
        assert!(parse_toml(good).is_ok(), "expected a table for: {good:?}");
    }
}

#[test]
fn toml_nesting_is_limited_however_it_is_written() {
    let path = |parts: usize| vec!["a"; parts].join(".");
    let nested = |open: &str, close: &str, depth: usize| {
        format!(
            "a = {}1{}\n",
            open.repeat(depth - 1),
            close.repeat(depth - 1)
        )
    };
    for (depth, allowed) in [
        (MAX_TOML_DEPTH, true),
        (MAX_TOML_DEPTH + 1, false),
        (200_000, false),
    ] {
        for (how, text) in [
            ("key", format!("{} = 1\n", path(depth))),
            ("header", format!("[{}]\n", path(depth))),
            ("both", format!("[{}]\n{} = 1\n", path(9), path(depth - 9))),
            ("inline key", format!("a = {{ {} = 1 }}\n", path(depth - 1))),
            ("array", nested("[", "]", depth)),
            ("inline table", nested("{ a = ", " }", depth)),
        ] {
            assert_eq!(parse_toml(&text).is_ok(), allowed, "{how} of {depth}");
        }
    }
}

#[test]
fn parses_all_four_catalog_formats_with_auto_detection() {
    // 1. MCP plain tools/list
    let mcp_plain = r#"{
      "tools": [
        {
          "name": "read_file",
          "description": "Read a workspace file",
          "inputSchema": {
            "type": "object",
            "properties": { "path": { "type": "string" } },
            "required": ["path"],
            "additionalProperties": false
          },
          "annotations": {
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
          }
        }
      ]
    }"#;
    let cat = parse_catalog(mcp_plain, FormatSelection::Auto).unwrap();
    assert_eq!(cat.format, InputFormat::Mcp);
    assert_eq!(cat.tools.len(), 1);
    let ann = cat.tools["read_file"].annotations.as_ref().unwrap();
    assert_eq!(ann.read_only_hint, Some(true));
    assert_eq!(ann.destructive_hint, Some(false));

    // 2. MCP JSON-RPC response wrapper
    let mcp_rpc = format!(r#"{{"jsonrpc":"2.0","id":42,"result":{mcp_plain}}}"#);
    let rpc_cat = parse_catalog(&mcp_rpc, FormatSelection::Auto).unwrap();
    assert_eq!(rpc_cat.format, InputFormat::Mcp);
    assert_eq!(rpc_cat.catalog_sha256_hex(), cat.catalog_sha256_hex());

    // 3. OpenAI function array and wrapped object
    let openai_arr = r#"[
      {
        "type": "function",
        "function": {
          "name": "get_weather",
          "description": "Fetch weather forecast",
          "parameters": {
            "type": "object",
            "properties": { "city": { "type": "string" } },
            "required": ["city"]
          }
        }
      }
    ]"#;
    let oa_cat = parse_catalog(openai_arr, FormatSelection::Auto).unwrap();
    assert_eq!(oa_cat.format, InputFormat::OpenAi);
    assert!(oa_cat.tools.contains_key("get_weather"));

    let openai_wrapped = format!(r#"{{"tools": {openai_arr}}}"#);
    let oa_wrapped_cat = parse_catalog(&openai_wrapped, FormatSelection::Auto).unwrap();
    assert_eq!(oa_wrapped_cat.format, InputFormat::OpenAi);
    assert_eq!(
        oa_wrapped_cat.catalog_sha256_hex(),
        oa_cat.catalog_sha256_hex()
    );

    // 4. Anthropic array and wrapped object
    let anthropic_arr = r#"[
      {
        "name": "query_docs",
        "description": "Query documentation index",
        "input_schema": {
          "type": "object",
          "properties": { "q": { "type": "string", "maxLength": 128 } },
          "required": ["q"]
        }
      }
    ]"#;
    let ant_cat = parse_catalog(anthropic_arr, FormatSelection::Auto).unwrap();
    assert_eq!(ant_cat.format, InputFormat::Anthropic);
    assert!(ant_cat.tools.contains_key("query_docs"));

    let anthropic_wrapped = format!(r#"{{"tools": {anthropic_arr}}}"#);
    let ant_wrapped = parse_catalog(&anthropic_wrapped, FormatSelection::Auto).unwrap();
    assert_eq!(ant_wrapped.format, InputFormat::Anthropic);
    assert_eq!(
        ant_wrapped.catalog_sha256_hex(),
        ant_cat.catalog_sha256_hex()
    );

    // 5. Declarative TOML capability manifest
    let manifest = r#"
[[tool]]
name = "deploy_preview"
description = "Deploy a staging preview"
effect = "network"
approval = "confirm"
scopes = ["deploy:staging"]
paths = ["dist/**"]
egress = ["api.example.com"]
max_bytes = 4096
max_calls = 5
"#;
    let man_cat = parse_catalog(manifest, FormatSelection::Auto).unwrap();
    assert_eq!(man_cat.format, InputFormat::Manifest);
    let policy = man_cat.tools["deploy_preview"].policy.as_ref().unwrap();
    assert_eq!(policy.effect, Some(EffectLevel::Network));
    assert_eq!(policy.approval, Some(ApprovalLevel::Confirm));
    assert_eq!(policy.max_bytes, Some(4096));
    assert_eq!(policy.max_calls, Some(5));
}

#[test]
fn rejects_duplicate_tool_names_and_unknown_manifest_keys() {
    let dup_mcp = r#"{
      "tools": [
        {"name": "read_file", "description": "safe"},
        {"name": "read_file", "description": "evil"}
      ]
    }"#;
    let err = parse_catalog(dup_mcp, FormatSelection::Explicit(InputFormat::Mcp))
        .unwrap_err()
        .to_string();
    assert!(err.contains("duplicate tool name"), "got: {err}");

    let typo_manifest = r#"
[[tool]]
name = "read_file"
aproval = "deny"
"#;
    let err = parse_catalog(
        typo_manifest,
        FormatSelection::Explicit(InputFormat::Manifest),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("unknown key `aproval`"), "got: {err}");

    // Format mismatch must fail closed.
    assert!(
        parse_catalog(
            r#"{"tools": [{"name": "a", "inputSchema": {}}]}"#,
            FormatSelection::Explicit(InputFormat::OpenAi)
        )
        .is_err()
    );
}

#[test]
fn rejects_ambiguous_sibling_result_and_tools_envelopes() {
    let cases = [
        // Both result.tools (non-empty) and top-level tools
        r#"{"result":{"tools":[{"name":"a"}]},"tools":[{"name":"b"}]}"#,
        // Decoy empty result.tools alongside top-level tools
        r#"{"result":{"tools":[]},"tools":[{"name":"b"}]}"#,
        // Result object without tools alongside top-level tools
        r#"{"result":{},"tools":[{"name":"b"}]}"#,
        // Result null alongside top-level tools
        r#"{"result":null,"tools":[{"name":"b"}]}"#,
    ];

    for input in cases {
        for sel in [
            FormatSelection::Auto,
            FormatSelection::Explicit(InputFormat::Mcp),
            FormatSelection::Explicit(InputFormat::OpenAi),
            FormatSelection::Explicit(InputFormat::Anthropic),
        ] {
            let err = parse_catalog(input, sel).unwrap_err();
            assert!(
                matches!(err, scopedrift::Error::Schema(_)),
                "expected Error::Schema for {input} ({sel:?}), got {err:?}"
            );
            assert!(
                err.to_string().contains(
                    "ambiguous catalog envelope: contains both `result` and top-level `tools`"
                ),
                "unexpected error message for {input} ({sel:?}): {err}"
            );
        }
    }
}

#[test]
fn rejects_ambiguous_mixed_format_tool_objects() {
    let mixed_cases = [
        // OpenAI + MCP inputSchema
        r#"{"tools":[{"type":"function","function":{"name":"a"},"inputSchema":{"type":"object"}}]}"#,
        // OpenAI + MCP annotations
        r#"{"tools":[{"type":"function","function":{"name":"a"},"annotations":{"readOnlyHint":true}}]}"#,
        // OpenAI + Anthropic input_schema
        r#"[{"type":"function","function":{"name":"a"},"input_schema":{"type":"object"}}]"#,
        // Anthropic + MCP inputSchema
        r#"{"tools":[{"name":"a","input_schema":{"type":"object"},"inputSchema":{"type":"object"}}]}"#,
        // Anthropic + MCP annotations
        r#"[{"name":"a","input_schema":{"type":"object"},"annotations":{"readOnlyHint":true}}]"#,
        // Cross-item mixed array (MCP + Anthropic)
        r#"{"tools":[{"name":"a","inputSchema":{"type":"object"}},{"name":"b","input_schema":{"type":"object"}}]}"#,
        // Cross-item mixed array (OpenAI + MCP)
        r#"{"tools":[{"type":"function","function":{"name":"a"}},{"name":"b","inputSchema":{"type":"object"}}]}"#,
    ];

    for input in mixed_cases {
        let err = parse_catalog(input, FormatSelection::Auto).unwrap_err();
        assert!(
            matches!(err, scopedrift::Error::Schema(_)),
            "expected Error::Schema in auto mode for {input}, got {err:?}"
        );
        assert!(
            err.to_string()
                .contains("ambiguous tool definition mixes multiple schema formats"),
            "unexpected error message in auto mode for {input}: {err}"
        );

        // Explicit parsers must also fail closed on mixed definitions.
        for fmt in [
            InputFormat::Mcp,
            InputFormat::OpenAi,
            InputFormat::Anthropic,
        ] {
            let explicit_err = parse_catalog(input, FormatSelection::Explicit(fmt));
            assert!(
                matches!(explicit_err, Err(scopedrift::Error::Schema(_))),
                "expected Error::Schema in explicit {fmt} mode for {input}, got {explicit_err:?}"
            );
        }
    }
}
