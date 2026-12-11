use super::{segment_json, segment_markdown};
use crate::auto_rag::chunker::{ContentFormat, chunk_text};

#[test]
fn longer_backtick_fence_keeps_nested_shorter_fences_and_headings_together() {
    let doc = concat!(
        "# Intro\n\n",
        "````markdown\n",
        "```rust\n",
        "# Not a heading\n\n",
        "fn main() {}\n",
        "```\n",
        "~~~\n",
        "## Also not a heading\n",
        "~~~\n",
        "````\n\n",
        "# After\n",
        "Body text.\n",
    );

    let spans = segment_markdown(doc);
    let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

    assert_eq!(
        slices,
        vec![
            "# Intro\n",
            concat!(
                "````markdown\n",
                "```rust\n",
                "# Not a heading\n\n",
                "fn main() {}\n",
                "```\n",
                "~~~\n",
                "## Also not a heading\n",
                "~~~\n",
                "````\n",
            ),
            "# After\nBody text.\n",
        ]
    );
}

#[test]
fn mixed_delimiter_and_shorter_tilde_fences_do_not_close_enclosing_fence() {
    let doc = concat!(
        "~~~~md\n",
        "````\n",
        "# Inside tilde fence\n\n",
        "~~~\n",
        "still inside\n",
        "~~~~~\n\n",
        "# Outside\n",
    );

    let spans = segment_markdown(doc);
    let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

    assert_eq!(
        slices,
        vec![
            concat!(
                "~~~~md\n",
                "````\n",
                "# Inside tilde fence\n\n",
                "~~~\n",
                "still inside\n",
                "~~~~~\n",
            ),
            "# Outside\n",
        ]
    );
}

#[test]
fn closing_fence_requires_empty_trailing_info_and_inline_backticks_do_not_open() {
    let doc = concat!(
        "```inline```\n",
        "# Real Heading\n",
        "````markdown\n",
        "````rust\n",
        "# Still inside fence\n",
        "````   \r\n",
        "# After Heading\n",
    );

    let spans = segment_markdown(doc);
    let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

    assert_eq!(
        slices,
        vec![
            "```inline```\n",
            concat!(
                "# Real Heading\n",
                "````markdown\n",
                "````rust\n",
                "# Still inside fence\n",
                "````   \r\n",
            ),
            "# After Heading\n",
        ]
    );
}

#[test]
fn nested_fences_preserve_utf8_boundaries_and_chunk_spans() {
    let doc = concat!(
        "# 한글 제목 🚀\n\n",
        "````markdown\n",
        "```python\n",
        "# 주석 제목 — 분할 금지\n\n",
        "print(\"안녕하세요 🎉\")\n",
        "```\n",
        "~~~\n",
        "끝\n",
        "````\n\n",
        "# 다음 섹션\n",
        "본문입니다.\n",
    );

    let spans = segment_markdown(doc);
    assert_eq!(spans.len(), 3);
    for &(start, end) in &spans {
        assert!(doc.is_char_boundary(start));
        assert!(doc.is_char_boundary(end));
        assert!(start < end);
    }
    assert!(doc[spans[1].0..spans[1].1].contains("# 주석 제목 — 분할 금지"));
    assert!(doc[spans[1].0..spans[1].1].contains("print(\"안녕하세요 🎉\")"));

    let chunks = chunk_text(doc, ContentFormat::Markdown, 256, 0);
    assert_eq!(chunks.len(), 1);
    let chunk = &chunks[0];
    let expected = doc.trim();
    assert_eq!(chunk.byte_start, 0);
    assert_eq!(chunk.byte_end, expected.len());
    assert_eq!(chunk.text, expected);
    assert_eq!(doc.get(chunk.byte_start..chunk.byte_end), Some(expected));
}

#[test]
fn indented_code_fence_literals_do_not_open_fence_and_resume_at_heading() {
    let doc = concat!(
        "# Markdown Guide\n\n",
        "    ```python\n",
        "    ~~~python\n\n",
        "# Next section\n",
        "First paragraph.\n\n",
        "Second paragraph.\n",
    );

    let spans = segment_markdown(doc);
    let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

    assert_eq!(
        slices,
        vec![
            "# Markdown Guide\n",
            "    ```python\n    ~~~python\n",
            "# Next section\nFirst paragraph.\n",
            "Second paragraph.\n",
        ]
    );

    let tab_doc = concat!(
        "# Tab Guide\n\n",
        "\t```python\n",
        " \t~~~python\n\n",
        "# After tab examples\n",
        "Resumed paragraph.\n",
    );

    let tab_spans = segment_markdown(tab_doc);
    let tab_slices: Vec<&str> = tab_spans.iter().map(|&(s, e)| &tab_doc[s..e]).collect();

    assert_eq!(
        tab_slices,
        vec![
            "# Tab Guide\n",
            "\t```python\n \t~~~python\n",
            "# After tab examples\nResumed paragraph.\n",
        ]
    );
}

#[test]
fn indented_closing_fence_requires_fewer_than_four_columns() {
    let doc = concat!(
        "# Intro\n\n",
        "   ```rust\n",
        "   # Not a heading\n\n",
        "    ```\n",
        "\t```\n",
        "   # Still inside fence\n",
        "  ```\n\n",
        "# After\n",
        "Body text.\n",
    );

    let spans = segment_markdown(doc);
    let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

    assert_eq!(
        slices,
        vec![
            "# Intro\n",
            concat!(
                "   ```rust\n",
                "   # Not a heading\n\n",
                "    ```\n",
                "\t```\n",
                "   # Still inside fence\n",
                "  ```\n",
            ),
            "# After\nBody text.\n",
        ]
    );
}

#[test]
fn list_item_fence_indentation_is_measured_relative_to_item_content_column() {
    let doc = concat!(
        "- Example\n\n",
        "  ~~~rust\n",
        "  let x = 1;\n",
        "    ~~~\n\n",
        "# After\n",
        "Body\n",
    );

    let spans = segment_markdown(doc);
    let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

    assert_eq!(
        slices,
        vec![
            "- Example\n",
            "  ~~~rust\n  let x = 1;\n    ~~~\n",
            "# After\nBody\n",
        ]
    );
}

#[test]
fn unclosed_list_item_fence_ends_when_containing_item_ends() {
    let doc = concat!(
        "- ~~~rust\n",
        "  let x = 1;\n",
        "# After\n",
        "First.\n\n",
        "Second.\n",
    );

    let spans = segment_markdown(doc);
    let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

    assert_eq!(
        slices,
        vec![
            "- ~~~rust\n  let x = 1;\n",
            "# After\nFirst.\n",
            "Second.\n",
        ]
    );
}

#[test]
fn thematic_break_precedes_list_indentation_so_indented_code_does_not_open_fence() {
    let doc = concat!(
        "- - -\n\n",
        "    ~~~rust\n",
        "    literal\n\n",
        "# After\n",
        "Body\n",
    );

    let spans = segment_markdown(doc);
    let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();

    assert_eq!(
        slices,
        vec!["- - -\n", "    ~~~rust\n    literal\n", "# After\nBody\n",]
    );

    let no_blank_doc = concat!(
        "* * *\n\n",
        "    ~~~rust\n",
        "    literal\n",
        "# After\n",
        "Body\n",
    );

    let no_blank_spans = segment_markdown(no_blank_doc);
    let no_blank_slices: Vec<&str> = no_blank_spans
        .iter()
        .map(|&(s, e)| &no_blank_doc[s..e])
        .collect();

    assert_eq!(
        no_blank_slices,
        vec!["* * *\n", "    ~~~rust\n    literal\n", "# After\nBody\n",]
    );
}

#[test]
fn json_array_preserves_strings_primitives_and_nested_containers() {
    let doc = concat!(
        r#"["alpha", {"k": 1}, "beta", 42, true, false, null, "#,
        r#"[1, "nested"], "감자 🚀", "a, \"b\"]c", ""]"#,
    );

    let spans = segment_json(doc);
    let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();
    let expected = vec![
        r#""alpha""#,
        r#"{"k": 1}"#,
        r#""beta""#,
        "42",
        "true",
        "false",
        "null",
        r#"[1, "nested"]"#,
        r#""감자 🚀""#,
        r#""a, \"b\"]c""#,
        r#""""#,
    ];
    assert_eq!(slices, expected);

    let chunks = chunk_text(doc, ContentFormat::Json, 12, 0);
    assert!(chunks.len() >= 2);
    for item in &expected {
        assert!(
            chunks.iter().any(|c| c.text.contains(item)),
            "missing JSON array item {item} in chunks: {chunks:?}"
        );
    }
}

#[test]
fn json_string_only_array_and_object_preserve_all_entries() {
    let str_array = r#"  ["first", "second", "third"]  "#;
    let arr_spans = segment_json(str_array);
    let arr_slices: Vec<&str> = arr_spans.iter().map(|&(s, e)| &str_array[s..e]).collect();
    assert_eq!(arr_slices, vec![r#""first""#, r#""second""#, r#""third""#]);

    let obj = r#"{"a": "alpha", "b": [1, "two"], "c": {"flag": true}}"#;
    let obj_spans = segment_json(obj);
    let obj_slices: Vec<&str> = obj_spans.iter().map(|&(s, e)| &obj[s..e]).collect();
    assert_eq!(
        obj_slices,
        vec![
            r#""a": "alpha""#,
            r#""b": [1, "two"]"#,
            r#""c": {"flag": true}"#,
        ]
    );

    assert_eq!(segment_json("[]"), vec![(0, 2)]);
    assert_eq!(segment_json("{}"), vec![(0, 2)]);
}

#[test]
fn json_array_preserves_empty_container_elements() {
    assert_eq!(
        segment_json("[{}, [], null, [ ], { }]"),
        vec![(1, 3), (5, 7), (9, 13), (15, 18), (20, 23)]
    );
}

#[test]
fn ndjson_preserves_empty_container_records() {
    assert_eq!(
        segment_json("null\n{}\n[]\n"),
        vec![(0, 4), (5, 7), (8, 10)]
    );
    assert_eq!(
        segment_json("[1, 2]\n  { }  \n[ ]\n"),
        vec![(1, 2), (4, 5), (9, 12), (15, 18)]
    );
}

#[test]
fn ndjson_preserves_mixed_objects_arrays_strings_and_primitives() {
    let doc = concat!(
        r#"{"id": 1, "msg": "first line"}"#,
        "\n",
        r#"["alpha", {"k": 2}, "beta", 99]"#,
        "\n",
        r#""standalone string with spaces""#,
        "\n",
        "-3.14\n",
        "true\n",
        "false\n",
        "null",
    );

    let spans = segment_json(doc);
    let slices: Vec<&str> = spans.iter().map(|&(s, e)| &doc[s..e]).collect();
    let expected = vec![
        r#""id": 1"#,
        r#""msg": "first line""#,
        r#""alpha""#,
        r#"{"k": 2}"#,
        r#""beta""#,
        "99",
        r#""standalone string with spaces""#,
        "-3.14",
        "true",
        "false",
        "null",
    ];
    assert_eq!(slices, expected);

    let chunks = chunk_text(doc, ContentFormat::Json, 12, 0);
    assert!(chunks.len() >= 2);
    for item in &expected {
        assert!(
            chunks.iter().any(|c| c.text.contains(item)),
            "missing NDJSON value {item} in chunks: {chunks:?}"
        );
    }
}
