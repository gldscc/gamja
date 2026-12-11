use super::segment_markdown;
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
