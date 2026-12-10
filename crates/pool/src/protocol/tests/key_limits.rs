//! Boundary regression tests for canonical object key limits in `ScopedObjects`.
use super::object_info;
use crate::protocol::{SYSTEM_DATASET, ScopedObjects};
use contracts::ObjectService;
use model::*;
use parking_lot::Mutex;
use std::{
    io::{Read, Write},
    sync::Arc,
};

#[derive(Default)]
struct RecordingObjects {
    keys: Mutex<Vec<String>>,
    lists: Mutex<Vec<(String, Option<String>)>>,
}

impl RecordingObjects {
    fn take_keys(&self) -> Vec<String> {
        std::mem::take(&mut *self.keys.lock())
    }

    fn take_lists(&self) -> Vec<(String, Option<String>)> {
        std::mem::take(&mut *self.lists.lock())
    }
}

impl ObjectService for RecordingObjects {
    fn head_object(&self, d: DatasetId, k: &str) -> Result<ObjectInfo> {
        self.keys.lock().push(k.to_owned());
        Ok(object_info(d, k.to_owned(), 0, Vec::new()))
    }

    fn put_object(
        &self,
        d: DatasetId,
        k: &str,
        input: &mut dyn Read,
        _: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let mut body = Vec::new();
        input.read_to_end(&mut body)?;
        self.keys.lock().push(k.to_owned());
        {
            let info = object_info(d, k.to_owned(), body.len() as u64, metadata.to_vec());
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }

    fn put_object_bytes(
        &self,
        d: DatasetId,
        k: &str,
        input: &[u8],
        _: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.keys.lock().push(k.to_owned());
        {
            let info = object_info(d, k.to_owned(), input.len() as u64, metadata.to_vec());
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }

    fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
        Ok(())
    }

    fn delete_object(&self, _: DatasetId, k: &str, _: ObjectCondition) -> Result<()> {
        self.keys.lock().push(k.to_owned());
        Ok(())
    }

    fn list_objects(
        &self,
        _: DatasetId,
        prefix: &str,
        after: Option<&str>,
        _: usize,
    ) -> Result<ObjectPage> {
        self.lists
            .lock()
            .push((prefix.to_owned(), after.map(str::to_owned)));
        Ok(ObjectPage {
            objects: Vec::new(),
            next_cursor: None,
        })
    }

    fn rename_object(&self, _: DatasetId, src: &str, dst: &str) -> Result<()> {
        let mut keys = self.keys.lock();
        keys.push(src.to_owned());
        keys.push(dst.to_owned());
        Ok(())
    }
}

fn assert_invalid_arg(err: Error, expected: &str) {
    match err {
        Error::InvalidArgument(msg) => assert_eq!(msg.as_ref(), expected),
        other => panic!("expected InvalidArgument({expected:?}), got {other:?}"),
    }
}

#[test]
fn scoped_object_key_boundaries_follow_canonical_limit() {
    let recorder = Arc::new(RecordingObjects::default());
    let scope = "proto-a";
    let prefix = format!("{scope}/");
    let scoped = ScopedObjects::new(recorder.clone(), scope).unwrap();
    let max_logical = MAX_OBJECT_KEY_BYTES - prefix.len();

    let exact = "k".repeat(max_logical);
    let expected_translated = format!("{prefix}{exact}");
    assert_eq!(expected_translated.len(), MAX_OBJECT_KEY_BYTES);

    let head = scoped.head_object(SYSTEM_DATASET, &exact).unwrap();
    assert_eq!(head.key, exact);
    let put = scoped
        .put_object(
            SYSTEM_DATASET,
            &exact,
            &mut &b"hi"[..],
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
    assert_eq!(put.info().key, exact);
    let put_bytes = scoped
        .put_object_bytes(SYSTEM_DATASET, &exact, b"hi", ObjectCondition::Any, &[])
        .unwrap();
    assert_eq!(put_bytes.info().key, exact);
    scoped
        .delete_object(SYSTEM_DATASET, &exact, ObjectCondition::Any)
        .unwrap();
    scoped
        .rename_object(SYSTEM_DATASET, &exact, &exact)
        .unwrap();
    assert_eq!(
        recorder.take_keys(),
        vec![
            expected_translated.clone(),
            expected_translated.clone(),
            expected_translated.clone(),
            expected_translated.clone(),
            expected_translated.clone(),
            expected_translated,
        ]
    );

    // Multi-byte UTF-8 keys are measured in UTF-8 bytes, matching MAX_OBJECT_KEY_BYTES.
    let utf8_exact = format!(
        "{}{}",
        "é".repeat(max_logical / 2),
        "a".repeat(max_logical % 2)
    );
    assert_eq!(utf8_exact.len(), max_logical);
    assert!(utf8_exact.chars().count() < max_logical);
    assert_eq!(
        scoped.head_object(SYSTEM_DATASET, &utf8_exact).unwrap().key,
        utf8_exact
    );
    assert_eq!(recorder.take_keys().len(), 1);

    let translated_overflow = "k".repeat(max_logical + 1);
    let logical_at_limit = "k".repeat(MAX_OBJECT_KEY_BYTES);
    let logical_overflow = "k".repeat(MAX_OBJECT_KEY_BYTES + 1);
    let utf8_overflow = format!("{utf8_exact}a");
    for bad in [
        "",
        translated_overflow.as_str(),
        logical_at_limit.as_str(),
        logical_overflow.as_str(),
        utf8_overflow.as_str(),
    ] {
        assert_invalid_arg(
            scoped.head_object(SYSTEM_DATASET, bad).unwrap_err(),
            "invalid protocol object key",
        );
        assert_invalid_arg(
            scoped
                .put_object(
                    SYSTEM_DATASET,
                    bad,
                    &mut &b"hi"[..],
                    ObjectCondition::Any,
                    &[],
                )
                .unwrap_err(),
            "invalid protocol object key",
        );
        assert_invalid_arg(
            scoped
                .put_object_bytes(SYSTEM_DATASET, bad, b"hi", ObjectCondition::Any, &[])
                .unwrap_err(),
            "invalid protocol object key",
        );
        assert_invalid_arg(
            scoped
                .delete_object(SYSTEM_DATASET, bad, ObjectCondition::Any)
                .unwrap_err(),
            "invalid protocol object key",
        );
        assert_invalid_arg(
            scoped.rename_object(SYSTEM_DATASET, bad, "ok").unwrap_err(),
            "invalid protocol object key",
        );
        assert_invalid_arg(
            scoped.rename_object(SYSTEM_DATASET, "ok", bad).unwrap_err(),
            "invalid protocol object key",
        );
        match scoped.open_read(SYSTEM_DATASET, bad) {
            Some(Err(err)) => assert_invalid_arg(err, "invalid protocol object key"),
            Some(Ok(_)) => panic!("expected open_read to reject invalid key"),
            None => panic!("expected open_read to return Some(Err(_)) for invalid key"),
        }
    }
    assert!(recorder.take_keys().is_empty());
}

#[test]
fn scoped_list_prefix_and_cursor_boundaries_follow_canonical_limit() {
    let recorder = Arc::new(RecordingObjects::default());
    let scope = "tenant-a";
    let prefix = format!("{scope}/");
    let scoped = ScopedObjects::tenant(recorder.clone(), scope).unwrap();
    let dataset = DatasetId(7);
    let max_logical = MAX_OBJECT_KEY_BYTES - prefix.len();

    let exact = "p".repeat(max_logical);
    let expected_prefix = format!("{prefix}{exact}");
    assert_eq!(expected_prefix.len(), MAX_OBJECT_KEY_BYTES);

    // Empty prefix is valid; exact translated limit for prefix and cursor is valid.
    scoped.list_objects(dataset, "", None, 10).unwrap();
    scoped
        .list_objects(dataset, &exact, Some(&exact), 10)
        .unwrap();
    assert_eq!(
        recorder.take_lists(),
        vec![
            (prefix.clone(), None),
            (expected_prefix.clone(), Some(expected_prefix)),
        ]
    );

    let translated_overflow = "p".repeat(max_logical + 1);
    let logical_at_limit = "p".repeat(MAX_OBJECT_KEY_BYTES);
    let logical_overflow = "p".repeat(MAX_OBJECT_KEY_BYTES + 1);
    for bad_prefix in [
        translated_overflow.as_str(),
        logical_at_limit.as_str(),
        logical_overflow.as_str(),
    ] {
        assert_invalid_arg(
            scoped
                .list_objects(dataset, bad_prefix, None, 10)
                .unwrap_err(),
            "invalid protocol prefix",
        );
    }

    for bad_cursor in ["", translated_overflow.as_str(), logical_at_limit.as_str()] {
        assert_invalid_arg(
            scoped
                .list_objects(dataset, "", Some(bad_cursor), 10)
                .unwrap_err(),
            "invalid protocol object key",
        );
    }
    assert!(recorder.take_lists().is_empty());
}

#[test]
fn nested_scopes_enforce_cumulative_canonical_limit() {
    let recorder = Arc::new(RecordingObjects::default());
    let inner: Arc<dyn ObjectService> =
        Arc::new(ScopedObjects::new(recorder.clone(), "inner").unwrap());
    let outer = ScopedObjects::new(inner, "outer").unwrap();
    let combined_prefix = "inner/outer/";
    let max_logical = MAX_OBJECT_KEY_BYTES - combined_prefix.len();

    let exact = "n".repeat(max_logical);
    let head = outer.head_object(SYSTEM_DATASET, &exact).unwrap();
    assert_eq!(head.key, exact);
    outer
        .list_objects(SYSTEM_DATASET, &exact, None, 10)
        .unwrap();
    assert_eq!(
        recorder.take_keys(),
        vec![format!("{combined_prefix}{exact}")]
    );
    assert_eq!(
        recorder.take_lists(),
        vec![(format!("{combined_prefix}{exact}"), None)]
    );

    let overflow = "n".repeat(max_logical + 1);
    assert_invalid_arg(
        outer.head_object(SYSTEM_DATASET, &overflow).unwrap_err(),
        "invalid protocol object key",
    );
    assert_invalid_arg(
        outer
            .list_objects(SYSTEM_DATASET, &overflow, None, 10)
            .unwrap_err(),
        "invalid protocol prefix",
    );
    assert!(recorder.take_keys().is_empty());
    assert!(recorder.take_lists().is_empty());
}
