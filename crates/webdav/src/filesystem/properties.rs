use super::*;
use auth::user::storage::{FileProperty, PropertyChange};
use contracts::files::{MAX_PROPERTY_NAME_BYTES, MAX_PROPERTY_NAMESPACE_BYTES};

type PropertyPatch = Vec<(bool, DavProp)>;
type PropertyStatuses = Vec<(http::StatusCode, DavProp)>;

fn preflight_patch(patch: PropertyPatch) -> std::result::Result<PropertyPatch, PropertyStatuses> {
    let invalid = |p: &DavProp| {
        p.namespace.as_deref() == Some("DAV:")
            || p.name.is_empty()
            || p.name.len() > MAX_PROPERTY_NAME_BYTES
            || p.namespace
                .as_ref()
                .is_some_and(|n| n.len() > MAX_PROPERTY_NAMESPACE_BYTES)
    };
    if patch.iter().any(|(_, p)| invalid(p)) {
        return Err(patch
            .into_iter()
            .map(|(_, p)| {
                (
                    if invalid(&p) {
                        http::StatusCode::FORBIDDEN
                    } else {
                        http::StatusCode::FAILED_DEPENDENCY
                    },
                    p,
                )
            })
            .collect());
    }
    Ok(patch)
}

fn split_patch(patch: PropertyPatch) -> (Vec<PropertyChange>, PropertyStatuses) {
    let mut changes = Vec::with_capacity(patch.len());
    let mut statuses = Vec::with_capacity(patch.len());
    for (set, mut p) in patch {
        // Keep XML presence in the response metadata while lending its buffer
        // to the storage patch. This also distinguishes Some(empty) from None.
        let value = p.xml.as_mut().map(std::mem::take).unwrap_or_default();
        changes.push(PropertyChange {
            set,
            property: FileProperty {
                namespace: p.namespace.clone().unwrap_or_default(),
                name: p.name.clone(),
                value,
            },
        });
        statuses.push((http::StatusCode::OK, p));
    }
    (changes, statuses)
}

fn restore_patch_xml(
    changes: Vec<PropertyChange>,
    mut statuses: PropertyStatuses,
) -> PropertyStatuses {
    debug_assert_eq!(changes.len(), statuses.len());
    for (change, (_, p)) in changes.into_iter().zip(&mut statuses) {
        if let Some(xml) = &mut p.xml {
            *xml = change.property.value;
        }
    }
    statuses
}

/// One node's storage result, including failures. The pinned dav-server
/// PROPFIND writer visits each DAV path once, completing all property callbacks
/// for that path before advancing to the next node (including at Depth: 1).
/// Retaining only the current record keeps memory independent of directory size.
pub(super) struct PropertySnapshot {
    path: String,
    result: FsResult<Vec<FileProperty>>,
}

impl Files {
    pub(super) async fn with_properties<T>(
        &self,
        p: &str,
        select: impl FnOnce(&[FileProperty]) -> FsResult<T>,
    ) -> FsResult<T> {
        // Check permissions on every callback, including snapshot hits.
        self.require(p, "get")?;
        // The property read callbacks are only used by PROPFIND. Files and
        // its clones belong to that one request, never to the gateway, so
        // subsequent requests (including after a version change) start fresh.
        // Serialize only this request's property reads, not other requests' I/O.
        let mut snapshot = self.1.lock().await;
        if snapshot.as_ref().is_none_or(|s| s.path != p) {
            *snapshot = None;
            let scope = self.0.clone();
            let path = p.to_owned();
            let result = self
                .0
                .state()
                .work(move || {
                    scope
                        .state()
                        .files
                        .as_properties()
                        .ok_or(model::Error::InvalidArgument(
                            "file properties unsupported".into(),
                        ))?
                        .properties(scope.share(), &path)
                })
                .await
                .map_err(|e| error(&self.0, e));
            *snapshot = Some(PropertySnapshot {
                path: p.to_owned(),
                result,
            });
        }
        let properties = snapshot
            .as_ref()
            .ok_or(FsError::GeneralFailure)?
            .result
            .as_ref()
            .map_err(|e| *e)?;
        select(properties)
    }

    pub(super) async fn patch(
        &self,
        p: &DavPath,
        patch: PropertyPatch,
    ) -> FsResult<PropertyStatuses> {
        let path = path(p)?;
        self.require(&path, "put")?;
        let patch = match preflight_patch(patch) {
            Ok(patch) => patch,
            Err(statuses) => return Ok(statuses),
        };
        // PROPPATCH is dispatched with a fresh Files instance; also discard
        // any property snapshot before a direct adapter mutation.
        *self.1.lock().await = None;
        let (changes, statuses) = split_patch(patch);
        let node = self.node(&path).await?;
        let scope = self.0.clone();
        let (modified, changes) = self
            .0
            .state()
            .work(move || {
                let modified = scope
                    .state()
                    .files
                    .as_properties()
                    .ok_or(model::Error::InvalidArgument(
                        "file properties unsupported".into(),
                    ))?
                    .patch_properties(scope.share(), &path, &node.version, &changes)?;
                Ok((modified, changes))
            })
            .await
            .map_err(|e| error(&self.0, e))?;
        self.0
            .publish_node(modified)
            .map_err(|_| FsError::GeneralFailure)?;
        Ok(restore_patch_xml(changes, statuses))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::files::MAX_PROPERTY_CHANGES;
    use http::StatusCode;

    fn property(name: &str, namespace: Option<&str>) -> DavProp {
        DavProp {
            name: name.into(),
            prefix: None,
            namespace: namespace.map(str::to_owned),
            xml: None,
        }
    }

    #[test]
    fn property_name_and_namespace_byte_boundaries() {
        let text_bytes = |n| format!("{}{}", "é".repeat(n / 2), "x".repeat(n % 2));
        let name = text_bytes(MAX_PROPERTY_NAME_BYTES);
        let namespace = text_bytes(MAX_PROPERTY_NAMESPACE_BYTES);
        let accepted = preflight_patch(vec![
            (true, property(&name, Some(&namespace))),
            (false, property("name", None)),
            (true, property("name", Some(""))),
        ])
        .unwrap();
        assert_eq!(accepted.len(), 3);
        assert_eq!(accepted[0].1.name.len(), MAX_PROPERTY_NAME_BYTES);
        assert_eq!(
            accepted[0].1.namespace.as_ref().unwrap().len(),
            MAX_PROPERTY_NAMESPACE_BYTES
        );

        // Any invalid property must reject the entire patch, without forwarding
        // even the valid sibling to the storage port. Preserve response order.
        let invalid_name = format!("{name}x");
        let invalid_namespace = format!("{namespace}x");
        let rejected = preflight_patch(vec![
            (true, property(&name, Some(&namespace))),
            (true, property(&invalid_name, Some(&namespace))),
            (false, property(&name, Some(&invalid_namespace))),
            (true, property("", None)),
            (false, property("getetag", Some("DAV:"))),
            (false, property("name", None)),
        ])
        .unwrap_err();
        assert_eq!(
            rejected
                .iter()
                .map(|(status, _)| *status)
                .collect::<Vec<_>>(),
            [
                StatusCode::FAILED_DEPENDENCY,
                StatusCode::FORBIDDEN,
                StatusCode::FORBIDDEN,
                StatusCode::FORBIDDEN,
                StatusCode::FORBIDDEN,
                StatusCode::FAILED_DEPENDENCY,
            ]
        );
        assert_eq!(rejected[1].1.name, invalid_name);
        assert_eq!(
            rejected[2].1.namespace.as_deref(),
            Some(invalid_namespace.as_str())
        );
        assert_eq!(rejected[4].1.namespace.as_deref(), Some("DAV:"));
    }

    #[test]
    fn property_patch_count_stays_delegated_to_storage() {
        // The storage contract owns batch-size rejection and WebDAV's existing
        // resource-error mapping; shape preflight must not replace that status.
        for count in [MAX_PROPERTY_CHANGES, MAX_PROPERTY_CHANGES + 1] {
            let patch = vec![(true, property("name", None)); count];
            assert_eq!(preflight_patch(patch).unwrap().len(), count);
        }
    }

    #[test]
    fn patch_round_trip_moves_xml_payload_without_cloning_and_preserves_status_metadata() {
        let payload = b"<tag>large-xml-payload</tag>".to_vec();
        let payload_ptr = payload.as_ptr();
        let patch = vec![
            (
                true,
                DavProp {
                    name: "author".into(),
                    prefix: Some("x".into()),
                    namespace: Some("urn:example".into()),
                    xml: Some(payload),
                },
            ),
            (
                false,
                DavProp {
                    name: "obsolete".into(),
                    prefix: None,
                    namespace: None,
                    xml: None,
                },
            ),
            (
                true,
                DavProp {
                    name: "empty".into(),
                    prefix: None,
                    namespace: None,
                    xml: Some(Vec::new()),
                },
            ),
        ];

        let (changes, statuses) = split_patch(patch);
        assert_eq!(changes.len(), 3);
        assert!(changes[0].set);
        assert_eq!(changes[0].property.namespace, "urn:example");
        assert_eq!(changes[0].property.name, "author");
        assert_eq!(changes[0].property.value, b"<tag>large-xml-payload</tag>");
        // XML bytes must move directly into PropertyChange without reallocation/copy.
        assert_eq!(changes[0].property.value.as_ptr(), payload_ptr);

        assert!(!changes[1].set);
        assert_eq!(changes[1].property.namespace, "");
        assert_eq!(changes[1].property.name, "obsolete");
        assert!(changes[1].property.value.is_empty());

        assert_eq!(statuses.len(), 3);
        assert_eq!(statuses[0].0, StatusCode::OK);
        assert_eq!(statuses[0].1.name, "author");
        assert_eq!(statuses[0].1.prefix.as_deref(), Some("x"));
        assert_eq!(statuses[0].1.namespace.as_deref(), Some("urn:example"));
        assert_eq!(statuses[0].1.xml.as_deref(), Some(&[][..]));

        assert_eq!(statuses[1].0, StatusCode::OK);
        assert_eq!(statuses[1].1.name, "obsolete");
        assert_eq!(statuses[1].1.prefix, None);
        assert_eq!(statuses[1].1.namespace, None);
        assert!(statuses[1].1.xml.is_none());

        let statuses = restore_patch_xml(changes, statuses);
        let xml = statuses[0].1.xml.as_ref().unwrap();
        assert_eq!(xml, b"<tag>large-xml-payload</tag>");
        assert_eq!(xml.as_ptr(), payload_ptr);
        assert!(statuses[1].1.xml.is_none());
        assert_eq!(statuses[2].1.xml.as_deref(), Some(&[][..]));
    }
}
