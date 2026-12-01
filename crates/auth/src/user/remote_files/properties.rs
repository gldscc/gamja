//! `PropertyStorage` implementation for [`super::RemoteFilesStorage`].

use super::{
    RemoteFilesStorage,
    io::{map_files_error, to_node},
    policy::RemoteFilesPolicy,
};
use crate::user::storage::{Node, PropertyStorage};
use contracts::{
    FileProperty,
    files::{EntryCondition, PropertyChange},
};
use model::Result;

impl<P: RemoteFilesPolicy> PropertyStorage for RemoteFilesStorage<P> {
    fn properties(&self, share: &str, path: &str) -> Result<Vec<FileProperty>> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            a.files.properties_get(inode).map_err(map_files_error)
        })
    }

    fn patch_properties(
        &self,
        share: &str,
        path: &str,
        version: &str,
        changes: &[(bool, FileProperty)],
    ) -> Result<Node> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            let (parent, name) = if path.is_empty() {
                (a.root, ".".to_owned())
            } else {
                a.parent(path)?
            };
            let wire_changes: Vec<PropertyChange> = changes
                .iter()
                .map(|(set, property)| PropertyChange {
                    set: *set,
                    property: property.clone(),
                })
                .collect();
            let next = a
                .files
                .properties_patch(
                    parent,
                    &name,
                    EntryCondition::Version {
                        inode: attrs.inode,
                        generation: attrs.generation,
                        change: attrs.change,
                    },
                    &wire_changes,
                )
                .map_err(map_files_error)?;
            Ok(to_node(name, next))
        })
    }
}
