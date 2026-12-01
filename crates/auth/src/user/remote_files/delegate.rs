//! Trait-delegation helper macro for thin app wrappers around [`super::RemoteFilesStorage`].

/// Implements [`crate::user::storage::Storage`], [`crate::user::storage::CollectionStorage`],
/// and [`crate::user::storage::PropertyStorage`] on a thin app wrapper by delegating to an
/// inner [`crate::user::remote_files::RemoteFilesStorage`] field.
#[macro_export]
macro_rules! delegate_remote_files_storage {
    ($wrapper:ty => $field:ident) => {
        impl $crate::user::storage::CollectionStorage for $wrapper {
            fn tree_epoch(&self, share: &str) -> $crate::user::remote_files::StorageResult<u64> {
                $crate::user::storage::CollectionStorage::tree_epoch(&self.$field, share)
            }

            fn copy_collection(
                &self,
                edit: $crate::user::storage::Collection<'_>,
                cancel: &::std::sync::atomic::AtomicBool,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::Node> {
                $crate::user::storage::CollectionStorage::copy_collection(
                    &self.$field,
                    edit,
                    cancel,
                )
            }

            fn move_collection(
                &self,
                edit: $crate::user::storage::Collection<'_>,
                cancel: &::std::sync::atomic::AtomicBool,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::MoveOutcome> {
                $crate::user::storage::CollectionStorage::move_collection(
                    &self.$field,
                    edit,
                    cancel,
                )
            }
        }

        impl $crate::user::storage::PropertyStorage for $wrapper {
            fn properties(
                &self,
                share: &str,
                path: &str,
            ) -> $crate::user::remote_files::StorageResult<
                ::std::vec::Vec<$crate::user::storage::FileProperty>,
            > {
                $crate::user::storage::PropertyStorage::properties(&self.$field, share, path)
            }

            fn patch_properties(
                &self,
                share: &str,
                path: &str,
                version: &str,
                changes: &[(bool, $crate::user::storage::FileProperty)],
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::Node> {
                $crate::user::storage::PropertyStorage::patch_properties(
                    &self.$field,
                    share,
                    path,
                    version,
                    changes,
                )
            }
        }

        impl $crate::user::storage::Storage for $wrapper {
            fn as_collection(
                &self,
            ) -> ::std::option::Option<&dyn $crate::user::storage::CollectionStorage> {
                ::std::option::Option::Some(self)
            }

            fn as_properties(
                &self,
            ) -> ::std::option::Option<&dyn $crate::user::storage::PropertyStorage> {
                ::std::option::Option::Some(self)
            }

            fn bind(
                &self,
                share: &str,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::Binding> {
                $crate::user::storage::Storage::bind(&self.$field, share)
            }

            fn open_read(
                &self,
                share: &str,
                path: &str,
                version: &str,
            ) -> $crate::user::remote_files::StorageResult<
                ::std::boxed::Box<dyn $crate::user::storage::Reader>,
            > {
                $crate::user::storage::Storage::open_read(&self.$field, share, path, version)
            }

            fn copy_conditional(
                &self,
                share: &str,
                path: &str,
                version: &str,
                target: &str,
                target_version: ::std::option::Option<&str>,
                cancel: &::std::sync::atomic::AtomicBool,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::Node> {
                $crate::user::storage::Storage::copy_conditional(
                    &self.$field,
                    share,
                    path,
                    version,
                    target,
                    target_version,
                    cancel,
                )
            }

            fn move_conditional(
                &self,
                share: &str,
                path: &str,
                version: &str,
                target: &str,
                target_version: ::std::option::Option<&str>,
                cancel: &::std::sync::atomic::AtomicBool,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::MoveOutcome> {
                $crate::user::storage::Storage::move_conditional(
                    &self.$field,
                    share,
                    path,
                    version,
                    target,
                    target_version,
                    cancel,
                )
            }

            fn shares(&self) -> ::std::vec::Vec<$crate::user::storage::Share> {
                $crate::user::storage::Storage::shares(&self.$field)
            }

            fn list(
                &self,
                share: &str,
                path: &str,
                after: ::std::option::Option<&str>,
                limit: usize,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::Directory> {
                $crate::user::storage::Storage::list(&self.$field, share, path, after, limit)
            }

            fn stat(
                &self,
                share: &str,
                path: &str,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::Node> {
                $crate::user::storage::Storage::stat(&self.$field, share, path)
            }

            fn download(
                &self,
                share: &str,
                path: &str,
                version: &str,
                output: &mut dyn ::std::io::Write,
            ) -> $crate::user::remote_files::StorageResult<()> {
                $crate::user::storage::Storage::download(&self.$field, share, path, version, output)
            }

            fn upload(
                &self,
                share: &str,
                path: &str,
                input: &mut dyn ::std::io::Read,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::Node> {
                $crate::user::storage::Storage::upload(&self.$field, share, path, input)
            }

            fn upload_typed(
                &self,
                share: &str,
                path: &str,
                input: &mut dyn ::std::io::Read,
                content_type: &str,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::Node> {
                $crate::user::storage::Storage::upload_typed(
                    &self.$field,
                    share,
                    path,
                    input,
                    content_type,
                )
            }

            fn replace(
                &self,
                share: &str,
                path: &str,
                version: &str,
                input: &mut dyn ::std::io::Read,
                content_type: &str,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::Node> {
                $crate::user::storage::Storage::replace(
                    &self.$field,
                    share,
                    path,
                    version,
                    input,
                    content_type,
                )
            }

            fn mkdir(
                &self,
                share: &str,
                path: &str,
            ) -> $crate::user::remote_files::StorageResult<()> {
                $crate::user::storage::Storage::mkdir(&self.$field, share, path)
            }

            fn delete(
                &self,
                share: &str,
                path: &str,
                version: &str,
            ) -> $crate::user::remote_files::StorageResult<()> {
                $crate::user::storage::Storage::delete(&self.$field, share, path, version)
            }

            fn copy(
                &self,
                share: &str,
                path: &str,
                version: &str,
                target_share: &str,
                target: &str,
                cancel: &::std::sync::atomic::AtomicBool,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::Node> {
                $crate::user::storage::Storage::copy(
                    &self.$field,
                    share,
                    path,
                    version,
                    target_share,
                    target,
                    cancel,
                )
            }

            fn move_item(
                &self,
                share: &str,
                path: &str,
                version: &str,
                target_share: &str,
                target: &str,
                cancel: &::std::sync::atomic::AtomicBool,
            ) -> $crate::user::remote_files::StorageResult<$crate::user::storage::MoveOutcome> {
                $crate::user::storage::Storage::move_item(
                    &self.$field,
                    share,
                    path,
                    version,
                    target_share,
                    target,
                    cancel,
                )
            }
        }
    };
}
