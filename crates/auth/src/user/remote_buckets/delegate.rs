//! Trait-delegation helper macro for thin app wrappers around [`super::RemoteBucketStorage`].

/// Implements [`crate::user::Catalog`] and [`crate::user::storage::Storage`] on a thin app
/// wrapper by delegating to an inner [`crate::user::remote_buckets::RemoteBucketStorage`] field.
#[macro_export]
macro_rules! delegate_remote_bucket_storage {
    ($wrapper:ty => $field:ident) => {
        impl $crate::user::Catalog for $wrapper {
            fn buckets(&self) -> ::std::vec::Vec<::std::string::String> {
                $crate::user::Catalog::buckets(&self.$field)
            }

            fn list(
                &self,
                bucket: &str,
                prefix: &str,
                after: ::std::option::Option<&str>,
                limit: usize,
            ) -> $crate::user::remote_buckets::StorageResult<$crate::user::Page> {
                $crate::user::Catalog::list(&self.$field, bucket, prefix, after, limit)
            }
        }

        impl $crate::user::storage::Storage for $wrapper {
            fn supports_mkdir(&self, bucket: &str) -> bool {
                $crate::user::storage::Storage::supports_mkdir(&self.$field, bucket)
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
            ) -> $crate::user::remote_buckets::StorageResult<$crate::user::storage::Directory> {
                $crate::user::storage::Storage::list(&self.$field, share, path, after, limit)
            }

            fn stat(
                &self,
                share: &str,
                path: &str,
            ) -> $crate::user::remote_buckets::StorageResult<$crate::user::storage::Node> {
                $crate::user::storage::Storage::stat(&self.$field, share, path)
            }

            fn download(
                &self,
                share: &str,
                path: &str,
                version: &str,
                output: &mut dyn ::std::io::Write,
            ) -> $crate::user::remote_buckets::StorageResult<()> {
                $crate::user::storage::Storage::download(&self.$field, share, path, version, output)
            }

            fn upload(
                &self,
                share: &str,
                path: &str,
                input: &mut dyn ::std::io::Read,
            ) -> $crate::user::remote_buckets::StorageResult<$crate::user::storage::Node> {
                $crate::user::storage::Storage::upload(&self.$field, share, path, input)
            }

            fn upload_typed(
                &self,
                share: &str,
                path: &str,
                input: &mut dyn ::std::io::Read,
                content_type: &str,
            ) -> $crate::user::remote_buckets::StorageResult<$crate::user::storage::Node> {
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
            ) -> $crate::user::remote_buckets::StorageResult<$crate::user::storage::Node> {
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
            ) -> $crate::user::remote_buckets::StorageResult<()> {
                $crate::user::storage::Storage::mkdir(&self.$field, share, path)
            }

            fn delete(
                &self,
                share: &str,
                path: &str,
                version: &str,
            ) -> $crate::user::remote_buckets::StorageResult<()> {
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
            ) -> $crate::user::remote_buckets::StorageResult<$crate::user::storage::Node> {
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
            ) -> $crate::user::remote_buckets::StorageResult<$crate::user::storage::MoveOutcome>
            {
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
