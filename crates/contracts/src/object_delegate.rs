//! Declarative delegation macros for [`crate::ObjectService`], [`crate::ObjectCloning`],
//! and [`crate::ObjectPublication`] decorators.
//!
//! Decorators invoke [`crate::delegate_object_service!`] inside their `impl ObjectService`
//! block to generate pass-through, condition-gated, dataset-routed, guarded, or
//! lease-scoped forwarding methods while keeping custom intercepted methods as normal
//! Rust code.

#[doc(hidden)]
pub mod __private {
    pub use model::{
        DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
    };
    pub use std::{
        io::{Read, Write},
        sync::Arc,
    };
}

/// Generates [`crate::ObjectService`] delegation methods inside an `impl ObjectService` block.
///
/// # Supported forms
///
/// 1. **Direct delegation** (`all`, any `ObjectService` method name, or
///    `cloning_as_self` / `publication_as_self` / `verified_frames_as_self`):
///    `delegate_object_service!(self => self.inner; shard, open_read, head_object, ...)`
/// 2. **Predicate-gated optional capability delegation** (`shard`, `cloning`,
///    `verified_frames`, `publication`, `prepare_put`):
///    `delegate_object_service!(self => when pred => self.inner; shard, cloning, ...)`
/// 3. **Dataset-routed delegation** (routes by `DatasetId`):
///    `delegate_object_service!(self, dataset => self.route(dataset); open_read, head_object, ...)`
/// 4. **Pre-checked / guarded delegation** (runs `$guard: Result<_>` before forwarding):
///    `delegate_object_service!(self, dataset => guard self.check(dataset) => self.inner; ...)`
/// 5. **Scoped fallible routing** (`enter` returns `Result<(Guard, Target)>` keeping `Guard`
///    alive for the duration of the inner call; optional `check` runs after entering):
///    `delegate_object_service!(self, dataset => enter self.enter_route(dataset); ...)`
///    `delegate_object_service!(self, dataset, key => enter self.enter_route(dataset), check self.check_key(dataset, key); ...)`
#[macro_export]
macro_rules! delegate_object_service {
    // 1. Direct delegation
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@direct $this, $inner, $method);)+
    };

    // 2. Predicate-gated optional capability delegation
    ($this:ident => when $cond:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@when $this, $cond, $inner, $method);)+
    };

    // 3. Pre-checked / guarded delegation
    ($this:ident, $dataset:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@guard $this, $dataset, $guard, $inner, $method);)+
    };

    // 4. Scoped fallible route
    ($this:ident, $dataset:ident => enter $enter:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@emit_op $this, $dataset, key, target, {
            let (_guard, target) = ($enter)?;
        }, $method);)+
    };

    // 5. Scoped fallible route + key check
    ($this:ident, $dataset:ident, $key:ident => enter $enter:expr, check $check:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@emit_op $this, $dataset, $key, target, {
            let (_guard, target) = ($enter)?;
            let _ = ($check)?;
        }, $method);)+
    };

    // 6. Dataset-routed delegation
    ($this:ident, $dataset:ident => $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@routed $this, $dataset, $target, $method);)+
    };

    // --- Direct dispatch ---
    (@direct $this:ident, $inner:expr, all) => {
        $crate::delegate_object_service!(
            $this => $inner;
            shard, open_read, verified_frames, cloning, publication, prepare_put,
            head_object, put_object, put_object_bytes, put_verified_buffered,
            get_range, delete_object, list_objects, rename_object,
        );
    };
    (@direct $this:ident, $inner:expr, shard) => {
        fn shard(&$this) -> ::core::option::Option<&dyn $crate::shard::ShardService> {
            ($inner).shard()
        }
    };
    (@direct $this:ident, $inner:expr, open_read) => {
        fn open_read(
            &$this,
            dataset: $crate::object_delegate::__private::DatasetId,
            key: &str,
        ) -> ::core::option::Option<$crate::object_delegate::__private::Result<$crate::shard::ReadReply>> {
            ($inner).open_read(dataset, key)
        }
    };
    (@direct $this:ident, $inner:expr, verified_frames) => {
        fn verified_frames(
            &$this,
            object: &$crate::object_delegate::__private::ObjectInfo,
        ) -> ::core::option::Option<&dyn $crate::frames::VerifiedFrameSource> {
            ($inner).verified_frames(object)
        }
    };
    (@direct $this:ident, $inner:expr, verified_frames_as_self) => {
        fn verified_frames(
            &$this,
            object: &$crate::object_delegate::__private::ObjectInfo,
        ) -> ::core::option::Option<&dyn $crate::frames::VerifiedFrameSource> {
            ($inner)
                .verified_frames(object)
                .map(|_| $this as &dyn $crate::frames::VerifiedFrameSource)
        }
    };
    (@direct $this:ident, $inner:expr, cloning) => {
        fn cloning(&$this) -> ::core::option::Option<&dyn $crate::ObjectCloning> {
            ($inner).cloning()
        }
    };
    (@direct $this:ident, $inner:expr, cloning_as_self) => {
        fn cloning(&$this) -> ::core::option::Option<&dyn $crate::ObjectCloning> {
            ($inner)
                .cloning()
                .map(|_| $this as &dyn $crate::ObjectCloning)
        }
    };
    (@direct $this:ident, $inner:expr, publication) => {
        fn publication(&$this) -> ::core::option::Option<&dyn $crate::ObjectPublication> {
            ($inner).publication()
        }
    };
    (@direct $this:ident, $inner:expr, publication_as_self) => {
        fn publication(&$this) -> ::core::option::Option<&dyn $crate::ObjectPublication> {
            ($inner)
                .publication()
                .map(|_| $this as &dyn $crate::ObjectPublication)
        }
    };
    (@direct $this:ident, $inner:expr, $op:ident) => {
        $crate::delegate_object_service!(@emit_op $this, dataset, key, target, {
            let target = &($inner);
        }, $op);
    };

    // --- Predicate-gated optional capabilities ---
    (@when $this:ident, $cond:expr, $inner:expr, shard) => {
        fn shard(&$this) -> ::core::option::Option<&dyn $crate::shard::ShardService> {
            if $cond { ($inner).shard() } else { ::core::option::Option::None }
        }
    };
    (@when $this:ident, $cond:expr, $inner:expr, cloning) => {
        fn cloning(&$this) -> ::core::option::Option<&dyn $crate::ObjectCloning> {
            if $cond { ($inner).cloning() } else { ::core::option::Option::None }
        }
    };
    (@when $this:ident, $cond:expr, $inner:expr, verified_frames) => {
        fn verified_frames(
            &$this,
            object: &$crate::object_delegate::__private::ObjectInfo,
        ) -> ::core::option::Option<&dyn $crate::frames::VerifiedFrameSource> {
            if $cond { ($inner).verified_frames(object) } else { ::core::option::Option::None }
        }
    };
    (@when $this:ident, $cond:expr, $inner:expr, publication) => {
        fn publication(&$this) -> ::core::option::Option<&dyn $crate::ObjectPublication> {
            if $cond { ($inner).publication() } else { ::core::option::Option::None }
        }
    };
    (@when $this:ident, $cond:expr, $inner:expr, prepare_put) => {
        fn prepare_put(
            $this: $crate::object_delegate::__private::Arc<Self>,
            dataset: $crate::object_delegate::__private::DatasetId,
            key: &str,
            bytes: usize,
        ) -> $crate::object_delegate::__private::Result<::core::option::Option<$crate::puts::PutPreparation>> {
            if $cond {
                ($inner).clone().prepare_put(dataset, key, bytes)
            } else {
                ::core::result::Result::Ok(::core::option::Option::None)
            }
        }
    };

    // --- Dataset-routed dispatch ---
    (@routed $this:ident, $dataset:ident, $target:expr, open_read) => {
        fn open_read(
            &$this,
            $dataset: $crate::object_delegate::__private::DatasetId,
            key: &str,
        ) -> ::core::option::Option<$crate::object_delegate::__private::Result<$crate::shard::ReadReply>> {
            ($target).open_read($dataset, key)
        }
    };
    (@routed $this:ident, $dataset:ident, $target:expr, $op:ident) => {
        $crate::delegate_object_service!(@emit_op $this, $dataset, key, target, {
            let target = $target;
        }, $op);
    };

    // --- Guarded dispatch ---
    (@guard $this:ident, $dataset:ident, $guard:expr, $inner:expr, open_read) => {
        fn open_read(
            &$this,
            $dataset: $crate::object_delegate::__private::DatasetId,
            key: &str,
        ) -> ::core::option::Option<$crate::object_delegate::__private::Result<$crate::shard::ReadReply>> {
            if let ::core::result::Result::Err(err) = ($guard) {
                return ::core::option::Option::Some(::core::result::Result::Err(err));
            }
            ($inner).open_read($dataset, key)
        }
    };
    (@guard $this:ident, $dataset:ident, $guard:expr, $inner:expr, $op:ident) => {
        $crate::delegate_object_service!(@emit_op $this, $dataset, key, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $op);
    };

    // --- Shared Result-returning operation emitters ---
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, prepare_put) => {
        fn prepare_put(
            $this: $crate::object_delegate::__private::Arc<Self>,
            $dataset: $crate::object_delegate::__private::DatasetId,
            $key: &str,
            bytes: usize,
        ) -> $crate::object_delegate::__private::Result<::core::option::Option<$crate::puts::PutPreparation>> {
            $($prep)*
            $target.clone().prepare_put($dataset, $key, bytes)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, head_object) => {
        fn head_object(
            &$this,
            $dataset: $crate::object_delegate::__private::DatasetId,
            $key: &str,
        ) -> $crate::object_delegate::__private::Result<$crate::object_delegate::__private::ObjectInfo> {
            $($prep)*
            $target.head_object($dataset, $key)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, put_object) => {
        fn put_object(
            &$this,
            $dataset: $crate::object_delegate::__private::DatasetId,
            $key: &str,
            input: &mut dyn $crate::object_delegate::__private::Read,
            condition: $crate::object_delegate::__private::ObjectCondition,
            application_metadata: &[u8],
        ) -> $crate::object_delegate::__private::Result<$crate::object_delegate::__private::ObjectInfo> {
            $($prep)*
            $target.put_object($dataset, $key, input, condition, application_metadata)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, put_object_bytes) => {
        fn put_object_bytes(
            &$this,
            $dataset: $crate::object_delegate::__private::DatasetId,
            $key: &str,
            input: &[u8],
            condition: $crate::object_delegate::__private::ObjectCondition,
            application_metadata: &[u8],
        ) -> $crate::object_delegate::__private::Result<$crate::object_delegate::__private::ObjectInfo> {
            $($prep)*
            $target.put_object_bytes($dataset, $key, input, condition, application_metadata)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, put_verified_buffered) => {
        fn put_verified_buffered(
            &$this,
            $dataset: $crate::object_delegate::__private::DatasetId,
            $key: &str,
            input: $crate::puts::VerifiedBufferedPut,
            condition: $crate::object_delegate::__private::ObjectCondition,
            application_metadata: &[u8],
        ) -> $crate::object_delegate::__private::Result<$crate::object_delegate::__private::ObjectInfo> {
            $($prep)*
            $target.put_verified_buffered($dataset, $key, input, condition, application_metadata)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, get_range) => {
        fn get_range(
            &$this,
            object: &$crate::object_delegate::__private::ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn $crate::object_delegate::__private::Write,
        ) -> $crate::object_delegate::__private::Result<()> {
            let $dataset = object.dataset_id;
            let _ = $dataset;
            $($prep)*
            $target.get_range(object, offset, length, output)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, delete_object) => {
        fn delete_object(
            &$this,
            $dataset: $crate::object_delegate::__private::DatasetId,
            $key: &str,
            condition: $crate::object_delegate::__private::ObjectCondition,
        ) -> $crate::object_delegate::__private::Result<()> {
            $($prep)*
            $target.delete_object($dataset, $key, condition)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, list_objects) => {
        fn list_objects(
            &$this,
            $dataset: $crate::object_delegate::__private::DatasetId,
            prefix: &str,
            after: ::core::option::Option<&str>,
            limit: usize,
        ) -> $crate::object_delegate::__private::Result<$crate::object_delegate::__private::ObjectPage> {
            $($prep)*
            $target.list_objects($dataset, prefix, after, limit)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, rename_object) => {
        fn rename_object(
            &$this,
            $dataset: $crate::object_delegate::__private::DatasetId,
            source: &str,
            destination: &str,
        ) -> $crate::object_delegate::__private::Result<()> {
            $($prep)*
            $target.rename_object($dataset, source, destination)
        }
    };
}

/// Generates [`crate::ObjectCloning`] pass-through methods inside an `impl ObjectCloning` block.
#[macro_export]
macro_rules! delegate_object_cloning {
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_cloning!(@method $this, $inner, $method);)+
    };
    (@method $this:ident, $inner:expr, domain_id) => {
        fn domain_id(&$this) -> [u8; 16] {
            ($inner)
                .cloning()
                .map_or([0; 16], $crate::ObjectCloning::domain_id)
        }
    };
    (@method $this:ident, $inner:expr, max_bytes) => {
        fn max_bytes(&$this) -> u64 {
            ($inner)
                .cloning()
                .map_or(0, $crate::ObjectCloning::max_bytes)
        }
    };
}

/// Generates [`crate::ObjectPublication`] pass-through methods inside an `impl ObjectPublication` block.
#[macro_export]
macro_rules! delegate_object_publication {
    ($this:ident => $inner:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_publication!(@method $this, $inner, $unavail, $method);)+
    };
    (@method $this:ident, $inner:expr, $unavail:expr, lookup_publication) => {
        fn lookup_publication(
            &$this,
            request: &$crate::object_delegate::__private::PublicationRequest,
        ) -> $crate::object_delegate::__private::Result<
            ::core::option::Option<$crate::object_delegate::__private::ObjectInfo>,
        > {
            ($inner)
                .publication()
                .ok_or($crate::object_delegate::__private::Error::InvalidArgument($unavail))?
                .lookup_publication(request)
        }
    };
    (@method $this:ident, $inner:expr, $unavail:expr, put_object_once) => {
        fn put_object_once(
            &$this,
            request: &$crate::object_delegate::__private::PublicationRequest,
            input: &mut dyn $crate::object_delegate::__private::Read,
        ) -> $crate::object_delegate::__private::Result<$crate::object_delegate::__private::ObjectInfo> {
            ($inner)
                .publication()
                .ok_or($crate::object_delegate::__private::Error::InvalidArgument($unavail))?
                .put_object_once(request, input)
        }
    };
}

#[cfg(test)]
mod tests {
    use crate::{
        ObjectCloning, ObjectPublication, ObjectService,
        frames::{FrameSink, VerifiedFrameSource},
        puts::{PutPreparation, VerifiedBufferedPut},
        shard::{Command, ReadBody, ReadReply, ReadRequest, Reply, ShardService},
    };
    use model::{
        ChunkId, DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage,
        ObjectReference, ObjectVersion, PublicationRequest, Result,
    };
    use std::{
        io::{Read, Write},
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    fn sample_info(dataset: DatasetId, key: &str) -> ObjectInfo {
        ObjectInfo {
            dataset_id: dataset,
            key: key.to_owned(),
            generation: 1,
            size: 4,
            version: ObjectVersion([1; 32]),
            content_hash: None,
            reference: ObjectReference::File(FileReference {
                export_id: [0; 16],
                inode: 1,
                generation: 1,
                change: 1,
            }),
            modified_unix_seconds: None,
            application_metadata: Vec::new(),
        }
    }

    struct DummyBody;
    impl ReadBody for DummyBody {
        fn copy(self: Box<Self>, _offset: u64, _length: u64, output: &mut dyn Write) -> Result<()> {
            output.write_all(b"body")?;
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockBackend {
        calls: AtomicUsize,
        bytes_puts: AtomicUsize,
        prepares: AtomicUsize,
    }

    impl ShardService for MockBackend {
        fn read(&self, request: ReadRequest<'_>) -> Result<ReadReply> {
            Ok(ReadReply {
                object: sample_info(request.dataset, request.key),
                body: Box::new(DummyBody),
            })
        }
        fn execute(&self, _command: Command<'_>) -> Result<Reply> {
            Ok(Reply::Done)
        }
    }

    impl VerifiedFrameSource for MockBackend {
        fn get_range_frames(
            &self,
            _object: &ObjectInfo,
            _offset: u64,
            _length: u64,
            _sink: &mut dyn FrameSink,
        ) -> Result<()> {
            Ok(())
        }
    }

    impl ObjectCloning for MockBackend {
        fn domain_id(&self) -> [u8; 16] {
            [0x42; 16]
        }
        fn max_bytes(&self) -> u64 {
            1024
        }
        fn clone_object(
            &self,
            _domain: [u8; 16],
            source: &ObjectInfo,
            target: &str,
            _condition: ObjectCondition,
            _metadata: &[u8],
        ) -> Result<ObjectInfo> {
            Ok(sample_info(source.dataset_id, target))
        }
    }

    impl ObjectPublication for MockBackend {
        fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
            Ok(Some(sample_info(request.dataset_id, &request.key)))
        }
        fn put_object_once(
            &self,
            request: &PublicationRequest,
            _input: &mut dyn Read,
        ) -> Result<ObjectInfo> {
            Ok(sample_info(request.dataset_id, &request.key))
        }
    }

    impl ObjectService for MockBackend {
        fn shard(&self) -> Option<&dyn ShardService> {
            Some(self)
        }
        fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Some(Ok(ReadReply {
                object: sample_info(dataset, key),
                body: Box::new(DummyBody),
            }))
        }
        fn verified_frames(&self, _object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
            Some(self)
        }
        fn cloning(&self) -> Option<&dyn ObjectCloning> {
            Some(self)
        }
        fn publication(&self) -> Option<&dyn ObjectPublication> {
            Some(self)
        }
        fn prepare_put(
            self: Arc<Self>,
            _dataset: DatasetId,
            _key: &str,
            _bytes: usize,
        ) -> Result<Option<PutPreparation>> {
            self.prepares.fetch_add(1, Ordering::Relaxed);
            Ok(None)
        }
        fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(sample_info(dataset, key))
        }
        fn put_object(
            &self,
            dataset: DatasetId,
            key: &str,
            _input: &mut dyn Read,
            _condition: ObjectCondition,
            _metadata: &[u8],
        ) -> Result<ObjectInfo> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(sample_info(dataset, key))
        }
        fn put_object_bytes(
            &self,
            dataset: DatasetId,
            key: &str,
            _input: &[u8],
            _condition: ObjectCondition,
            _metadata: &[u8],
        ) -> Result<ObjectInfo> {
            self.bytes_puts.fetch_add(1, Ordering::Relaxed);
            Ok(sample_info(dataset, key))
        }
        fn put_verified_buffered(
            &self,
            dataset: DatasetId,
            key: &str,
            _input: VerifiedBufferedPut,
            _condition: ObjectCondition,
            _metadata: &[u8],
        ) -> Result<ObjectInfo> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(sample_info(dataset, key))
        }
        fn get_range(
            &self,
            _object: &ObjectInfo,
            _offset: u64,
            _length: u64,
            output: &mut dyn Write,
        ) -> Result<()> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            output.write_all(b"data")?;
            Ok(())
        }
        fn delete_object(
            &self,
            _dataset: DatasetId,
            _key: &str,
            _condition: ObjectCondition,
        ) -> Result<()> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        fn list_objects(
            &self,
            _dataset: DatasetId,
            _prefix: &str,
            _after: Option<&str>,
            _limit: usize,
        ) -> Result<ObjectPage> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }
        fn rename_object(&self, _dataset: DatasetId, _src: &str, _dst: &str) -> Result<()> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    struct TransparentWrapper {
        inner: Arc<dyn ObjectService>,
    }

    impl ObjectService for TransparentWrapper {
        delegate_object_service!(self => self.inner; all);
    }

    struct GatedWrapper {
        inner: Arc<dyn ObjectService>,
        allow_fast: bool,
        allow_ops: bool,
    }

    impl GatedWrapper {
        fn check(&self, dataset: DatasetId) -> Result<()> {
            if !self.allow_ops || dataset == DatasetId(99) {
                return Err(Error::InvalidArgument("blocked"));
            }
            Ok(())
        }
    }

    impl ObjectService for GatedWrapper {
        delegate_object_service!(self => when self.allow_fast => self.inner;
            shard, cloning, verified_frames, publication, prepare_put,
        );
        delegate_object_service!(self, dataset => guard self.check(dataset) => self.inner;
            open_read, head_object, put_object, put_object_bytes, put_verified_buffered,
            get_range, delete_object, list_objects, rename_object,
        );
    }

    struct LeaseGuard(Arc<AtomicBool>);
    impl Drop for LeaseGuard {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }

    struct LeasedWrapper {
        inner: Arc<dyn ObjectService>,
        active: Arc<AtomicBool>,
    }

    impl LeasedWrapper {
        fn enter(&self, _dataset: DatasetId) -> Result<(LeaseGuard, Arc<dyn ObjectService>)> {
            self.active.store(true, Ordering::SeqCst);
            Ok((
                LeaseGuard(Arc::clone(&self.active)),
                Arc::clone(&self.inner),
            ))
        }
        fn check_key(&self, _dataset: DatasetId, key: &str) -> Result<()> {
            if key == "forbidden" {
                return Err(Error::Conflict("forbidden".into()));
            }
            Ok(())
        }
    }

    impl ObjectService for LeasedWrapper {
        delegate_object_service!(self => self.inner; cloning_as_self, publication_as_self);
        delegate_object_service!(self, dataset => enter self.enter(dataset);
            head_object, get_range, list_objects,
        );
        delegate_object_service!(
            self, dataset, key => enter self.enter(dataset), check self.check_key(dataset, key);
            put_object, put_object_bytes, put_verified_buffered, delete_object,
        );
        fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
            let (_g, svc) = self.enter(dataset)?;
            self.check_key(dataset, source)?;
            self.check_key(dataset, destination)?;
            svc.rename_object(dataset, source, destination)
        }
    }

    impl ObjectCloning for LeasedWrapper {
        delegate_object_cloning!(self => self.inner; domain_id, max_bytes);
        fn clone_object(
            &self,
            domain: [u8; 16],
            source: &ObjectInfo,
            target: &str,
            condition: ObjectCondition,
            metadata: &[u8],
        ) -> Result<ObjectInfo> {
            self.inner
                .cloning()
                .ok_or(Error::InvalidArgument("cloning unavailable"))?
                .clone_object(domain, source, target, condition, metadata)
        }
    }

    impl ObjectPublication for LeasedWrapper {
        delegate_object_publication!(self => self.inner, "pub unavailable"; lookup_publication, put_object_once);
    }

    struct RoutedWrapper {
        primary: Arc<dyn ObjectService>,
        secondary: Arc<dyn ObjectService>,
    }

    impl RoutedWrapper {
        fn route(&self, dataset: DatasetId) -> &Arc<dyn ObjectService> {
            if dataset == DatasetId(2) {
                &self.secondary
            } else {
                &self.primary
            }
        }
    }

    impl ObjectService for RoutedWrapper {
        delegate_object_service!(
            self, dataset => self.route(dataset);
            open_read, head_object, put_object, prepare_put, put_object_bytes,
            put_verified_buffered, get_range, delete_object, list_objects, rename_object,
        );
    }

    #[test]
    fn transparent_delegation_preserves_all_fast_paths() -> Result<()> {
        let backend = Arc::new(MockBackend::default());
        let wrapper = Arc::new(TransparentWrapper {
            inner: backend.clone(),
        });
        let ds = DatasetId(1);
        let info = sample_info(ds, "k");

        assert!(wrapper.shard().is_some());
        assert!(wrapper.cloning().is_some());
        assert!(wrapper.publication().is_some());
        assert!(wrapper.verified_frames(&info).is_some());
        assert!(wrapper.open_read(ds, "k").is_some());
        assert!(wrapper.clone().prepare_put(ds, "k", 16)?.is_none());
        assert_eq!(wrapper.head_object(ds, "k")?.key, "k");
        wrapper.put_object(ds, "k", &mut &b"hi"[..], ObjectCondition::Any, &[])?;
        wrapper.put_object_bytes(ds, "k", b"hi", ObjectCondition::Any, &[])?;
        let mut out = Vec::new();
        wrapper.get_range(&info, 0, 4, &mut out)?;
        assert_eq!(out, b"data");
        wrapper.delete_object(ds, "k", ObjectCondition::Any)?;
        wrapper.list_objects(ds, "", None, 10)?;
        wrapper.rename_object(ds, "a", "b")?;

        assert_eq!(backend.bytes_puts.load(Ordering::Relaxed), 1);
        assert_eq!(backend.prepares.load(Ordering::Relaxed), 1);
        assert!(backend.calls.load(Ordering::Relaxed) >= 6);
        Ok(())
    }

    #[test]
    fn gated_and_guarded_delegation_enforces_predicates() -> Result<()> {
        let backend = Arc::new(MockBackend::default());
        let blocked = Arc::new(GatedWrapper {
            inner: backend.clone(),
            allow_fast: false,
            allow_ops: false,
        });
        let ds = DatasetId(1);
        let info = sample_info(ds, "k");

        assert!(blocked.shard().is_none());
        assert!(blocked.cloning().is_none());
        assert!(blocked.publication().is_none());
        assert!(blocked.verified_frames(&info).is_none());
        assert!(blocked.clone().prepare_put(ds, "k", 8)?.is_none());
        assert_eq!(backend.prepares.load(Ordering::Relaxed), 0);
        assert!(matches!(blocked.open_read(ds, "k"), Some(Err(_))));
        assert!(blocked.head_object(ds, "k").is_err());

        let allowed = Arc::new(GatedWrapper {
            inner: backend.clone(),
            allow_fast: true,
            allow_ops: true,
        });
        assert!(allowed.shard().is_some());
        assert!(allowed.clone().prepare_put(ds, "k", 8)?.is_none());
        assert_eq!(backend.prepares.load(Ordering::Relaxed), 1);
        assert!(allowed.head_object(ds, "k").is_ok());
        assert!(allowed.head_object(DatasetId(99), "k").is_err());
        Ok(())
    }

    #[test]
    fn leased_cloning_and_publication_delegation_work() -> Result<()> {
        let backend = Arc::new(MockBackend::default());
        let active = Arc::new(AtomicBool::new(false));
        let wrapper = LeasedWrapper {
            inner: backend,
            active: Arc::clone(&active),
        };
        let ds = DatasetId(2);
        assert_eq!(wrapper.head_object(ds, "ok")?.key, "ok");
        assert!(!active.load(Ordering::SeqCst));
        assert!(
            wrapper
                .delete_object(ds, "forbidden", ObjectCondition::Any)
                .is_err()
        );
        assert!(!active.load(Ordering::SeqCst));

        assert_eq!(wrapper.domain_id(), [0x42; 16]);
        assert_eq!(wrapper.max_bytes(), 1024);
        let req = PublicationRequest {
            request_id: ChunkId([7; 32]),
            signature: ChunkId([8; 32]),
            dataset_id: ds,
            key: "pub".to_owned(),
            condition: ObjectCondition::Any,
            application_metadata: Vec::new(),
        };
        assert_eq!(
            wrapper.lookup_publication(&req)?.map(|o| o.key),
            Some("pub".to_owned())
        );
        Ok(())
    }

    #[test]
    fn dataset_routed_delegation_dispatches_by_dataset() -> Result<()> {
        let primary = Arc::new(MockBackend::default());
        let secondary = Arc::new(MockBackend::default());
        let router = Arc::new(RoutedWrapper {
            primary: primary.clone(),
            secondary: secondary.clone(),
        });

        router.head_object(DatasetId(1), "a")?;
        router.put_object_bytes(DatasetId(2), "b", b"x", ObjectCondition::Any, &[])?;
        let mut buf = Vec::new();
        router.get_range(&sample_info(DatasetId(2), "b"), 0, 4, &mut buf)?;
        assert!(router.clone().prepare_put(DatasetId(1), "a", 8)?.is_none());

        assert_eq!(primary.calls.load(Ordering::Relaxed), 1);
        assert_eq!(primary.prepares.load(Ordering::Relaxed), 1);
        assert_eq!(secondary.bytes_puts.load(Ordering::Relaxed), 1);
        assert_eq!(secondary.calls.load(Ordering::Relaxed), 1);
        Ok(())
    }
}
