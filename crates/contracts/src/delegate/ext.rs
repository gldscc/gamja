//! Declarative delegation macros for secondary object capabilities:
//! [`crate::ObjectCloning`], [`crate::ObjectPublication`], and
//! [`crate::frames::VerifiedFrameSource`].

/// Generates [`crate::ObjectCloning`] delegation methods inside an `impl ObjectCloning` block.
///
/// # Supported forms
///
/// 1. **Metadata-only direct delegation** (`domain_id`, `max_bytes`):
///    `delegate_object_cloning!(self => self.inner; domain_id, max_bytes)`
/// 2. **Full or partial direct delegation** (`all`, `domain_id`, `max_bytes`, `clone_object`):
///    `delegate_object_cloning!(self => self.inner, "cloning unavailable"; all)`
/// 3. **Guarded delegation** (`clone_object`):
///    `delegate_object_cloning!(self => guard self.check_write() => self.inner, "cloning unavailable"; clone_object)`
///    `delegate_object_cloning!(self, dataset => guard check(dataset) => self.inner, "cloning unavailable"; clone_object)`
/// 4. **Scoped fallible routing** (`clone_object`):
///    `delegate_object_cloning!(self, dataset => enter self.enter_route(dataset), "cloning unavailable"; clone_object)`
/// 5. **Dataset-routed delegation** (`clone_object`):
///    `delegate_object_cloning!(self, dataset => self.route(dataset), "cloning unavailable"; clone_object)`
#[macro_export]
macro_rules! delegate_object_cloning {
    // 1. Guarded (dataset-independent)
    ($this:ident => guard $guard:expr => $inner:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_cloning!(@emit $this, _dataset, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $unavail, $method);)+
    };

    // 2. Guarded (dataset-dependent)
    ($this:ident, $dataset:ident => guard $guard:expr => $inner:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_cloning!(@emit $this, $dataset, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $unavail, $method);)+
    };

    // 3. Scoped fallible route
    ($this:ident, $dataset:ident => enter $enter:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_cloning!(@emit $this, $dataset, target, {
            let (_guard, target) = ($enter)?;
        }, $unavail, $method);)+
    };

    // 4. Dataset-routed
    ($this:ident, $dataset:ident => $target:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_cloning!(@emit $this, $dataset, target, {
            let target = $target;
        }, $unavail, $method);)+
    };

    // 5. Direct with unavailable message (supports `all` and `clone_object`)
    ($this:ident => $inner:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_cloning!(@direct $this, $inner, $unavail, $method);)+
    };

    // 6. Direct metadata-only (`domain_id`, `max_bytes`)
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_cloning!(@meta $this, $inner, $method);)+
    };

    (@direct $this:ident, $inner:expr, $unavail:expr, all) => {
        $crate::delegate_object_cloning!($this => $inner, $unavail; domain_id, max_bytes, clone_object, compose_objects);
    };
    (@direct $this:ident, $inner:expr, $_unavail:expr, domain_id) => {
        $crate::delegate_object_cloning!(@meta $this, $inner, domain_id);
    };
    (@direct $this:ident, $inner:expr, $_unavail:expr, max_bytes) => {
        $crate::delegate_object_cloning!(@meta $this, $inner, max_bytes);
    };
    (@direct $this:ident, $inner:expr, $unavail:expr, clone_object) => {
        $crate::delegate_object_cloning!(@emit $this, _dataset, target, {
            let target = &($inner);
        }, $unavail, clone_object);
    };
    (@direct $this:ident, $inner:expr, $unavail:expr, compose_objects) => {
        $crate::delegate_object_cloning!(@emit $this, _dataset, target, {
            let target = &($inner);
        }, $unavail, compose_objects);
    };

    (@meta $this:ident, $inner:expr, domain_id) => {
        fn domain_id(&$this) -> [u8; 16] {
            ($inner)
                .cloning()
                .map_or([0; 16], $crate::ObjectCloning::domain_id)
        }
    };
    (@meta $this:ident, $inner:expr, max_bytes) => {
        fn max_bytes(&$this) -> u64 {
            ($inner)
                .cloning()
                .map_or(0, $crate::ObjectCloning::max_bytes)
        }
    };

    (@emit $this:ident, $dataset:ident, $target:ident, { $($prep:tt)* }, $unavail:expr, clone_object) => {
        fn clone_object(
            &$this,
            domain: [u8; 16],
            source: &$crate::delegate::__private::ObjectInfo,
            target: &str,
            condition: $crate::delegate::__private::ObjectCondition,
            application_metadata: &[u8],
        ) -> $crate::delegate::__private::Result<$crate::delegate::__private::ObjectInfo> {
            let $dataset = source.dataset_id;
            let _ = $dataset;
            $($prep)*
            $target
                .cloning()
                .ok_or($crate::delegate::__private::Error::InvalidArgument($unavail))?
                .clone_object(domain, source, target, condition, application_metadata)
        }
    };
    (@emit $this:ident, $dataset:ident, $target:ident, { $($prep:tt)* }, $unavail:expr, compose_objects) => {
        fn compose_objects(
            &$this,
            domain: [u8; 16],
            sources: &[$crate::delegate::__private::ObjectInfo],
            target: &str,
            condition: $crate::delegate::__private::ObjectCondition,
            application_metadata: &[u8],
        ) -> $crate::delegate::__private::Result<$crate::delegate::__private::ObjectInfo> {
            let first = sources.first().ok_or_else(|| {
                $crate::delegate::__private::Error::InvalidArgument(
                    "compose requires at least one source object".into(),
                )
            })?;
            let $dataset = first.dataset_id;
            let _ = $dataset;
            $($prep)*
            $target
                .cloning()
                .ok_or($crate::delegate::__private::Error::InvalidArgument($unavail))?
                .compose_objects(domain, sources, target, condition, application_metadata)
        }
    };
}

/// Generates [`crate::ObjectPublication`] delegation methods inside an `impl ObjectPublication` block.
///
/// # Supported forms
///
/// 1. **Direct delegation** (`all`, `lookup_publication`, `put_object_once`):
///    `delegate_object_publication!(self => self.inner, "pub unavailable"; all)`
/// 2. **Guarded delegation**:
///    `delegate_object_publication!(self => guard self.check() => self.inner, "pub unavailable"; all)`
///    `delegate_object_publication!(self, dataset => guard check(dataset) => self.inner, "pub unavailable"; all)`
/// 3. **Scoped fallible routing** (`enter` and `enter` + `check`):
///    `delegate_object_publication!(self, dataset => enter self.enter_route(dataset), "pub unavailable"; lookup_publication)`
///    `delegate_object_publication!(self, dataset, key => enter self.enter_route(dataset), check self.check_key(dataset, key), "pub unavailable"; put_object_once)`
/// 4. **Dataset-routed delegation**:
///    `delegate_object_publication!(self, dataset => self.route(dataset), "pub unavailable"; all)`
#[macro_export]
macro_rules! delegate_object_publication {
    // 1a. Guarded (dataset-independent)
    ($this:ident => guard $guard:expr => $inner:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_publication!(@emit $this, _dataset, _key, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $unavail, $method);)+
    };

    // 1b. Guarded (dataset-dependent)
    ($this:ident, $dataset:ident => guard $guard:expr => $inner:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_publication!(@emit $this, $dataset, _key, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $unavail, $method);)+
    };

    // 2a. Scoped fallible route
    ($this:ident, $dataset:ident => enter $enter:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_publication!(@emit $this, $dataset, _key, target, {
            let (_guard, target) = ($enter)?;
        }, $unavail, $method);)+
    };

    // 2b. Scoped fallible route + key check
    ($this:ident, $dataset:ident, $key:ident => enter $enter:expr, check $check:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_publication!(@emit $this, $dataset, $key, target, {
            let (_guard, target) = ($enter)?;
            let _ = ($check)?;
        }, $unavail, $method);)+
    };

    // 3. Dataset-routed
    ($this:ident, $dataset:ident => $target:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_publication!(@emit $this, $dataset, _key, target, {
            let target = $target;
        }, $unavail, $method);)+
    };

    // 4. Direct
    ($this:ident => $inner:expr, $unavail:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_publication!(@emit $this, _dataset, _key, target, {
            let target = &($inner);
        }, $unavail, $method);)+
    };

    (@emit $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, $unavail:expr, all) => {
        $crate::delegate_object_publication!(@emit $this, $dataset, $key, $target, { $($prep)* }, $unavail, lookup_publication);
        $crate::delegate_object_publication!(@emit $this, $dataset, $key, $target, { $($prep)* }, $unavail, put_object_once);
        $crate::delegate_object_publication!(@emit $this, $dataset, $key, $target, { $($prep)* }, $unavail, put_composed_once);
    };
    (@emit $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, $unavail:expr, lookup_publication) => {
        fn lookup_publication(
            &$this,
            request: &$crate::delegate::__private::PublicationRequest,
        ) -> $crate::delegate::__private::Result<
            ::core::option::Option<$crate::delegate::__private::ObjectInfo>,
        > {
            let $dataset = request.dataset_id;
            let $key: &str = request.key.as_str();
            let _ = ($dataset, $key);
            $($prep)*
            $target
                .publication()
                .ok_or($crate::delegate::__private::Error::InvalidArgument($unavail))?
                .lookup_publication(request)
        }
    };
    (@emit $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, $unavail:expr, put_object_once) => {
        fn put_object_once(
            &$this,
            request: &$crate::delegate::__private::PublicationRequest,
            input: &mut dyn $crate::delegate::__private::Read,
        ) -> $crate::delegate::__private::Result<$crate::delegate::__private::PutOutcome> {
            let $dataset = request.dataset_id;
            let $key: &str = request.key.as_str();
            let _ = ($dataset, $key);
            $($prep)*
            $target
                .publication()
                .ok_or($crate::delegate::__private::Error::InvalidArgument($unavail))?
                .put_object_once(request, input)
        }
    };
    (@emit $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, $unavail:expr, put_composed_once) => {
        fn put_composed_once(
            &$this,
            request: &$crate::delegate::__private::PublicationRequest,
            domain: [u8; 16],
            sources: &[$crate::delegate::__private::ObjectInfo],
        ) -> $crate::delegate::__private::Result<$crate::delegate::__private::ObjectInfo> {
            let $dataset = request.dataset_id;
            let $key: &str = request.key.as_str();
            let _ = ($dataset, $key);
            $($prep)*
            $target
                .publication()
                .ok_or($crate::delegate::__private::Error::InvalidArgument($unavail))?
                .put_composed_once(request, domain, sources)
        }
    };
}

/// Generates [`crate::frames::VerifiedFrameSource`] delegation inside an `impl VerifiedFrameSource` block.
///
/// Supports either strict error mode (pass an `$unavail:expr` message) or `CopyWriter` fallback
/// mode (pass `fallback_copy`) across direct, guarded, scoped-route (`enter`), and dataset-routed
/// decorators.
#[macro_export]
macro_rules! delegate_verified_frame_source {
    // 1. Guarded (dataset-independent)
    ($this:ident => guard $guard:expr => $inner:expr, fallback_copy $(,)?) => {
        $crate::delegate_verified_frame_source!(@emit_fallback $this, _dataset, target, {
            let _ = ($guard)?;
            let target = &($inner);
        });
    };
    ($this:ident => guard $guard:expr => $inner:expr, $unavail:expr $(,)?) => {
        $crate::delegate_verified_frame_source!(@emit_strict $this, _dataset, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $unavail);
    };

    // 2. Guarded (dataset-dependent)
    ($this:ident, $dataset:ident => guard $guard:expr => $inner:expr, fallback_copy $(,)?) => {
        $crate::delegate_verified_frame_source!(@emit_fallback $this, $dataset, target, {
            let _ = ($guard)?;
            let target = &($inner);
        });
    };
    ($this:ident, $dataset:ident => guard $guard:expr => $inner:expr, $unavail:expr $(,)?) => {
        $crate::delegate_verified_frame_source!(@emit_strict $this, $dataset, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $unavail);
    };

    // 3. Scoped fallible route
    ($this:ident, $dataset:ident => enter $enter:expr, fallback_copy $(,)?) => {
        $crate::delegate_verified_frame_source!(@emit_fallback $this, $dataset, target, {
            let (_guard, target) = ($enter)?;
        });
    };
    ($this:ident, $dataset:ident => enter $enter:expr, $unavail:expr $(,)?) => {
        $crate::delegate_verified_frame_source!(@emit_strict $this, $dataset, target, {
            let (_guard, target) = ($enter)?;
        }, $unavail);
    };

    // 4. Dataset-routed
    ($this:ident, $dataset:ident => $target:expr, fallback_copy $(,)?) => {
        $crate::delegate_verified_frame_source!(@emit_fallback $this, $dataset, target, {
            let target = $target;
        });
    };
    ($this:ident, $dataset:ident => $target:expr, $unavail:expr $(,)?) => {
        $crate::delegate_verified_frame_source!(@emit_strict $this, $dataset, target, {
            let target = $target;
        }, $unavail);
    };

    // 5. Direct
    ($this:ident => $inner:expr, fallback_copy $(,)?) => {
        $crate::delegate_verified_frame_source!(@emit_fallback $this, _dataset, target, {
            let target = &($inner);
        });
    };
    ($this:ident => $inner:expr, $unavail:expr $(,)?) => {
        $crate::delegate_verified_frame_source!(@emit_strict $this, _dataset, target, {
            let target = &($inner);
        }, $unavail);
    };

    (@emit_strict $this:ident, $dataset:ident, $target:ident, { $($prep:tt)* }, $unavail:expr) => {
        fn get_range_frames(
            &$this,
            object: &$crate::delegate::__private::ObjectInfo,
            offset: u64,
            length: u64,
            sink: &mut dyn $crate::frames::FrameSink,
        ) -> $crate::delegate::__private::Result<()> {
            let $dataset = object.dataset_id;
            let _ = $dataset;
            $($prep)*
            $target
                .verified_frames(object)
                .ok_or($crate::delegate::__private::Error::InvalidArgument($unavail))?
                .get_range_frames(object, offset, length, sink)
        }
    };
    (@emit_fallback $this:ident, $dataset:ident, $target:ident, { $($prep:tt)* }) => {
        fn get_range_frames(
            &$this,
            object: &$crate::delegate::__private::ObjectInfo,
            offset: u64,
            length: u64,
            sink: &mut dyn $crate::frames::FrameSink,
        ) -> $crate::delegate::__private::Result<()> {
            let $dataset = object.dataset_id;
            let _ = $dataset;
            $($prep)*
            if let ::core::option::Option::Some(source) = $target.verified_frames(object) {
                source.get_range_frames(object, offset, length, sink)
            } else {
                $target.get_range(
                    object,
                    offset,
                    length,
                    &mut $crate::frames::CopyWriter(sink),
                )
            }
        }
    };
}
