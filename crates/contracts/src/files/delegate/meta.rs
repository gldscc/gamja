//! Metadata, namespace, and handle-lifecycle delegation macros for [`crate::files::FilesMetaPort`]
//! and its Level-2 ISP sub-ports.

/// Generates [`crate::files::FilesMetaPort`] delegation methods inside an `impl FilesMetaPort` block.
///
/// # Supported forms
///
/// 1. **Guarded delegation** (`$guard` evaluates to `FilesResult<_>`):
///    `delegate_files_meta_port!(self => guard self.check() => self.inner; getattr, lookup, ...)`
/// 2. **Fallible target resolution** (`$target` evaluates to `FilesResult<T>`):
///    `delegate_files_meta_port!(self => try self.current(); all)`
/// 3. **Direct delegation**:
///    `delegate_files_meta_port!(self => **self; all)`
///
/// Method lists may also include capability-group shorthands: `namespace_read`,
/// `namespace_write`, `handle`, or `all`.
#[macro_export]
macro_rules! delegate_files_meta_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(@emit [files::FilesMetaPort], $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(@emit [files::FilesMetaPort], $this, target, {
            let target_owned = ($target)?;
            let target = &target_owned;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(@emit [files::FilesMetaPort], $this, target, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, all) => {
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, namespace_read);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, namespace_write);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, handle);
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, namespace_read) => {
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, export_info);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, getattr);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, lookup);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, parent);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, readdir);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, readdir_plus);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, readdir_names);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, readlink);
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, namespace_write) => {
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, create);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, remove);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, remove_checked);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, rename);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, rename_checked);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, setattr);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, link);
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, handle) => {
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, open);
        $crate::delegate_files_meta_port!(@emit [$($seg)::+], $this, $target, { $($prep)* }, close);
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, export_info) => {
        fn export_info(&$this) -> $crate::files::FilesResult<$crate::files::FilesExportInfo> {
            $($prep)*
            $crate::$($seg)::+::export_info($target)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, getattr) => {
        fn getattr(&$this, inode: u64) -> $crate::files::FilesResult<$crate::files::FileAttributes> {
            $($prep)*
            $crate::$($seg)::+::getattr($target, inode)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, lookup) => {
        fn lookup(&$this, directory: u64, name: &str) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $crate::$($seg)::+::lookup($target, directory, name)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, parent) => {
        fn parent(&$this, inode: u64) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $crate::$($seg)::+::parent($target, inode)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, readdir) => {
        fn readdir(
            &$this,
            directory: u64,
            after_cookie: u64,
            limit: usize,
        ) -> $crate::files::FilesResult<$crate::files::DirPage> {
            $($prep)*
            $crate::$($seg)::+::readdir($target, directory, after_cookie, limit)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, readdir_plus) => {
        fn readdir_plus(
            &$this,
            directory: u64,
            after_cookie: u64,
            limit: usize,
        ) -> $crate::files::FilesResult<$crate::files::DirPage> {
            $($prep)*
            $crate::$($seg)::+::readdir_plus($target, directory, after_cookie, limit)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, readdir_names) => {
        fn readdir_names(
            &$this,
            directory: u64,
            after_name: ::core::option::Option<&str>,
            limit: usize,
        ) -> $crate::files::FilesResult<$crate::files::NameDirPage> {
            $($prep)*
            $crate::$($seg)::+::readdir_names($target, directory, after_name, limit)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, create) => {
        fn create(
            &$this,
            directory: u64,
            name: &str,
            kind: $crate::files::FileKind,
            attributes: &$crate::files::FileSetAttributes,
            exclusive_verifier: ::core::option::Option<[u8; 8]>,
        ) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $crate::$($seg)::+::create($target, directory, name, kind, attributes, exclusive_verifier)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, remove) => {
        fn remove(&$this, directory: u64, name: &str) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::$($seg)::+::remove($target, directory, name)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, remove_checked) => {
        fn remove_checked(
            &$this,
            directory: u64,
            name: &str,
            condition: $crate::files::EntryCondition,
        ) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::$($seg)::+::remove_checked($target, directory, name, condition)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, rename) => {
        fn rename(
            &$this,
            source_directory: u64,
            source: &str,
            target_directory: u64,
            target: &str,
        ) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::$($seg)::+::rename($target, source_directory, source, target_directory, target)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, rename_checked) => {
        fn rename_checked(
            &$this,
            source_directory: u64,
            source: &str,
            target_directory: u64,
            target: &str,
            source_condition: $crate::files::EntryCondition,
            target_condition: $crate::files::EntryCondition,
        ) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::$($seg)::+::rename_checked(
                $target,
                source_directory,
                source,
                target_directory,
                target,
                source_condition,
                target_condition,
            )
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, setattr) => {
        fn setattr(
            &$this,
            inode: u64,
            attributes: &$crate::files::FileSetAttributes,
        ) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::$($seg)::+::setattr($target, inode, attributes)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, readlink) => {
        fn readlink(&$this, inode: u64) -> $crate::files::FilesResult<::std::string::String> {
            $($prep)*
            $crate::$($seg)::+::readlink($target, inode)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, link) => {
        fn link(&$this, inode: u64, directory: u64, name: &str) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::$($seg)::+::link($target, inode, directory, name)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, open) => {
        fn open(&$this, inode: u64) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::$($seg)::+::open($target, inode)
        }
    };
    (@emit [$($seg:ident)::+], $this:ident, $target:ident, { $($prep:tt)* }, close) => {
        fn close(&$this, inode: u64) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::$($seg)::+::close($target, inode)
        }
    };
}

/// Generates [`crate::files::ports::FilesNamespaceReadPort`] delegation methods by reusing
/// [`crate::delegate_files_meta_port!`] emitters.
#[macro_export]
macro_rules! delegate_files_namespace_read_port {
    ($this:ident => guard $guard:expr => $inner:expr; all) => {
        $crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceReadPort], $this, target, {
                let _ = ($guard)?;
                let target = &($inner);
            }, namespace_read
        );
    };
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceReadPort], $this, target, {
                let _ = ($guard)?;
                let target = &($inner);
            }, $method
        );)+
    };
    ($this:ident => try $target:expr; all) => {
        $crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceReadPort], $this, target, {
                let target_owned = ($target)?;
                let target = &target_owned;
            }, namespace_read
        );
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceReadPort], $this, target, {
                let target_owned = ($target)?;
                let target = &target_owned;
            }, $method
        );)+
    };
    ($this:ident => $inner:expr; all) => {
        $crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceReadPort], $this, target, {
                let target = &($inner);
            }, namespace_read
        );
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceReadPort], $this, target, {
                let target = &($inner);
            }, $method
        );)+
    };
}

/// Generates [`crate::files::ports::FilesNamespaceWritePort`] delegation methods by reusing
/// [`crate::delegate_files_meta_port!`] emitters.
#[macro_export]
macro_rules! delegate_files_namespace_write_port {
    ($this:ident => guard $guard:expr => $inner:expr; all) => {
        $crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceWritePort], $this, target, {
                let _ = ($guard)?;
                let target = &($inner);
            }, namespace_write
        );
    };
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceWritePort], $this, target, {
                let _ = ($guard)?;
                let target = &($inner);
            }, $method
        );)+
    };
    ($this:ident => try $target:expr; all) => {
        $crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceWritePort], $this, target, {
                let target_owned = ($target)?;
                let target = &target_owned;
            }, namespace_write
        );
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceWritePort], $this, target, {
                let target_owned = ($target)?;
                let target = &target_owned;
            }, $method
        );)+
    };
    ($this:ident => $inner:expr; all) => {
        $crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceWritePort], $this, target, {
                let target = &($inner);
            }, namespace_write
        );
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(
            @emit [files::ports::FilesNamespaceWritePort], $this, target, {
                let target = &($inner);
            }, $method
        );)+
    };
}

/// Generates [`crate::files::ports::FilesHandlePort`] delegation methods by reusing
/// [`crate::delegate_files_meta_port!`] emitters.
#[macro_export]
macro_rules! delegate_files_handle_port {
    ($this:ident => guard $guard:expr => $inner:expr; all) => {
        $crate::delegate_files_meta_port!(
            @emit [files::ports::FilesHandlePort], $this, target, {
                let _ = ($guard)?;
                let target = &($inner);
            }, handle
        );
    };
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(
            @emit [files::ports::FilesHandlePort], $this, target, {
                let _ = ($guard)?;
                let target = &($inner);
            }, $method
        );)+
    };
    ($this:ident => try $target:expr; all) => {
        $crate::delegate_files_meta_port!(
            @emit [files::ports::FilesHandlePort], $this, target, {
                let target_owned = ($target)?;
                let target = &target_owned;
            }, handle
        );
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(
            @emit [files::ports::FilesHandlePort], $this, target, {
                let target_owned = ($target)?;
                let target = &target_owned;
            }, $method
        );)+
    };
    ($this:ident => $inner:expr; all) => {
        $crate::delegate_files_meta_port!(
            @emit [files::ports::FilesHandlePort], $this, target, {
                let target = &($inner);
            }, handle
        );
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(
            @emit [files::ports::FilesHandlePort], $this, target, {
                let target = &($inner);
            }, $method
        );)+
    };
}
