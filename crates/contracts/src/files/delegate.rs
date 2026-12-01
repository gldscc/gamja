//! Declarative delegation macros for [`crate::files::FilesMetaPort`],
//! [`crate::files::FilesIoPort`], [`crate::files::FilesPropertyPort`], and
//! [`crate::files::FilesTreePort`] (collectively [`crate::files::FilesPort`]).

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
#[macro_export]
macro_rules! delegate_files_meta_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(@emit $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(@emit $this, target, {
            let target = ($target)?;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_meta_port!(@emit $this, target, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit $this:ident, $target:ident, { $($prep:tt)* }, all) => {
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, export_info);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, getattr);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, lookup);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, parent);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, readdir);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, readdir_names);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, create);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, remove);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, remove_checked);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, rename);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, rename_checked);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, setattr);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, readlink);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, link);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, open);
        $crate::delegate_files_meta_port!(@emit $this, $target, { $($prep)* }, close);
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, export_info) => {
        fn export_info(&$this) -> $crate::files::FilesResult<$crate::files::FilesExportInfo> {
            $($prep)*
            $target.export_info()
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, getattr) => {
        fn getattr(&$this, inode: u64) -> $crate::files::FilesResult<$crate::files::FileAttributes> {
            $($prep)*
            $target.getattr(inode)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, lookup) => {
        fn lookup(&$this, directory: u64, name: &str) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $target.lookup(directory, name)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, parent) => {
        fn parent(&$this, inode: u64) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $target.parent(inode)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, readdir) => {
        fn readdir(
            &$this,
            directory: u64,
            after_cookie: u64,
            limit: usize,
        ) -> $crate::files::FilesResult<$crate::files::DirPage> {
            $($prep)*
            $target.readdir(directory, after_cookie, limit)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, readdir_names) => {
        fn readdir_names(
            &$this,
            directory: u64,
            after_name: ::core::option::Option<&str>,
            limit: usize,
        ) -> $crate::files::FilesResult<$crate::files::DirPage> {
            $($prep)*
            $target.readdir_names(directory, after_name, limit)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, create) => {
        fn create(
            &$this,
            directory: u64,
            name: &str,
            kind: $crate::files::FileKind,
            attributes: &$crate::files::FileSetAttributes,
            exclusive_verifier: ::core::option::Option<[u8; 8]>,
        ) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $target.create(directory, name, kind, attributes, exclusive_verifier)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, remove) => {
        fn remove(&$this, directory: u64, name: &str) -> $crate::files::FilesResult<()> {
            $($prep)*
            $target.remove(directory, name)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, remove_checked) => {
        fn remove_checked(
            &$this,
            directory: u64,
            name: &str,
            condition: $crate::files::EntryCondition,
        ) -> $crate::files::FilesResult<()> {
            $($prep)*
            $target.remove_checked(directory, name, condition)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, rename) => {
        fn rename(
            &$this,
            source_directory: u64,
            source: &str,
            target_directory: u64,
            target: &str,
        ) -> $crate::files::FilesResult<()> {
            $($prep)*
            $target.rename(source_directory, source, target_directory, target)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, rename_checked) => {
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
            $target.rename_checked(
                source_directory,
                source,
                target_directory,
                target,
                source_condition,
                target_condition,
            )
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, setattr) => {
        fn setattr(
            &$this,
            inode: u64,
            attributes: &$crate::files::FileSetAttributes,
        ) -> $crate::files::FilesResult<()> {
            $($prep)*
            $target.setattr(inode, attributes)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, readlink) => {
        fn readlink(&$this, inode: u64) -> $crate::files::FilesResult<::std::string::String> {
            $($prep)*
            $target.readlink(inode)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, link) => {
        fn link(&$this, inode: u64, directory: u64, name: &str) -> $crate::files::FilesResult<()> {
            $($prep)*
            $target.link(inode, directory, name)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, open) => {
        fn open(&$this, inode: u64) -> $crate::files::FilesResult<()> {
            $($prep)*
            $target.open(inode)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, close) => {
        fn close(&$this, inode: u64) -> $crate::files::FilesResult<()> {
            $($prep)*
            $target.close(inode)
        }
    };
}

/// Generates [`crate::files::FilesIoPort`] delegation methods inside an `impl FilesIoPort` block.
///
/// For `write_group` and `write_group_slices`, `guard` and `try` forms automatically map
/// `FilesError` into [`crate::files::WriteGroupError::Failed`].
#[macro_export]
macro_rules! delegate_files_io_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_io_port!(@emit $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, {
            let _ = ($guard).map_err(|error| $crate::files::WriteGroupError::Failed { error })?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_io_port!(@emit $this, target, {
            let target = ($target)?;
        }, {
            let target = ($target).map_err(|error| $crate::files::WriteGroupError::Failed { error })?;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_io_port!(@emit $this, target, {
            let target = &($inner);
        }, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, all) => {
        $crate::delegate_files_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, commit);
        $crate::delegate_files_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, read);
        $crate::delegate_files_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, read_version);
        $crate::delegate_files_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, read_stream);
        $crate::delegate_files_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, write);
        $crate::delegate_files_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, write_checked);
        $crate::delegate_files_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, replace_file);
        $crate::delegate_files_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, write_group);
        $crate::delegate_files_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, write_group_slices);
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, commit) => {
        fn commit(&$this, inode: u64, offset: u64, count: u32) -> $crate::files::FilesResult<()> {
            $($prep)*
            $target.commit(inode, offset, count)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, read) => {
        fn read(&$this, inode: u64, offset: u64, output: &mut [u8]) -> $crate::files::FilesResult<usize> {
            $($prep)*
            $target.read(inode, offset, output)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, read_version) => {
        fn read_version(
            &$this,
            inode: u64,
            generation: u64,
            change: u64,
            offset: u64,
            output: &mut [u8],
        ) -> $crate::files::FilesResult<usize> {
            $($prep)*
            $target.read_version(inode, generation, change, offset, output)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, read_stream) => {
        fn read_stream(
            &$this,
            inode: u64,
            version: ::core::option::Option<(u64, u64)>,
            offset: u64,
            length: u64,
            output: &mut dyn $crate::object_delegate::__private::Write,
        ) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $target.read_stream(inode, version, offset, length, output)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, write) => {
        fn write(&$this, inode: u64, offset: u64, input: &[u8]) -> $crate::files::FilesResult<usize> {
            $($prep)*
            $target.write(inode, offset, input)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, write_checked) => {
        fn write_checked(
            &$this,
            inode: u64,
            generation: u64,
            change: u64,
            offset: u64,
            input: &[u8],
        ) -> $crate::files::FilesResult<usize> {
            $($prep)*
            $target.write_checked(inode, generation, change, offset, input)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, replace_file) => {
        fn replace_file(
            &$this,
            parent: u64,
            name: &str,
            condition: $crate::files::EntryCondition,
            application_metadata: &[u8],
            properties: ::core::option::Option<&[$crate::FileProperty]>,
            input: &mut dyn $crate::object_delegate::__private::Read,
        ) -> $crate::files::FilesResult<$crate::files::FileAttributes> {
            $($prep)*
            $target.replace_file(parent, name, condition, application_metadata, properties, input)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, write_group) => {
        fn write_group(
            &$this,
            ops: &[$crate::files::WriteOp],
        ) -> ::core::result::Result<::std::vec::Vec<usize>, $crate::files::WriteGroupError> {
            $($wg_prep)*
            $target.write_group(ops)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, write_group_slices) => {
        fn write_group_slices(
            &$this,
            ops: &[$crate::files::WriteSlice<'_>],
        ) -> ::core::result::Result<::std::vec::Vec<usize>, $crate::files::WriteGroupError> {
            $($wg_prep)*
            $target.write_group_slices(ops)
        }
    };
}

/// Generates [`crate::files::FilesPropertyPort`] delegation methods inside an `impl FilesPropertyPort` block.
#[macro_export]
macro_rules! delegate_files_property_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_property_port!(@emit $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_property_port!(@emit $this, target, {
            let target = ($target)?;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_property_port!(@emit $this, target, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit $this:ident, $target:ident, { $($prep:tt)* }, all) => {
        $crate::delegate_files_property_port!(@emit $this, $target, { $($prep)* }, properties_get);
        $crate::delegate_files_property_port!(@emit $this, $target, { $($prep)* }, properties_patch);
        $crate::delegate_files_property_port!(@emit $this, $target, { $($prep)* }, metadata_for_version);
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, properties_get) => {
        fn properties_get(&$this, inode: u64) -> $crate::files::FilesResult<::std::vec::Vec<$crate::FileProperty>> {
            $($prep)*
            $target.properties_get(inode)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, properties_patch) => {
        fn properties_patch(
            &$this,
            parent: u64,
            name: &str,
            condition: $crate::files::EntryCondition,
            changes: &[$crate::files::PropertyChange],
        ) -> $crate::files::FilesResult<$crate::files::FileAttributes> {
            $($prep)*
            $target.properties_patch(parent, name, condition, changes)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, metadata_for_version) => {
        fn metadata_for_version(
            &$this,
            inode: u64,
            generation: u64,
            change: u64,
        ) -> $crate::files::FilesResult<(::core::option::Option<[u8; 32]>, ::std::vec::Vec<u8>)> {
            $($prep)*
            $target.metadata_for_version(inode, generation, change)
        }
    };
}

/// Generates [`crate::files::FilesTreePort`] delegation methods inside an `impl FilesTreePort` block.
#[macro_export]
macro_rules! delegate_files_tree_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_tree_port!(@emit $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_tree_port!(@emit $this, target, {
            let target = ($target)?;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_tree_port!(@emit $this, target, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit $this:ident, $target:ident, { $($prep:tt)* }, all) => {
        $crate::delegate_files_tree_port!(@emit $this, $target, { $($prep)* }, tree_epoch);
        $crate::delegate_files_tree_port!(@emit $this, $target, { $($prep)* }, tree_edit);
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, tree_epoch) => {
        fn tree_epoch(&$this) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $target.tree_epoch()
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, tree_edit) => {
        fn tree_edit(
            &$this,
            request: &$crate::files::TreeEditRequest,
            cancel: &$crate::object_delegate::__private::AtomicBool,
        ) -> $crate::files::FilesResult<$crate::files::FileAttributes> {
            $($prep)*
            $target.tree_edit(request, cancel)
        }
    };
}
