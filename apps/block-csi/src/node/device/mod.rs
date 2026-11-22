//! A single bounded ublk queue backed by the existing direct Block frontend.
mod path;
#[cfg(test)]
mod tests;

use self::path::DeviceNode;
use libublk::{
    BufDesc, UblkFlags, UblkIORes,
    ctrl::{UblkCtrl, UblkCtrlBuilder},
    io::{BufDescList, UblkDev, UblkQueue},
    sys,
};
use model::io::{
    Class,
    trace::{self, Operation, Stage, Trace},
};
use node::BlockFrontend;
use std::{cell::RefCell, io, thread};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
    time::Duration,
};

const MAX_IO: u32 = 128 * 1024;

pub(super) struct Device {
    ctrl: Arc<UblkCtrl>,
    done: Option<thread::JoinHandle<io::Result<()>>>,
    node: DeviceNode,
}

impl Device {
    pub(super) fn start(frontend: Arc<BlockFrontend>) -> io::Result<Self> {
        frontend.flush().map_err(io::Error::other)?;
        let size = frontend.layout().size();
        let ctrl = Arc::new(
            UblkCtrlBuilder::default()
                .name("gamja")
                .id(-1)
                .depth(1)
                .nr_queues(1)
                .io_buf_bytes(MAX_IO)
                .dev_flags(
                    UblkFlags::UBLK_DEV_F_ADD_DEV | UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY,
                )
                .build()
                .map_err(ublk_error)?,
        );
        let path = PathBuf::from(format!("/dev/ublkb{}", ctrl.dev_info().dev_id));
        let running = ctrl.clone();
        let (ready, started) = mpsc::sync_channel(1);
        let done = thread::Builder::new()
            .name("gamja-ublk".into())
            .spawn(move || {
                init_control_ring()?;
                running
                    .run_target(
                        |dev| {
                            dev.set_default_params(size);
                            let basic = &mut dev.tgt.params.basic;
                            basic.logical_bs_shift = 12;
                            // Owner WRITE already commits durably; there is no volatile write-back cache.
                            basic.attrs = 0;
                            Ok(())
                        },
                        move |qid, dev| serve_queue(qid, dev, &frontend),
                        move |_| {
                            let _ = ready.send(());
                        },
                    )
                    .map(|_| ())
                    .map_err(ublk_error)
            })?;
        if let Err(error) = started.recv_timeout(Duration::from_secs(15)) {
            if error == mpsc::RecvTimeoutError::Disconnected || done.is_finished() {
                return done
                    .join()
                    .unwrap_or_else(|_| Err(io::Error::other("ublk worker panicked")))
                    .and(Err(io::Error::other(error)));
            }
            let _ = ctrl.stop_dev();
            return Err(io::Error::new(io::ErrorKind::TimedOut, error));
        }
        let mut device = Self {
            ctrl,
            done: Some(done),
            node: DeviceNode::new(path),
        };
        device.node.publish()?;
        Ok(device)
    }

    pub(super) fn path(&self) -> &Path {
        self.node.path()
    }

    pub(super) fn running(&self) -> bool {
        self.done
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
    }

    pub(super) fn stop(&mut self) -> io::Result<()> {
        init_control_ring()?;
        if self.running() {
            self.ctrl.stop_dev().map_err(ublk_error)?;
        }
        if let Some(done) = self.done.take() {
            done.join()
                .unwrap_or_else(|_| Err(io::Error::other("ublk worker panicked")))?;
        }
        Ok(())
    }
}

fn init_control_ring() -> io::Result<()> {
    libublk::ublk_init_ctrl_task_ring(|slot| {
        if slot.is_none() {
            *slot = Some(
                io_uring::IoUring::builder()
                    .build(16)
                    .map_err(libublk::UblkError::IOError)?,
            );
        }
        Ok(())
    })
    .map_err(ublk_error)
}

fn ublk_error(error: libublk::UblkError) -> io::Error {
    match error {
        libublk::UblkError::IOError(error) => error,
        libublk::UblkError::OtherError(errno) | libublk::UblkError::UringIOError(errno)
            if errno < 0 =>
        {
            io::Error::from_raw_os_error(-errno)
        }
        other => io::Error::other(format!("ublk: {other:?}")),
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn serve_queue(qid: u16, dev: &UblkDev, frontend: &BlockFrontend) {
    let buffers = RefCell::new(dev.alloc_queue_io_bufs());
    let queue = UblkQueue::new(qid, dev).and_then(|queue| {
        queue.submit_fetch_commands_unified(BufDescList::Slices(Some(&buffers.borrow())))
    });
    let queue = match queue {
        Ok(queue) => queue,
        Err(error) => {
            eprintln!("Gamja ublk queue preparation failed: {}", ublk_error(error));
            return;
        }
    };
    queue.wait_and_handle_io(|queue, tag, _| {
        let descriptor = queue.get_iod(tag);
        let op = descriptor.op_flags & 0xff;
        let trace = Trace::begin(
            Class::Block,
            match op {
                sys::UBLK_IO_OP_FLUSH => Operation::Flush,
                sys::UBLK_IO_OP_READ => Operation::Read,
                sys::UBLK_IO_OP_WRITE => Operation::Write,
                _ => Operation::Other,
            },
        );
        if let Some(trace) = &trace {
            trace.record_ublk_request(descriptor.start_sector, descriptor.nr_sectors);
        }
        let result = trace::with_trace(trace.clone(), || {
            let mut bufs = buffers.borrow_mut();
            let buf = &mut bufs[tag as usize];
            let offset = descriptor
                .start_sector
                .checked_mul(512)
                .ok_or(libc::EINVAL)?;
            let bytes = (descriptor.nr_sectors as usize)
                .checked_mul(512)
                .ok_or(libc::EINVAL)?;
            let _rpc = trace.as_ref().map(|trace| trace.span(Stage::OwnerRpc));
            let result = match op {
                sys::UBLK_IO_OP_FLUSH => frontend.flush().map(|_| 0),
                sys::UBLK_IO_OP_READ => {
                    let span = buf.as_mut_slice().get_mut(..bytes).ok_or(libc::EINVAL)?;
                    frontend.read(offset, span).map(|_| bytes as i32)
                }
                sys::UBLK_IO_OP_WRITE => {
                    let span = buf.as_slice().get(..bytes).ok_or(libc::EINVAL)?;
                    // Writes and FUA have the same durable acceptance contract.
                    frontend.write(offset, span).map(|_| bytes as i32)
                }
                _ => return Err(libc::EOPNOTSUPP),
            };
            result.map_err(|_| libc::EIO)
        })
        .unwrap_or_else(|errno| -errno);
        if let Some(trace) = &trace {
            trace.set_status(if result < 0 { result.unsigned_abs() } else { 0 });
            trace.mark(Stage::ReplyReady);
        }
        let bufs = buffers.borrow();
        let _ = queue.complete_io_cmd_unified(
            tag,
            BufDesc::Slice(bufs[tag as usize].as_slice()),
            Ok(UblkIORes::Result(result)),
        );
        if let Some(trace) = &trace {
            trace.mark(Stage::ReplySent);
        }
    });
}
