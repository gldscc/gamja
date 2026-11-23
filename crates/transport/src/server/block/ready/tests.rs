use super::*;
use crate::server::{Backend, ServerConfig, ServerState, auth};
use contracts::{
    admission::Credits,
    block::{Attachment, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::io::Class;
use std::sync::mpsc;
use tokio::sync::Semaphore;

struct PartialApproval {
    finish: Mutex<mpsc::Receiver<()>>,
}

impl BlockOwner for PartialApproval {
    fn read(&self, _: Access, _: u64, _: &mut [u8]) -> Result<()> {
        unreachable!()
    }
    fn write(&self, _: Access, _: u64, _: &[u8]) -> Result<()> {
        unreachable!("partially approved pairs must not be retried")
    }
    fn discard(&self, _: Access, _: u64, _: usize) -> Result<()> {
        unreachable!()
    }
    fn flush(&self, _: Access) -> Result<()> {
        unreachable!()
    }
    fn try_write_ready_pair(
        &self,
        [first, second]: [ReadySectorWrite<'_>; 2],
        first_done: &mut dyn FnMut(),
    ) -> Result<PairApproval> {
        assert_eq!((first.offset, second.offset), (0, SECTOR_BYTES as u64));
        assert_eq!(first.access, second.access);
        first_done();
        self.finish
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
        Ok(PairApproval::FirstApproved {
            second_error: Error::OutcomeUnknown("injected follower failure".into()),
        })
    }
}

struct DeclinedCrossVolumePair;

struct WaitingForWriter {
    entered: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl BlockOwner for WaitingForWriter {
    fn read(&self, _: Access, _: u64, _: &mut [u8]) -> Result<()> {
        unreachable!()
    }
    fn write(&self, _: Access, _: u64, _: &[u8]) -> Result<()> {
        unreachable!("peer must join the waiting writer")
    }
    fn discard(&self, _: Access, _: u64, _: usize) -> Result<()> {
        unreachable!()
    }
    fn flush(&self, _: Access) -> Result<()> {
        unreachable!()
    }
    fn ready_sector_pairing(&self) -> ReadySectorPairing {
        ReadySectorPairing::AtWriter
    }

    fn write_and_claim_ready_peer(
        &self,
        first: BufferedSectorWrite,
        take: &mut dyn FnMut() -> Option<BufferedSectorWrite>,
    ) -> (Result<()>, Option<Result<()>>) {
        assert_eq!(first.body.as_ref(), &[1; SECTOR_BYTES]);
        self.entered.send(()).unwrap();
        self.release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
        let peer = take().expect("the offer remains open until writer acquisition");
        assert_eq!(first.access, peer.access);
        assert_eq!(peer.offset, SECTOR_BYTES as u64);
        assert_eq!(peer.body.as_ref(), &[2; SECTOR_BYTES]);
        (Ok(()), Some(Err(Error::Unauthorized)))
    }
}

#[tokio::test]
async fn writer_offer_accepts_an_admitted_peer_after_the_leader_starts() -> Result<()> {
    let (signal, entered) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let owner = Arc::new(WaitingForWriter {
        entered: signal,
        release: Mutex::new(gate),
    });
    let writer = [5; 16];
    let credits = Credits::new(2, 16 << 20, 1 << 20, [true, false, false])?;
    let mut config = ServerConfig::loopback(0, "cow-ready-writer-fixture-token-for-loopback");
    config.node_credits = Some(credits.clone());
    let state = ServerState {
        authorization: auth::Authorization::new(&config.token)?,
        config,
        workers: Arc::new(Semaphore::new(2)),
        backend: Backend::Block(owner.clone(), Some(writer)),
        block_checkpoint: None,
        attachment_recovery: None,
        block_ready: None,
        block_intake: None,
    };
    let lane = Arc::new(ReadyLane::new(ReadySectorPairing::AtWriter));
    let access = Access {
        volume: VolumeId([3; 16]),
        shard: ShardId(0),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer,
        },
    };
    let mut replies = Vec::new();
    for index in 0..2 {
        let mut work =
            work::PreparedMessage::new(work::admit_message(&state, SECTOR_BYTES, false).await?);
        work.start(&state).await?;
        let (reply, response) = oneshot::channel();
        replies.push(response);
        lane.schedule(
            Job {
                access,
                offset: (index * SECTOR_BYTES) as u64,
                work,
                bytes: vec![index as u8 + 1; SECTOR_BYTES],
                reply,
            },
            owner.clone(),
            None,
            None,
        );
        if index == 0 {
            entered.recv_timeout(Duration::from_secs(3)).unwrap();
        }
    }
    assert_eq!(credits.stats().classes[Class::Block as usize].requests, 2);
    assert!(
        lane.offered
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .second
            .is_some()
    );
    release.send(()).unwrap();
    let [first, second] = replies.try_into().ok().unwrap();
    tokio::time::timeout(Duration::from_secs(3), first)
        .await
        .unwrap()
        .unwrap()?;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(3), second)
            .await
            .unwrap()
            .unwrap(),
        Err(Error::Unauthorized)
    ));
    assert_eq!(credits.stats().classes[Class::Block as usize].requests, 0);
    assert!(lane.offered.lock().unwrap().is_none());
    Ok(())
}

impl BlockOwner for DeclinedCrossVolumePair {
    fn read(&self, _: Access, _: u64, _: &mut [u8]) -> Result<()> {
        unreachable!()
    }
    fn write(&self, access: Access, offset: u64, bytes: &[u8]) -> Result<()> {
        assert_eq!(offset, 0);
        assert_eq!(bytes, &[access.volume.0[0]; SECTOR_BYTES]);
        if access.volume == VolumeId([2; 16]) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn discard(&self, _: Access, _: u64, _: usize) -> Result<()> {
        unreachable!()
    }
    fn flush(&self, access: Access) -> Result<()> {
        assert_eq!(access.volume, VolumeId([1; 16]));
        Ok(())
    }
    fn try_write_ready_pair(
        &self,
        [first, second]: [ReadySectorWrite<'_>; 2],
        _: &mut dyn FnMut(),
    ) -> Result<PairApproval> {
        assert_eq!(first.access.volume, VolumeId([1; 16]));
        assert_eq!(second.access.volume, VolumeId([2; 16]));
        assert_eq!((first.offset, second.offset), (0, 0));
        Ok(PairApproval::Declined)
    }
}

#[tokio::test]
async fn declined_cross_volume_pair_falls_back_with_each_original_access() -> Result<()> {
    let credits = Credits::new(4, 16 << 20, 1 << 20, [true; 3])?;
    let _s3 = credits.acquire(Class::S3, 2, 0)?;
    let _nfs = credits.acquire(Class::Nfs, 1, 0)?;
    let occupied = credits.acquire(Class::Block, 1, 0)?;
    let owner = Arc::new(DeclinedCrossVolumePair);
    let writer = [5; 16];
    let mut config = ServerConfig::loopback(0, "ready-volume-fixture-token-for-loopback");
    config.node_credits = Some(credits.clone());
    let state = ServerState {
        authorization: auth::Authorization::new(&config.token)?,
        config,
        workers: Arc::new(Semaphore::new(2)),
        backend: Backend::Block(owner.clone(), Some(writer)),
        block_checkpoint: None,
        attachment_recovery: None,
        block_ready: None,
        block_intake: Some(Arc::new(Semaphore::new(
            credits.class_launch_capacity(Class::Block),
        ))),
    };
    let lane = Arc::new(ReadyLane::new(ReadySectorPairing::AtDispatch {
        cross_volume: true,
    }));
    let mut replies = Vec::with_capacity(2);
    for volume in [1, 2] {
        let work =
            work::PreparedMessage::new(work::admit_message(&state, SECTOR_BYTES, true).await?);
        let ticket = work.execution_ticket(&state);
        let (reply, response) = oneshot::channel();
        replies.push(response);
        lane.schedule(
            Job {
                access: Access {
                    volume: VolumeId([volume; 16]),
                    shard: ShardId(0),
                    owner_epoch: OwnerEpoch(1),
                    attachment: Attachment {
                        generation: 1,
                        writer,
                    },
                },
                offset: 0,
                work,
                bytes: vec![volume; SECTOR_BYTES],
                reply,
            },
            owner.clone(),
            None,
            ticket,
        );
    }
    assert!(
        lane.offered
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .second
            .is_some()
    );
    let [first, second] = replies.try_into().ok().unwrap();
    drop(occupied);
    tokio::time::timeout(Duration::from_secs(3), first)
        .await
        .unwrap()
        .unwrap()?;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(3), second)
            .await
            .unwrap()
            .unwrap(),
        Err(Error::Unauthorized)
    ));
    Ok(())
}

#[tokio::test]
async fn staged_pair_keeps_one_execution_slot_after_the_first_reply() -> Result<()> {
    let credits = Credits::new(4, 16 << 20, 1 << 20, [true; 3])?;
    let _s3 = credits.acquire(Class::S3, 2, 0)?;
    let _nfs = credits.acquire(Class::Nfs, 1, 0)?;
    let occupied = credits.acquire(Class::Block, 1, 0)?;
    let (finish, pause) = mpsc::channel();
    let owner = Arc::new(PartialApproval {
        finish: Mutex::new(pause),
    });
    let writer = [5; 16];
    let mut config = ServerConfig::loopback(0, "ready-execution-fixture-token-for-loopback");
    config.node_credits = Some(credits.clone());
    let intake = Arc::new(Semaphore::new(credits.class_launch_capacity(Class::Block)));
    let state = ServerState {
        authorization: auth::Authorization::new(&config.token)?,
        config,
        workers: Arc::new(Semaphore::new(2)),
        backend: Backend::Block(owner.clone(), Some(writer)),
        block_checkpoint: None,
        attachment_recovery: None,
        block_ready: None,
        block_intake: Some(intake.clone()),
    };
    let lane = Arc::new(ReadyLane::new(ReadySectorPairing::AtDispatch {
        cross_volume: false,
    }));
    let access = Access {
        volume: VolumeId([1; 16]),
        shard: ShardId(0),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer,
        },
    };
    let mut replies = Vec::with_capacity(2);
    for offset in [0, SECTOR_BYTES as u64] {
        let work =
            work::PreparedMessage::new(work::admit_message(&state, SECTOR_BYTES, true).await?);
        let ticket = work.execution_ticket(&state);
        let (reply, response) = oneshot::channel();
        replies.push(response);
        lane.schedule(
            Job {
                access,
                offset,
                work,
                bytes: vec![1; SECTOR_BYTES],
                reply,
            },
            owner.clone(),
            None,
            ticket,
        );
    }
    assert!(
        lane.offered
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .second
            .is_some()
    );
    let [first, mut second] = replies.try_into().ok().unwrap();
    drop(occupied);
    tokio::time::timeout(Duration::from_secs(3), first)
        .await
        .unwrap()
        .unwrap()?;
    let row = || credits.stats().classes[Class::Block as usize];
    assert_eq!(row().requests, 1);
    assert_eq!(row().bytes, 2 * SECTOR_BYTES);
    assert_eq!(state.workers.available_permits(), 0);
    assert_eq!(intake.available_permits(), 0);
    assert!(matches!(
        second.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    finish.send(()).unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(3), second).await.unwrap().unwrap(),
        Err(Error::OutcomeUnknown(message)) if message == "injected follower failure"
    ));
    assert_eq!(row().accepted, 2); // One intentional occupant and one execution batch.
    assert_eq!((row().requests, row().bytes), (0, 0));
    assert_eq!(state.workers.available_permits(), 2);
    assert_eq!(intake.available_permits(), 2);
    Ok(())
}
