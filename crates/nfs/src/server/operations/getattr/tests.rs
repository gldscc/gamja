use super::*;
use crate::{
    rpc::Principal,
    server::{operations, pair::tests::Fixture},
    wire::*,
};
use std::sync::atomic::Ordering;

fn reset(fixture: &Fixture) {
    fixture.fs.getattr_calls.store(0, Ordering::Relaxed);
    fixture.fs.fsid_calls.store(0, Ordering::Relaxed);
    fixture.fs.export_calls.store(0, Ordering::Relaxed);
}

#[test]
fn unrequested_identity_placeholders_do_not_affect_attribute_bytes() {
    let fixture = Fixture::new(true);
    let attrs = fixture.fs.nodes.lock().unwrap()[&fixture.inode]
        .attrs
        .clone();
    let requested = (1 << 3) | (1 << 4) | (1 << 52) | (1 << 53);
    let first = attributes::encode(requested, &attrs, &[1; 32], [2; 16], 90, 65536).unwrap();
    let absent = attributes::encode(requested, &attrs, &[], [0; 16], 90, 65536).unwrap();
    assert_eq!(first.bytes, absent.bytes);
    let first = attributes::encode(1 << 63, &attrs, &[1; 32], [2; 16], 90, 65536).unwrap();
    let absent = attributes::encode(1 << 63, &attrs, &[], [0; 16], 90, 65536).unwrap();
    assert_eq!(first.bytes, absent.bytes);
}

#[test]
fn successful_attrs_and_requested_identity_are_lazy_with_no_negative_fsid_cache() {
    let fixture = Fixture::new(true);
    reset(&fixture);
    let state = fixture.server.shared.state.lock().unwrap();
    let current = Some((fixture.inode, 1));
    let mut cached = None;
    encode(
        1 << 4,
        current,
        fixture.fs.as_ref(),
        &state,
        &fixture.server.shared.config,
        Some(&mut cached),
    )
    .unwrap();
    assert_eq!(fixture.fs.getattr_calls.load(Ordering::Relaxed), 1);
    assert_eq!(fixture.fs.fsid_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.fs.export_calls.load(Ordering::Relaxed), 0);
    assert!(cached.as_ref().unwrap().handle.is_none());
    let expected = operations::handle((fixture.inode, 1), &state, [7; 16]);
    for _ in 0..2 {
        let reply = encode(
            1 << 19,
            current,
            fixture.fs.as_ref(),
            &state,
            &fixture.server.shared.config,
            Some(&mut cached),
        )
        .unwrap();
        let mut reply = Decoder::new(&reply.bytes);
        assert_eq!(reply.bitmap().unwrap(), 1 << 19);
        let mut values = Decoder::new(reply.opaque(1024).unwrap());
        assert_eq!(values.opaque(128).unwrap(), expected);
        values.finish().unwrap();
        reply.finish().unwrap();
    }
    assert_eq!(fixture.fs.export_calls.load(Ordering::Relaxed), 1);
    fixture.fs.fsid_failures.store(1, Ordering::Relaxed);
    assert_eq!(
        encode(
            1 << 8,
            current,
            fixture.fs.as_ref(),
            &state,
            &fixture.server.shared.config,
            Some(&mut cached)
        )
        .unwrap_err(),
        NfsError(IO)
    );
    assert!(cached.as_ref().unwrap().fsid.is_none());
    for _ in 0..2 {
        encode(
            1 << 8,
            current,
            fixture.fs.as_ref(),
            &state,
            &fixture.server.shared.config,
            Some(&mut cached),
        )
        .unwrap();
    }
    assert_eq!(fixture.fs.fsid_calls.load(Ordering::Relaxed), 2);
    assert_eq!(fixture.fs.getattr_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn failed_attrs_are_retried_and_normal_getattr_still_checks_current_generation() {
    let fixture = Fixture::new(true);
    reset(&fixture);
    fixture.fs.getattr_failures.store(1, Ordering::Relaxed);
    let state = fixture.server.shared.state.lock().unwrap();
    let mut cached = None;
    let current = Some((fixture.inode, 1));
    assert_eq!(
        encode(
            1 << 4,
            current,
            fixture.fs.as_ref(),
            &state,
            &fixture.server.shared.config,
            Some(&mut cached)
        )
        .unwrap_err(),
        NfsError(IO)
    );
    assert!(cached.is_none());
    encode(
        1 << 4,
        current,
        fixture.fs.as_ref(),
        &state,
        &fixture.server.shared.config,
        Some(&mut cached),
    )
    .unwrap();
    encode(
        1 << 4,
        current,
        fixture.fs.as_ref(),
        &state,
        &fixture.server.shared.config,
        Some(&mut cached),
    )
    .unwrap();
    assert_eq!(fixture.fs.getattr_calls.load(Ordering::Relaxed), 2);
    fixture
        .fs
        .nodes
        .lock()
        .unwrap()
        .get_mut(&fixture.inode)
        .unwrap()
        .attrs
        .generation = 2;
    assert_eq!(
        encode(
            1 << 19,
            current,
            fixture.fs.as_ref(),
            &state,
            &fixture.server.shared.config,
            None
        )
        .unwrap_err(),
        NfsError(STALE)
    );
    assert_eq!(fixture.fs.export_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn normal_getattr_verify_and_readdir_ignore_fsid_errors_when_not_requested() {
    let fixture = Fixture::new(true);
    reset(&fixture);
    fixture
        .fs
        .fsid_failures
        .store(usize::MAX, Ordering::Relaxed);
    let mut state = fixture.server.shared.state.lock().unwrap();
    let principal = Principal {
        uid: 1000,
        gid: 1000,
        groups: Vec::new(),
    };
    for opcode in [9, 37, 17] {
        let mut request = Encoder::default();
        request.bitmap(1 << 4);
        if opcode != 9 {
            request.opaque(&0u64.to_be_bytes());
        }
        let result = operations::execute(
            opcode,
            &mut Decoder::new(&request.bytes),
            &mut Some((fixture.inode, 1)),
            &mut None,
            &mut operations::Context {
                principal: &principal,
                state: &mut state,
                fs: fixture.fs.as_ref(),
                config: &fixture.server.shared.config,
                trace: None,
            },
        );
        if opcode == 17 {
            assert_eq!(result.err().unwrap().status, SAME);
        } else {
            assert!(result.is_ok());
        }
    }
    let mut request = Encoder::default();
    request.u64(0);
    request.fixed(&[0; 8]);
    request.u32(4096);
    request.u32(4096);
    request.bitmap(1 << 4);
    let result = operations::execute(
        26,
        &mut Decoder::new(&request.bytes),
        &mut Some((1, 1)),
        &mut None,
        &mut operations::Context {
            principal: &principal,
            state: &mut state,
            fs: fixture.fs.as_ref(),
            config: &fixture.server.shared.config,
            trace: None,
        },
    );
    assert!(result.is_ok());
    assert_eq!(fixture.fs.fsid_calls.load(Ordering::Relaxed), 0);
    assert_eq!(fixture.fs.export_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn unknown_and_invalid_bitmaps_keep_their_status_without_unrequested_fsid_failures() {
    let fixture = Fixture::new(true);
    reset(&fixture);
    fixture
        .fs
        .fsid_failures
        .store(usize::MAX, Ordering::Relaxed);
    let mut state = fixture.server.shared.state.lock().unwrap();
    let principal = Principal {
        uid: 1000,
        gid: 1000,
        groups: Vec::new(),
    };
    for (opcode, bits, expected) in [
        (9, 1 << 63, OK),
        (37, 1 << 63, ATTRNOTSUPP),
        (9, 1 << 48, INVAL),
        (9, (1 << 48) | (1 << 8), IO),
    ] {
        let mut request = Encoder::default();
        request.bitmap(bits);
        if opcode == 37 {
            request.opaque(&[]);
        }
        let result = operations::execute(
            opcode,
            &mut Decoder::new(&request.bytes),
            &mut Some((fixture.inode, 1)),
            &mut None,
            &mut operations::Context {
                principal: &principal,
                state: &mut state,
                fs: fixture.fs.as_ref(),
                config: &fixture.server.shared.config,
                trace: None,
            },
        );
        assert_eq!(result.err().map_or(OK, |failure| failure.status), expected);
    }
    assert_eq!(fixture.fs.fsid_calls.load(Ordering::Relaxed), 1);
    assert_eq!(fixture.fs.export_calls.load(Ordering::Relaxed), 0);
}
