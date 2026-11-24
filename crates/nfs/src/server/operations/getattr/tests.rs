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
fn lazy_attrs_identity_generation_and_unrequested_fsid_error_handling() {
    let fixture = Fixture::new(true);
    let attrs = fixture.fs.nodes.lock().unwrap()[&fixture.inode]
        .attrs
        .clone();
    for requested in [(1 << 3) | (1 << 4) | (1 << 52) | (1 << 53), 1 << 63] {
        let with_id = attributes::encode(requested, &attrs, &[1; 32], [2; 16], 90, 65536).unwrap();
        let absent = attributes::encode(requested, &attrs, &[], [0; 16], 90, 65536).unwrap();
        assert_eq!(with_id.bytes, absent.bytes);
    }

    // Lazy attrs + requested identity with no negative fsid cache.
    reset(&fixture);
    let current = Some((fixture.inode, 1));
    let config = &fixture.server.shared.config;
    {
        let state = fixture.server.shared.state.lock().unwrap();
        let mut cached = None;
        encode(
            1 << 4,
            current,
            fixture.fs.as_ref(),
            &state,
            config,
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
                config,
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
                config,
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
                config,
                Some(&mut cached),
            )
            .unwrap();
        }
        assert_eq!(fixture.fs.fsid_calls.load(Ordering::Relaxed), 2);
        assert_eq!(fixture.fs.getattr_calls.load(Ordering::Relaxed), 1);

        // Failed attrs are retried; normal getattr checks current generation.
        reset(&fixture);
        fixture.fs.getattr_failures.store(1, Ordering::Relaxed);
        let mut retry_cache = None;
        assert_eq!(
            encode(
                1 << 4,
                current,
                fixture.fs.as_ref(),
                &state,
                config,
                Some(&mut retry_cache)
            )
            .unwrap_err(),
            NfsError(IO)
        );
        assert!(retry_cache.is_none());
        for _ in 0..2 {
            encode(
                1 << 4,
                current,
                fixture.fs.as_ref(),
                &state,
                config,
                Some(&mut retry_cache),
            )
            .unwrap();
        }
        assert_eq!(fixture.fs.getattr_calls.load(Ordering::Relaxed), 2);
    }

    // Normal GETATTR/VERIFY/NVERIFY/READDIR and unknown/invalid bitmaps ignore unrequested fsid errors.
    reset(&fixture);
    fixture
        .fs
        .fsid_failures
        .store(usize::MAX, Ordering::Relaxed);
    {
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
                    config,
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
        assert!(
            operations::execute(
                26,
                &mut Decoder::new(&request.bytes),
                &mut Some((1, 1)),
                &mut None,
                &mut operations::Context {
                    principal: &principal,
                    state: &mut state,
                    fs: fixture.fs.as_ref(),
                    config,
                    trace: None,
                },
            )
            .is_ok()
        );
        assert_eq!(fixture.fs.fsid_calls.load(Ordering::Relaxed), 0);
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
                    config,
                    trace: None,
                },
            );
            assert_eq!(result.err().map_or(OK, |failure| failure.status), expected);
        }
        assert_eq!(fixture.fs.fsid_calls.load(Ordering::Relaxed), 1);
        assert_eq!(fixture.fs.export_calls.load(Ordering::Relaxed), 0);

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
            encode(1 << 19, current, fixture.fs.as_ref(), &state, config, None).unwrap_err(),
            NfsError(STALE)
        );
        assert_eq!(fixture.fs.export_calls.load(Ordering::Relaxed), 0);
    }
}
