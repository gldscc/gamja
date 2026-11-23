//! Bounded reference model for asynchronous commit admission.
//! Run with `rustc --test dev/verification/store-commit-schedule.rs -o /tmp/store-commit-schedule`.
//! A slot is released only after its durable outcome and read view are settled.

use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Resource {
    Block(u64),
    File(u64),
    Inode(u64),
    Object(u64, &'static [u8]),
}

#[derive(Clone, Copy)]
struct Access {
    resource: Resource,
    start: u64,
    end: u64,
    write: bool,
}

// Each input is sorted by resource and offset, with disjoint, nonempty ranges.
fn conflicts(mut left: &[Access], mut right: &[Access]) -> bool {
    while let ([a, rest_left @ ..], [b, rest_right @ ..]) = (left, right) {
        match a.resource.cmp(&b.resource) {
            Ordering::Less => left = rest_left,
            Ordering::Greater => right = rest_right,
            Ordering::Equal => {
                if (a.write || b.write) && a.start < b.end && b.start < a.end {
                    return true;
                }
                if a.end <= b.end {
                    left = rest_left;
                } else {
                    right = rest_right;
                }
            }
        }
    }
    false
}

fn canonical(accesses: &[Access]) -> bool {
    accesses.iter().all(|access| access.start < access.end)
        && accesses.windows(2).all(|pair| {
            pair[0].resource < pair[1].resource
                || (pair[0].resource == pair[1].resource && pair[0].end <= pair[1].start)
        })
}

#[derive(Clone, Copy)]
struct Request<'a> {
    accesses: &'a [Access],
    predecessors: u64,
    successors: u64,
}

type Slot = usize;

#[derive(Clone)]
struct Schedule<'a, const K: usize> {
    live: u64,
    ready: u64,
    slots: [Option<Request<'a>>; K],
}

impl<'a, const K: usize> Schedule<'a, K> {
    fn new() -> Self {
        assert!((1..=64).contains(&K));
        Self {
            live: 0,
            ready: 0,
            slots: [None; K],
        }
    }

    fn admit(&mut self, accesses: &'a [Access]) -> Option<Slot> {
        debug_assert!(canonical(accesses));
        let slot = (!self.live).trailing_zeros() as usize;
        if slot >= K {
            return None;
        }
        let mut predecessors = 0;
        let mut active = self.live;
        while active != 0 {
            let index = active.trailing_zeros() as usize;
            active &= active - 1;
            let request = self.slots[index].as_mut().unwrap();
            if conflicts(accesses, request.accesses) {
                predecessors |= 1 << index;
                request.successors |= 1 << slot;
            }
        }
        self.slots[slot] = Some(Request {
            accesses,
            predecessors,
            successors: 0,
        });
        self.live |= 1 << slot;
        if predecessors == 0 {
            self.ready |= 1 << slot;
        }
        Some(slot)
    }

    fn dispatch(&mut self) -> Option<Slot> {
        if self.ready == 0 {
            return None;
        }
        let slot = self.ready.trailing_zeros() as usize;
        self.ready &= !(1 << slot);
        Some(slot)
    }

    fn settle(&mut self, slot: Slot) {
        let bit = 1 << slot;
        assert_eq!(self.ready & bit, 0);
        let completed = self.slots[slot].take().unwrap();
        assert_eq!(completed.predecessors, 0);
        self.live &= !bit;
        let mut successors = completed.successors;
        while successors != 0 {
            let index = successors.trailing_zeros() as usize;
            successors &= successors - 1;
            let request = self.slots[index].as_mut().unwrap();
            request.predecessors &= !bit;
            if request.predecessors == 0 {
                self.ready |= 1 << index;
            }
        }
    }
}

fn access(resource: Resource, start: u64, end: u64) -> Access {
    Access {
        resource,
        start,
        end,
        write: true,
    }
}

#[test]
fn dispatches_independent_work_while_an_earlier_overlap_waits() {
    let a = [access(Resource::Block(1), 0, 8)];
    let overlap = [access(Resource::Block(1), 4, 12)];
    let disjoint = [access(Resource::Block(1), 12, 16)];
    let object = [access(Resource::Object(1, b"key"), 0, 1)];
    let mut schedule = Schedule::<4>::new();
    assert_eq!(schedule.admit(&a), Some(0));
    assert_eq!(schedule.admit(&overlap), Some(1));
    assert_eq!(schedule.admit(&disjoint), Some(2));
    assert_eq!(schedule.admit(&object), Some(3));
    assert_eq!(schedule.admit(&object), None);
    assert_eq!(schedule.dispatch(), Some(0));
    assert_eq!(schedule.dispatch(), Some(2));
    assert_eq!(schedule.dispatch(), Some(3));
    assert_eq!(schedule.dispatch(), None);
    schedule.settle(2);
    schedule.settle(3);
    assert_eq!(schedule.dispatch(), None);
    schedule.settle(0);
    assert_eq!(schedule.dispatch(), Some(1));
}

#[test]
fn respects_atomic_footprints_and_does_not_keep_retired_slot_dependencies() {
    let inode = Resource::Inode(1);
    let file = Resource::File(1);
    let size_update = [access(file, 16, 24), access(inode, 0, 1)];
    let truncate = [access(file, 8, u64::MAX), access(inode, 0, 1)];
    let prefix = [access(file, 0, 8)];
    let different_key = [access(Resource::Object(1, b"key"), 0, 1)];
    let mut schedule = Schedule::<3>::new();
    assert_eq!(schedule.admit(&size_update), Some(0));
    assert_eq!(schedule.admit(&truncate), Some(1));
    assert_eq!(schedule.admit(&prefix), Some(2));
    assert_eq!(schedule.dispatch(), Some(0));
    assert_eq!(schedule.dispatch(), Some(2));
    schedule.settle(0);
    assert_eq!(schedule.admit(&different_key), Some(0));
    assert_eq!(schedule.dispatch(), Some(0));
    assert_eq!(schedule.dispatch(), Some(1));
}

#[test]
fn waits_for_all_predecessors_even_when_the_middle_slot_is_reused() {
    let block = Resource::Block(1);
    let left = [access(block, 0, 8)];
    let right = [access(block, 8, 16)];
    let both = [access(block, 0, 16)];
    let other = [access(Resource::Block(2), 0, 16)];
    let mut schedule = Schedule::<3>::new();
    assert_eq!(schedule.admit(&left), Some(0));
    assert_eq!(schedule.admit(&right), Some(1));
    assert_eq!(schedule.admit(&both), Some(2));
    assert_eq!(schedule.dispatch(), Some(0));
    assert_eq!(schedule.dispatch(), Some(1));
    schedule.settle(1);
    assert_eq!(schedule.admit(&other), Some(1));
    assert_eq!(schedule.dispatch(), Some(1));
    assert_eq!(schedule.dispatch(), None);
    schedule.settle(0);
    assert_eq!(schedule.dispatch(), Some(2));
}

#[test]
fn canonical_sweep_matches_pairwise_conflicts() {
    let mut footprints = vec![Vec::new()];
    for resource in [Resource::File(1), Resource::File(2)] {
        for start in 0..3 {
            for end in (start + 1)..=3 {
                for write in [false, true] {
                    let next = Access {
                        resource,
                        start,
                        end,
                        write,
                    };
                    for mut footprint in footprints.clone() {
                        footprint.push(next);
                        if canonical(&footprint) {
                            footprints.push(footprint);
                        }
                    }
                }
            }
        }
    }
    for left in &footprints {
        for right in &footprints {
            let expected = left.iter().any(|a| {
                right.iter().any(|b| {
                    a.resource == b.resource
                        && (a.write || b.write)
                        && a.start < b.end
                        && b.start < a.end
                })
            });
            assert_eq!(conflicts(left, right), expected);
        }
    }
}

#[test]
fn checks_every_four_request_conflict_graph_and_completion_order() {
    const EDGES: [(usize, usize); 6] = [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)];

    fn check(mut schedule: Schedule<'_, 4>, required: &[u8; 4], mut started: u8, done: u8) {
        let mut ready = 0;
        while let Some(slot) = schedule.dispatch() {
            ready |= 1 << slot;
        }
        let mut expected = 0;
        for (slot, predecessors) in required.iter().enumerate() {
            if started & (1 << slot) == 0 && predecessors & !done == 0 {
                expected |= 1 << slot;
            }
        }
        assert_eq!(ready, expected);
        started |= ready;
        for slot in 0..4 {
            if (started & !done) & (1 << slot) != 0 {
                let mut next = schedule.clone();
                next.settle(slot);
                check(next, required, started, done | (1 << slot));
            }
        }
        assert!(done == 0b1111 || started & !done != 0);
    }

    for edges in 0..(1 << EDGES.len()) {
        let mut accesses: [Vec<Access>; 4] = std::array::from_fn(|_| Vec::new());
        let mut required = [0; 4];
        for (edge, &(before, after)) in EDGES.iter().enumerate() {
            if edges & (1 << edge) != 0 {
                let touches = access(Resource::Block(edge as u64), 0, 1);
                accesses[before].push(touches);
                accesses[after].push(touches);
                required[after] |= 1 << before;
            }
        }
        let mut schedule = Schedule::<4>::new();
        for (slot, touches) in accesses.iter().enumerate() {
            assert_eq!(schedule.admit(touches), Some(slot));
        }
        check(schedule, &required, 0, 0);
    }
}
