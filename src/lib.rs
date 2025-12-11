mod clock;
mod crc;

use std::{
    io,
    mem::MaybeUninit,
    num::NonZeroUsize,
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering},
};

use nix::{
    fcntl::OFlag,
    sys::{
        mman::{MapFlags, ProtFlags, mmap, munmap, shm_open, shm_unlink},
        stat::Mode,
    },
    unistd::ftruncate,
};

const STATE_EMPTY: u8 = 0;
const STATE_WRITTEN: u8 = 1;

#[derive(Debug, Clone, Copy)]
#[repr(C, align(64))]
pub struct Frame<T> {
    pub signature: u64,
    pub timestamp: u64,
    pub payload: T,
}

impl<T> Frame<T> {
    pub fn is_corrupted(&self) -> bool {
        self.signature != crc::hash((self.signature >> 32) as u32)
    }
}

#[repr(C)]
struct Log<T: Copy, const N: usize> {
    is_empty: AtomicBool,
    seq: AtomicU32,
    head: AtomicU64,
    tail: AtomicU64,
    states: [AtomicU8; N],
    slots: [MaybeUninit<Frame<T>>; N],
}

pub struct LogWriter<T: Copy, const N: usize> {
    id: String,
    log: *mut Log<T, N>,
}

unsafe impl<T, const N: usize> Send for LogWriter<T, N> where T: Copy {}
unsafe impl<T, const N: usize> Sync for LogWriter<T, N> where T: Copy {}

impl<T, const N: usize> Drop for LogWriter<T, N>
where
    T: Copy,
{
    fn drop(&mut self) {
        unsafe {
            munmap(
                NonNull::new_unchecked(self.log as *mut _),
                std::mem::size_of::<Log<T, N>>(),
            )
            .ok();
        }

        shm_unlink(self.id.as_str()).ok();
    }
}

impl<T, const N: usize> LogWriter<T, N>
where
    T: Copy,
{
    pub fn new<ID: AsRef<str>>(id: ID) -> io::Result<Self> {
        assert!(N > 0, "Capacity must be non-zero");

        let id = id.as_ref();

        shm_unlink(id).ok();

        let fd = shm_open(
            id,
            OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_RDWR,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )?;

        let len = std::mem::size_of::<Log<T, N>>();

        // `ftruncate` initializes zeroed memory
        ftruncate(&fd, len as i64)?;

        let log = unsafe {
            mmap(
                None,
                NonZeroUsize::new_unchecked(len),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )?
            .cast::<Log<T, N>>()
            .as_ptr()
        };

        Ok(Self {
            id: id.to_string(),
            log,
        })
    }

    pub fn try_push(&self, item: T) -> io::Result<()> {
        let log = unsafe { &*self.log };

        let tail = log.tail.load(Ordering::Relaxed);
        let idx = tail as usize;

        if log.states[idx].load(Ordering::Acquire) == STATE_WRITTEN {
            return Err(io::ErrorKind::WouldBlock.into());
        }

        let seq = log.seq.fetch_add(1, Ordering::Relaxed);

        let frame = Frame {
            payload: item,
            signature: crc::hash(seq),
            timestamp: clock::now(),
        };

        unsafe { (*self.log).slots[idx].write(frame) };

        log.states[idx].store(STATE_WRITTEN, Ordering::Release);

        let next_idx = if idx + 1 >= N { 0 } else { idx + 1 };
        log.tail.store(next_idx as u64, Ordering::Relaxed);
        log.is_empty.store(false, Ordering::Release);

        Ok(())
    }
}

pub struct LogReader<T: Copy, const N: usize> {
    log: *mut Log<T, N>,
}

unsafe impl<T, const N: usize> Send for LogReader<T, N> where T: Copy {}
unsafe impl<T, const N: usize> Sync for LogReader<T, N> where T: Copy {}

impl<T, const N: usize> LogReader<T, N>
where
    T: Copy,
{
    pub fn new<ID: AsRef<str>>(id: ID) -> io::Result<Self> {
        assert!(N > 0, "Capacity must be non-zero");

        let id = id.as_ref();

        let fd = shm_open(id, OFlag::O_RDWR, Mode::empty())?;

        let len = std::mem::size_of::<Log<T, N>>();

        let log = unsafe {
            mmap(
                None,
                NonZeroUsize::new_unchecked(len),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &fd,
                0,
            )?
            .cast::<Log<T, N>>()
            .as_ptr()
        };

        Ok(Self { log })
    }

    pub fn is_empty(&self) -> bool {
        unsafe { &*self.log }.is_empty.load(Ordering::Acquire)
    }

    pub fn try_pop(&self) -> Option<Frame<T>> {
        let log = unsafe { &*self.log };

        if log.is_empty.load(Ordering::Acquire) {
            return None;
        }

        let head = log.head.load(Ordering::Relaxed) as usize;

        if log.states[head].load(Ordering::Acquire) == STATE_EMPTY {
            log.is_empty.store(true, Ordering::Release);

            return None;
        }

        let item = unsafe { log.slots[head].assume_init_read() };

        log.states[head].store(STATE_EMPTY, Ordering::Release);

        let next_idx = if head + 1 >= N { 0 } else { head + 1 };
        log.head.store(next_idx as u64, Ordering::Relaxed);

        Some(item)
    }
}

#[inline]
pub fn reader<ID: AsRef<str>, T: Copy, const N: usize>(id: ID) -> io::Result<LogReader<T, N>> {
    LogReader::new(id)
}

#[inline]
pub fn writer<ID: AsRef<str>, T: Copy, const N: usize>(id: ID) -> io::Result<LogWriter<T, N>> {
    LogWriter::new(id)
}

#[cfg(test)]
#[allow(unused)]
mod tests {
    use super::*;
    use std::{thread, time::Duration};
    use uuid::Uuid;

    /// Generates a unique SHM ID for each test.
    fn shm_id() -> String {
        format!("/test_{}", Uuid::new_v4())
    }

    #[test]
    fn basic_push_pop() {
        const N: usize = 4;
        let id = shm_id();

        let writer = LogWriter::<u64, N>::new(&id).expect("create writer");
        let reader = LogReader::<u64, N>::new(&id).expect("create reader");

        writer.try_push(10).unwrap();
        assert_eq!(reader.try_pop().unwrap().payload, 10);
        assert!(reader.try_pop().is_none()); // empty again
    }

    #[test]
    fn fill_and_would_block() {
        const N: usize = 3;
        let id = shm_id();

        let writer = LogWriter::<u64, N>::new(&id).unwrap();
        let reader = LogReader::<u64, N>::new(&id).unwrap();

        // Fill all slots
        for i in 0..N {
            writer.try_push(i as u64).unwrap();
        }

        // One more should return WouldBlock
        let err = writer.try_push(999).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        // Pop one entry
        assert_eq!(reader.try_pop().unwrap().payload, 0);

        // Now a slot is free — push should succeed
        writer.try_push(111).unwrap();
    }

    #[test]
    fn wraparound_behavior() {
        const N: usize = 3;
        let id = shm_id();

        let writer = LogWriter::<u64, N>::new(&id).unwrap();
        let reader = LogReader::<u64, N>::new(&id).unwrap();

        // Move head and tail forward
        writer.try_push(1).unwrap();
        assert_eq!(reader.try_pop().unwrap().payload, 1);

        // Fill again
        writer.try_push(2).unwrap();
        writer.try_push(3).unwrap();
        writer.try_push(4).unwrap(); // wraps around

        assert_eq!(reader.try_pop().unwrap().payload, 2);
        assert_eq!(reader.try_pop().unwrap().payload, 3);
        assert_eq!(reader.try_pop().unwrap().payload, 4);

        // Now empty
        assert!(reader.try_pop().is_none());
    }

    #[test]
    fn threaded_writer_reader() {
        const N: usize = 8;
        let id = shm_id();

        // Spawn writer thread
        let id_w = id.clone();
        let handle = thread::spawn(move || {
            let writer = LogWriter::<u64, N>::new(&id_w).unwrap();
            for x in 0..100 {
                loop {
                    if writer.try_push(x).is_ok() {
                        break;
                    }
                    thread::yield_now();
                }
            }
        });

        std::thread::sleep(Duration::from_millis(100));

        // Reader
        let reader = LogReader::<u64, N>::new(&id).unwrap();

        let mut read_vals = Vec::new();
        for _ in 0..100 {
            loop {
                if let Some(v) = reader.try_pop() {
                    read_vals.push(v.payload);
                    break;
                }
                thread::yield_now();
            }
        }

        handle.join().unwrap();

        assert_eq!(read_vals.len(), 100);
        assert_eq!(read_vals[0], 0);
        assert_eq!(read_vals[99], 99);
    }

    #[test]
    fn shm_unlink_on_drop() {
        const N: usize = 4;
        let id = shm_id();

        {
            let writer = LogWriter::<u64, N>::new(&id).unwrap();
            let _reader = LogReader::<u64, N>::new(&id).unwrap();

            // When this block ends, writer.drop() calls shm_unlink()
        }

        // New writer must succeed because old SHM should be unlinked
        LogWriter::<u64, N>::new(&id).unwrap();
    }
}

#[cfg(test)]
mod proptest_real {
    use super::*;
    use proptest::prelude::*;
    use uuid::Uuid;

    /// Generates a unique shm name (POSIX requires leading `/`)
    fn shm_id() -> String {
        format!("/prop_{}", Uuid::new_v4())
    }

    proptest! {
        /// Randomized stress-test against real shm-backed SPSC implementation.
        ///
        /// ops[i] = 0 → try_push
        /// ops[i] = 1 → try_pop
        /// ops[i] = 2 → try_push
        ///
        /// We track an independent "model queue" that acts as the source of truth.
        #[test]
        fn proptest_spsc_real_shm(ops in prop::collection::vec(0u8..3, 100)) {
            const N: usize = 8;

            // fresh shared memory log every iteration
            let id = shm_id();

            // Create writer+reader using *real* implementation
            let writer = LogWriter::<u64, N>::new(&id).expect("create writer");
            let reader = LogReader::<u64, N>::new(&id).expect("create reader");

            // A simple model of expected behavior
            let mut model = std::collections::VecDeque::new();
            let mut next_val = 0u64;

            for op in ops {
                match op {
                    0 | 2 => {
                        // attempt to push
                        let push_res = writer.try_push(next_val);
                        if push_res.is_ok() {
                            // ring had space
                            model.push_back(next_val);
                        } else {
                            prop_assert_eq!(push_res.unwrap_err().kind(), io::ErrorKind::WouldBlock);
                        }
                        next_val += 1;
                    }

                    1 => {
                        // attempt to pop
                        let popped = reader.try_pop();

                        let expected = model.pop_front();

                        prop_assert_eq!(popped.is_some(), expected.is_some());
                    }

                    _ => unreachable!(),
                }
            }
        }
    }
}
