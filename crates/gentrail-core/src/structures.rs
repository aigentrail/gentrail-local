//! Fixed-footprint, zero-dependency core data structures:
//! - `RingBuffer<T>`: bounded sliding window (O(1) push with oldest eviction)
//! - `BitSet64`: zero-allocation 64-bit presence/flag bitmap
//! - `SlotMap<T>`: generational handle-indexed arena (O(1) insert/get/remove)

use std::collections::VecDeque;

/// Fixed-capacity ring buffer that overwrites the oldest item once full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingBuffer<T> {
    buf: VecDeque<T>,
    capacity: usize,
}

impl<T> RingBuffer<T> {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    pub fn push(&mut self, value: T) {
        if self.capacity == 0 {
            return;
        }
        if self.buf.len() == self.capacity {
            let _ = self.buf.pop_front();
        }
        self.buf.push_back(value);
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, T> {
        self.buf.iter()
    }

    pub fn into_vec(self) -> Vec<T> {
        self.buf.into_iter().collect()
    }
}

/// Zero-allocation 64-bit bitmap for compact enum/flag sets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BitSet64(u64);

impl BitSet64 {
    pub const EMPTY: Self = Self(0);

    #[inline]
    pub fn set(&mut self, bit: usize) {
        debug_assert!(bit < 64);
        if bit < 64 {
            self.0 |= 1_u64 << bit;
        }
    }

    #[inline]
    pub fn clear(&mut self, bit: usize) {
        debug_assert!(bit < 64);
        if bit < 64 {
            self.0 &= !(1_u64 << bit);
        }
    }

    #[inline]
    pub fn contains(self, bit: usize) -> bool {
        bit < 64 && (self.0 & (1_u64 << bit)) != 0
    }

    #[inline]
    pub fn count(self) -> u32 {
        self.0.count_ones()
    }

    #[inline]
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    #[inline]
    pub fn bits(self) -> u64 {
        self.0
    }
}

/// Generational handle into a `SlotMap<T>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlotKey {
    index: u32,
    generation: u32,
}

#[derive(Clone, Debug)]
struct Slot<T> {
    generation: u32,
    value: Option<T>,
}

/// Generational handle-indexed arena: O(1) insert, lookup, and removal with
/// stale-handle protection.
#[derive(Clone, Debug)]
pub struct SlotMap<T> {
    slots: Vec<Slot<T>>,
    free: Vec<u32>,
    len: usize,
}

impl<T> Default for SlotMap<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> SlotMap<T> {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            free: Vec::new(),
            len: 0,
        }
    }

    pub fn insert(&mut self, value: T) -> SlotKey {
        self.len += 1;
        if let Some(index) = self.free.pop() {
            let slot = &mut self.slots[index as usize];
            slot.value = Some(value);
            return SlotKey {
                index,
                generation: slot.generation,
            };
        }
        let index = self.slots.len() as u32;
        self.slots.push(Slot {
            generation: 1,
            value: Some(value),
        });
        SlotKey {
            index,
            generation: 1,
        }
    }

    pub fn get(&self, key: SlotKey) -> Option<&T> {
        let slot = self.slots.get(key.index as usize)?;
        (slot.generation == key.generation)
            .then_some(slot.value.as_ref())
            .flatten()
    }

    pub fn remove(&mut self, key: SlotKey) -> Option<T> {
        let slot = self.slots.get_mut(key.index as usize)?;
        if slot.generation != key.generation {
            return None;
        }
        let value = slot.value.take()?;
        slot.generation = slot.generation.wrapping_add(1).max(1);
        self.free.push(key.index);
        self.len -= 1;
        Some(value)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.slots.iter().filter_map(|s| s.value.as_ref())
    }
}
