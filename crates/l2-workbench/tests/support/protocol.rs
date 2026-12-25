//! Shared protocol & derivation test builders

use l2_workbench::{
    derivation::{CounterByteOrder, CounterWidth, OperandRef, Operation, SeedCounterOrder},
    protocol::{
        ByteField, ByteOrder, Direction, FramingKind, IntegerField, LengthMeaning, MessageContext,
        RecordCount, RecordLengthMeaning, RecordSchema,
    },
};

pub const fn lp(
    offset: usize,
    width: usize,
    byte_order: ByteOrder,
    meaning: LengthMeaning,
) -> FramingKind {
    FramingKind::LengthPrefix {
        offset,
        width,
        byte_order,
        meaning,
    }
}

pub fn message_context(
    source: &str,
    scope: &str,
    session: u64,
    direction: Direction,
) -> MessageContext {
    MessageContext {
        source: source.to_owned(),
        scope: scope.to_owned(),
        session,
        direction,
    }
}

pub const fn int_field(offset: usize, width: usize, byte_order: ByteOrder) -> IntegerField {
    IntegerField {
        offset,
        width,
        byte_order,
    }
}

pub const fn counted_schema(id_w: usize, seq_w: usize, len_w: usize) -> RecordSchema {
    let seq_o = id_w;
    let len_o = id_w + seq_w;
    RecordSchema {
        records_offset: 1,
        count: RecordCount::Field {
            field: int_field(0, 1, ByteOrder::BigEndian),
        },
        identifier: ByteField {
            offset: 0,
            width: id_w,
        },
        sequence: int_field(seq_o, seq_w, ByteOrder::BigEndian),
        length: int_field(len_o, len_w, ByteOrder::BigEndian),
        data_offset: len_o + len_w,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: None,
    }
}

pub const fn sha256_counter_xor(seed: OperandRef, counter_width: CounterWidth) -> Operation {
    Operation::Sha256CounterXor {
        seed,
        initial_counter: 0,
        counter_width,
        counter_byte_order: CounterByteOrder::BigEndian,
        seed_order: SeedCounterOrder::SeedThenCounter,
    }
}
