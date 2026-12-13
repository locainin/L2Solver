use std::error::Error;

const TEXT_BYTES: [u8; 16] = [
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
];

pub(super) fn minimal_elf() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = vec![0; 0x340];
    let section_names = b"\0.text\0.shstrtab\0.symtab\0.strtab\0";
    let symbol_names = b"\0process_frame\0network_send\0";
    for (offset, data) in [
        (0, b"\x7fELF\x02\x01\x01".as_slice()),
        (0x100, &TEXT_BYTES),
        (0x120, section_names),
        (0x1a0, symbol_names),
        (0x160 + 28, &[0x12]),
        (0x160 + 52, &[0x12]),
    ] {
        put(&mut bytes, offset, data)?;
    }
    for (offset, value) in [
        (16, 2),
        (18, 62),
        (52, 64),
        (54, 56),
        (56, 1),
        (58, 64),
        (60, 5),
        (62, 2),
        (0x160 + 30, 1),
        (0x160 + 54, 0),
    ] {
        put_u16(&mut bytes, offset, value)?;
    }
    for (offset, value) in [(20, 1), (64, 1), (68, 5), (0x160 + 24, 1), (0x160 + 48, 15)] {
        put_u32(&mut bytes, offset, value)?;
    }
    for (offset, value) in [
        (24, 0x0040_0004),
        (32, 64),
        (40, 0x200),
        (72, 0x100),
        (80, 0x0040_0000),
        (88, 0x0040_0000),
        (96, 16),
        (104, 16),
        (112, 0x1000),
        (0x160 + 32, 0x0040_0004),
        (0x160 + 40, 4),
    ] {
        put_u64(&mut bytes, offset, value)?;
    }
    for section in [
        ElfSection(1, 1, 1, 6, 0x0040_0000, 0x100, 16, 0, 0, 16, 0),
        ElfSection(2, 7, 3, 0, 0, 0x120, section_names.len(), 0, 0, 1, 0),
        ElfSection(3, 17, 11, 0, 0, 0x160, 72, 4, 1, 8, 24),
        ElfSection(4, 25, 3, 0, 0, 0x1a0, symbol_names.len(), 0, 0, 1, 0),
    ] {
        write_elf_section(&mut bytes, section)?;
    }
    Ok(bytes)
}

pub(super) fn minimal_pe() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = vec![0; 0x400];
    let section = 0x98 + 224;
    for (offset, data) in [
        (0, b"MZ".as_slice()),
        (0x80, b"PE\0\0"),
        (section, b".text\0\0\0"),
        (0x200, &TEXT_BYTES),
        (0x280, b"sample.dll\0"),
        (0x2c2, b"send_packet\0"),
    ] {
        put(&mut bytes, offset, data)?;
    }
    for (offset, value) in [
        (0x84, 0x014c),
        (0x86, 1),
        (0x94, 224),
        (0x96, 0x0102),
        (0x98, 0x010b),
    ] {
        put_u16(&mut bytes, offset, value)?;
    }
    for (offset, value) in [
        (0x3c, 0x80),
        (0x98 + 16, 0x1000),
        (0x98 + 28, 0x0040_0000),
        (0x98 + 32, 0x1000),
        (0x98 + 36, 0x200),
        (0x98 + 56, 0x2000),
        (0x98 + 60, 0x200),
        (0x98 + 92, 16),
        (0x98 + 104, 0x1040),
        (0x98 + 108, 40),
        (section + 8, 0x200),
        (section + 12, 0x1000),
        (section + 16, 0x200),
        (section + 20, 0x200),
        (section + 36, 0x6000_0020),
        (0x240, 0x10b0),
        (0x24c, 0x1080),
        (0x250, 0x10a0),
        (0x2a0, 0x10c0),
        (0x2b0, 0x10c0),
    ] {
        put_u32(&mut bytes, offset, value)?;
    }
    Ok(bytes)
}

pub(super) fn put_u16(bytes: &mut [u8], offset: usize, value: u16) -> Result<(), Box<dyn Error>> {
    put(bytes, offset, &value.to_le_bytes())
}

pub(super) fn put_u32(bytes: &mut [u8], offset: usize, value: u32) -> Result<(), Box<dyn Error>> {
    put(bytes, offset, &value.to_le_bytes())
}

pub(super) fn put_u64(bytes: &mut [u8], offset: usize, value: u64) -> Result<(), Box<dyn Error>> {
    put(bytes, offset, &value.to_le_bytes())
}

fn put(bytes: &mut [u8], offset: usize, value: &[u8]) -> Result<(), Box<dyn Error>> {
    let end = offset
        .checked_add(value.len())
        .ok_or("fixture byte range overflow")?;
    bytes
        .get_mut(offset..end)
        .ok_or("fixture byte range outside buffer")?
        .copy_from_slice(value);
    Ok(())
}

#[derive(Clone, Copy)]
struct ElfSection(
    usize,
    u32,
    u32,
    u64,
    u64,
    usize,
    usize,
    u32,
    u32,
    u64,
    usize,
);

fn write_elf_section(bytes: &mut [u8], section: ElfSection) -> Result<(), Box<dyn Error>> {
    let base = section
        .0
        .checked_mul(64)
        .and_then(|offset| 0x200_usize.checked_add(offset))
        .ok_or("fixture section offset overflow")?;
    for (rel, val) in [
        (0, section.1),
        (4, section.2),
        (40, section.7),
        (44, section.8),
    ] {
        put_u32(bytes, base + rel, val)?;
    }
    for (rel, val) in [
        (8, section.3),
        (16, section.4),
        (24, u64::try_from(section.5)?),
        (32, u64::try_from(section.6)?),
        (48, section.9),
        (56, u64::try_from(section.10)?),
    ] {
        put_u64(bytes, base + rel, val)?;
    }
    Ok(())
}
