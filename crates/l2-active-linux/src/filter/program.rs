//! Forward-only classic BPF instruction assembler and label patcher

use std::io;

use rscap::filter::BpfInstruction;

// Classic BPF instructions load network-order values from the Ethernet frame
pub(super) const LOAD_WORD: u16 = 0x20;
pub(super) const LOAD_HALF: u16 = 0x28;
pub(super) const LOAD_BYTE: u16 = 0x30;
pub(super) const LOAD_HALF_INDEXED: u16 = 0x48;
pub(super) const LOAD_WORD_INDEXED: u16 = 0x40;
pub(super) const LOAD_BYTE_INDEXED: u16 = 0x50;
pub(super) const LOAD_HEADER_LENGTH: u16 = 0xb1;
pub(super) const SUBTRACT_INDEX: u16 = 0x1c;
pub(super) const AND: u16 = 0x54;
pub(super) const EQUAL: u16 = 0x15;
pub(super) const GREATER: u16 = 0x25;
pub(super) const GREATER_EQUAL: u16 = 0x35;
pub(super) const GREATER_EQUAL_INDEX: u16 = 0x3d;
pub(super) const ANY_BITS: u16 = 0x45;
pub(super) const JUMP: u16 = 0x05;
pub(super) const RETURN: u16 = 0x06;
pub(super) const MAX_INSTRUCTIONS: usize = 128;
// Linux exposes a stripped VLAN tag through this classic BPF metadata offset
pub(super) const VLAN_TAG_PRESENT: u32 = 0xffff_f030;
// Kernel packet direction is independent of spoofable Ethernet source bytes
pub(super) const PACKET_TYPE: u32 = 0xffff_f004;
pub(super) const PACKET_OUTGOING: u32 = 4;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Label {
    Reject,
    BroadcastDestination,
    LocalDestination,
    DiscoveryLldp,
    DiscoveryCdp,
    LldpSecondGroup,
    LldpThirdGroup,
    EapGroup,
    EapLocal,
    EapLocalSuffix,
    EapAlternate,
    EapType,
    RaAllNodes,
    RaLocal,
    RaBody,
    CanaryTagged,
    CanarySingleTag,
    CanaryDoubleTag,
    CanaryDestination,
    DhcpLocalSuffix,
    DhcpVirtualClients,
    VxlanDestinationIp,
    EapolKeyDestinationSuffix,
    EapolKeyEnvelope,
    Accept,
}

#[derive(Clone, Copy)]
enum JumpField {
    True,
    False,
    Unconditional,
}

const LABEL_COUNT: usize = 25;

#[derive(Clone, Copy)]
struct Patch {
    instruction: usize,
    field: JumpField,
    label: Label,
}

// A small forward-only assembler keeps each fixed rule readable and verifiable
pub(super) struct Program {
    code: Vec<BpfInstruction>,
    labels: [Option<usize>; LABEL_COUNT],
    patches: [Option<Patch>; MAX_INSTRUCTIONS],
    patch_count: usize,
    patch_overflow: bool,
}

impl Program {
    pub(super) fn new() -> io::Result<Self> {
        let mut code = Vec::new();
        code.try_reserve_exact(MAX_INSTRUCTIONS)
            .map_err(io::Error::other)?;
        Ok(Self {
            code,
            labels: [None; LABEL_COUNT],
            patches: [None; MAX_INSTRUCTIONS],
            patch_count: 0,
            patch_overflow: false,
        })
    }

    pub(super) fn emit(&mut self, code: u16, value: u32) {
        self.code.push(BpfInstruction {
            code,
            jt: 0,
            jf: 0,
            k: value,
        });
    }

    pub(super) fn mark(&mut self, label: Label) {
        if let Some(slot) = self.labels.get_mut(label as usize) {
            *slot = Some(self.code.len());
        }
    }

    fn push_patch(&mut self, patch: Patch) {
        if let Some(slot) = self.patches.get_mut(self.patch_count) {
            *slot = Some(patch);
            self.patch_count += 1;
        } else {
            self.patch_overflow = true;
        }
    }

    pub(super) fn branch(&mut self, code: u16, value: u32, yes: Option<Label>, no: Option<Label>) {
        let index = self.code.len();
        self.emit(code, value);
        if let Some(label) = yes {
            self.push_patch(Patch {
                instruction: index,
                field: JumpField::True,
                label,
            });
        }
        if let Some(label) = no {
            self.push_patch(Patch {
                instruction: index,
                field: JumpField::False,
                label,
            });
        }
    }

    pub(super) fn require(&mut self, code: u16, value: u32) {
        self.branch(code, value, None, Some(Label::Reject));
    }

    pub(super) fn load_eq(&mut self, load: u16, offset: u32, value: u32) {
        self.emit(load, offset);
        self.require(EQUAL, value);
    }

    pub(super) fn jump(&mut self, label: Label) {
        let index = self.code.len();
        self.emit(JUMP, 0);
        self.push_patch(Patch {
            instruction: index,
            field: JumpField::Unconditional,
            label,
        });
    }

    pub(super) fn accept(&mut self) {
        self.emit(RETURN, u32::MAX);
    }

    pub(super) fn finish(mut self) -> io::Result<Vec<BpfInstruction>> {
        self.mark(Label::Reject);
        self.emit(RETURN, 0);
        if self.patch_overflow || self.code.len() > MAX_INSTRUCTIONS {
            return Err(io::Error::other(
                "packet filter exceeds maximum instruction budget",
            ));
        }
        for patch in self
            .patches
            .iter()
            .take(self.patch_count)
            .filter_map(|slot| *slot)
        {
            let target = self
                .labels
                .get(patch.label as usize)
                .copied()
                .flatten()
                .ok_or_else(|| io::Error::other("missing packet-filter label"))?;
            let offset = target
                .checked_sub(patch.instruction + 1)
                .ok_or_else(|| io::Error::other("packet-filter branch is not forward"))?;
            let instruction = self
                .code
                .get_mut(patch.instruction)
                .ok_or_else(|| io::Error::other("invalid packet-filter branch"))?;
            match patch.field {
                JumpField::True => {
                    instruction.jt = u8::try_from(offset).map_err(io::Error::other)?;
                }
                JumpField::False => {
                    instruction.jf = u8::try_from(offset).map_err(io::Error::other)?;
                }
                JumpField::Unconditional => {
                    instruction.k = u32::try_from(offset).map_err(io::Error::other)?;
                }
            }
        }
        Ok(self.code)
    }
}
