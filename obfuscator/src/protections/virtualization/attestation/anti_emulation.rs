use crate::engine::Engine;
use crate::protections::virtualization::attestation::*;
use runtime::vm::bytecode::{Flag, VMRegister};
use runtime::vm::encoders::Encode;

// CPUID.1:ECX[31]
const HYPERVISOR_PRESENT_BIT: u64 = 31;

const HYPERVISOR_VENDOR_LEAF: u32 = 0x4000_0000;

// Shifts out timing variations below CPUID's ~32 cycles
const CPUID_TIMING_SHIFT: u64 = 5;

// RCPSS of 3.0f (0x40400000) its reciprocal needs more than a 12-bit mantissa
const RECIPROCAL_PROBE_INPUT: u32 = 0x4040_0000;

// Low mantissa bits a hardware 12-bit approximation always leaves zero
const RECIPROCAL_MANTISSA_MASK: u64 = 0xFFF;

pub(super) fn generate(engine: &mut Engine, expected: &mut u64) -> Vec<Box<dyn Encode>> {
    let mut b = Vec::<Box<dyn Encode>>::new();

    // Isolate the hypervisor-present bit from CPUID.1:ECX:
    b.extend(cpuid(1, 0));
    b.extend(discard());
    b.extend(immediate(HYPERVISOR_PRESENT_BIT));
    b.extend(shr(None, None));
    b.extend(store_register(VMRegister::R8));
    b.extend(discard());
    b.extend(discard());

    // Combine the hypervisor vendor leaf into a single word:
    b.extend(cpuid(HYPERVISOR_VENDOR_LEAF, 0));
    b.extend(or(None, None));
    b.extend(or(None, None));
    b.extend(or(None, None));

    // Corrupt the fingerprint when the hypervisor hides its vendor leaf:
    b.extend(immediate(1));
    b.extend(sub(None, None));
    b.extend(discard());
    b.extend(flag(engine, Flag::Carry));
    b.extend(and(Some(VMRegister::R8), None));
    b.extend(accumulate_immediate(
        engine,
        VMRegister::Vp0,
        None,
        0,
        expected,
    ));

    // Measure the execution time of a CPUID instruction:
    b.extend(timestamp());
    b.extend(store_register(VMRegister::R8));
    b.extend(cpuid(0, 0));
    b.extend(discard());
    b.extend(discard());
    b.extend(discard());
    b.extend(discard());
    b.extend(timestamp());
    b.extend(sub(None, Some(VMRegister::R8)));

    // Corrupt the fingerprint when CPUID executes too quickly:
    b.extend(immediate(CPUID_TIMING_SHIFT));
    b.extend(shr(None, None));
    b.extend(immediate(1));
    b.extend(sub(None, None));
    b.extend(discard());
    b.extend(flag(engine, Flag::Carry));
    b.extend(accumulate_immediate(
        engine,
        VMRegister::Vp0,
        None,
        0,
        expected,
    ));

    // Corrupt the fingerprint when RCPSS carries more than a hardware 12-bit mantissa:
    b.extend(reciprocal(RECIPROCAL_PROBE_INPUT));
    b.extend(immediate(RECIPROCAL_MANTISSA_MASK));
    b.extend(and(None, None));
    b.extend(accumulate_immediate(
        engine,
        VMRegister::Vp0,
        None,
        0,
        expected,
    ));

    b
}
