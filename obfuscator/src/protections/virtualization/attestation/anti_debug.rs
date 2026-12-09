use crate::engine::Engine;
use crate::protections::virtualization::attestation::*;
use runtime::runtime::ImportDef;
use runtime::vm::bytecode::{VMRegister, VMSegment, VMWidth};
use runtime::vm::encoders::Encode;

const NT_QUERY_INFORMATION_PROCESS_PROLOGUE: [u8; 3] = [0x4C, 0x8B, 0xD1];
const NT_SET_INFORMATION_THREAD_PROLOGUE: [u8; 3] = [0x4C, 0x8B, 0xD1];
const NT_QUERY_INFORMATION_THREAD_PROLOGUE: [u8; 3] = [0x4C, 0x8B, 0xD1];

const NT_CURRENT_PROCESS: i64 = -1;
const NT_CURRENT_THREAD: i64 = -2;

const KUSER_SHARED_DATA: i32 = 0x7FFE0000;
const KD_DEBUGGER_ENABLED_OFFSET: i32 = 0x02D4;

const SYSTEM_KERNEL_DEBUGGER_INFORMATION: u64 = 0x23;
const PROCESS_DEBUG_OBJECT_HANDLE: u64 = 0x1e;
const THREAD_HIDE_FROM_DEBUGGER: u64 = 0x11;

const STATUS_PORT_NOT_SET: u64 = 0xc0000353;
const STATUS_SUCCESS: u64 = 0;

pub(super) fn generate(engine: &mut Engine, expected: &mut u64) -> Vec<Box<dyn Encode>> {
    let mut instructions = Vec::<Box<dyn Encode>>::new();

    instructions.extend(reserve(0x30));

    instructions.extend(set_register(VMRegister::Vp0, 0));

    instructions.extend(query_kd_debugger_enabled(engine, expected));
    instructions.extend(query_process_debug_object_handle(engine, expected));
    instructions.extend(set_hide_from_debugger(engine, expected));
    instructions.extend(query_hide_from_debbuger(engine, expected));

    instructions.extend(release(0x30));

    instructions
}

fn query_kd_debugger_enabled(engine: &mut Engine, expected: &mut u64) -> Vec<Box<dyn Encode>> {
    let mut b = Vec::new();

    b.extend(load_memory(
        VMRegister::None,
        VMRegister::None,
        1,
        KUSER_SHARED_DATA + KD_DEBUGGER_ENABLED_OFFSET,
        VMSegment::None,
        VMWidth::Lower8,
    ));
    b.extend(accumulate_immediate(
        engine,
        VMRegister::Vp0,
        None,
        0,
        &mut *expected,
    ));

    b.extend(import(engine, ImportDef::NtQuerySystemInformation));
    b.extend(accumulate_prologue(
        engine,
        VMRegister::Vp0,
        VMRegister::Rax,
        &NT_QUERY_INFORMATION_PROCESS_PROLOGUE,
        expected,
    ));
    // SystemInformationClass -> RCX
    b.extend(set_register(
        VMRegister::Rcx,
        SYSTEM_KERNEL_DEBUGGER_INFORMATION,
    ));
    // ALLOCATE SystemKernelDebuggerInformation
    b.extend(compute_memory(
        VMRegister::Rsp,
        VMRegister::None,
        1,
        0x20,
        VMSegment::None,
    ));
    // SystemInformation -> RDX
    b.extend(store_register(VMRegister::Rdx));
    // SystemInformationLength -> R8
    b.extend(set_register(VMRegister::R8, 0x2));
    // ReturnLength -> R9
    b.extend(set_register(VMRegister::R9, 0));
    // NtQuerySystemInformation
    b.extend(invoke(engine, Some(VMRegister::Rax)));

    b.extend(accumulate_immediate(
        engine,
        VMRegister::Vp0,
        Some(VMRegister::Rax),
        STATUS_SUCCESS,
        expected,
    ));

    // KernelDebuggerEnabled + KernelDebuggerNotPresent
    b.extend(accumulate_memory(
        engine,
        VMRegister::Vp0,
        VMRegister::Rsp,
        0x20,
        VMWidth::Lower16,
        0x0100,
        expected,
    ));

    b
}

fn query_process_debug_object_handle(
    engine: &mut Engine,
    expected: &mut u64,
) -> Vec<Box<dyn Encode>> {
    let mut b = Vec::new();

    b.extend(import(engine, ImportDef::NtQueryInformationProcess));
    b.extend(accumulate_prologue(
        engine,
        VMRegister::Vp0,
        VMRegister::Rax,
        &NT_QUERY_INFORMATION_PROCESS_PROLOGUE,
        expected,
    ));
    // ProcessHandle -> RCX
    b.extend(set_register(VMRegister::Rcx, NT_CURRENT_PROCESS as u64));
    // ProcessInformationClass -> RDX
    b.extend(set_register(VMRegister::Rdx, PROCESS_DEBUG_OBJECT_HANDLE));
    // ALLOCATE ProcessDebugObjectHandle
    b.extend(compute_memory(
        VMRegister::Rsp,
        VMRegister::None,
        1,
        0x28,
        VMSegment::None,
    ));
    // ProcessInformation -> R8
    b.extend(store_register(VMRegister::R8));
    // ProcessInformationLength -> R9
    b.extend(set_register(VMRegister::R9, 8));
    // ReturnLength -> [RSP + ...]
    b.extend(store_immediate(
        VMRegister::Rsp,
        VMRegister::None,
        1,
        0x20,
        0,
    ));
    // NtQueryInformationProcess
    b.extend(invoke(engine, Some(VMRegister::Rax)));

    b.extend(accumulate_immediate(
        engine,
        VMRegister::Vp0,
        Some(VMRegister::Rax),
        STATUS_PORT_NOT_SET,
        expected,
    ));

    // ProcessDebugObjectHandle
    b.extend(accumulate_memory(
        engine,
        VMRegister::Vp0,
        VMRegister::Rsp,
        0x28,
        VMWidth::Lower64,
        0,
        expected,
    ));

    b
}

fn set_hide_from_debugger(engine: &mut Engine, expected: &mut u64) -> Vec<Box<dyn Encode>> {
    let mut b = Vec::new();

    b.extend(import(engine, ImportDef::NtSetInformationThread));
    b.extend(accumulate_prologue(
        engine,
        VMRegister::Vp0,
        VMRegister::Rax,
        &NT_SET_INFORMATION_THREAD_PROLOGUE,
        expected,
    ));
    // ThreadHandle -> RCX
    b.extend(set_register(VMRegister::Rcx, NT_CURRENT_THREAD as u64));
    // ThreadInformationClass -> RDX
    b.extend(set_register(VMRegister::Rdx, THREAD_HIDE_FROM_DEBUGGER));
    // ThreadInformation -> R8
    b.extend(set_register(VMRegister::R8, 0));
    // ThreadInformationLength -> R9
    b.extend(set_register(VMRegister::R9, 0));
    // NtSetInformationThread
    b.extend(invoke(engine, Some(VMRegister::Rax)));

    b.extend(accumulate_immediate(
        engine,
        VMRegister::Vp0,
        Some(VMRegister::Rax),
        STATUS_SUCCESS,
        expected,
    ));

    b
}

fn query_hide_from_debbuger(engine: &mut Engine, expected: &mut u64) -> Vec<Box<dyn Encode>> {
    let mut b = Vec::new();

    b.extend(import(engine, ImportDef::NtQueryInformationThread));
    b.extend(accumulate_prologue(
        engine,
        VMRegister::Vp0,
        VMRegister::Rax,
        &NT_QUERY_INFORMATION_THREAD_PROLOGUE,
        expected,
    ));

    // ThreadHandle -> RCX
    b.extend(set_register(VMRegister::Rcx, NT_CURRENT_THREAD as u64));
    // ThreadInformationClass -> RDX
    b.extend(set_register(VMRegister::Rdx, THREAD_HIDE_FROM_DEBUGGER));
    // ALLOCATE ThreadHideFromDebugger
    b.extend(compute_memory(
        VMRegister::Rsp,
        VMRegister::None,
        1,
        0x28,
        VMSegment::None,
    ));
    // ThreadInformation -> R8
    b.extend(store_register(VMRegister::R8));
    // ThreadInformationLength -> R9
    b.extend(set_register(VMRegister::R9, 1));
    // ReturnLength -> [RSP + ...]
    b.extend(store_immediate(
        VMRegister::Rsp,
        VMRegister::None,
        1,
        0x20,
        0,
    ));
    // NtQueryInformationThread
    b.extend(invoke(engine, Some(VMRegister::Rax)));

    b.extend(accumulate_immediate(
        engine,
        VMRegister::Vp0,
        Some(VMRegister::Rax),
        STATUS_SUCCESS,
        expected,
    ));

    // ThreadHideFromDebugger
    b.extend(accumulate_byte(
        engine,
        VMRegister::Vp0,
        VMRegister::Rsp,
        0x28,
        1,
        expected,
    ));

    b
}
