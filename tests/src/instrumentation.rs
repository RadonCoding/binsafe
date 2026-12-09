use std::{collections::HashMap, ffi::c_void, ptr};

use crate::{constants::VIRTUAL_VECTORS, NATIVE_REGISTRY, VIRTUAL_REGISTRY, XSTATE_AVX};
use runtime::vm::bytecode::{Flag, VMRegister, VMVector};
use windows::Win32::{
    Foundation::EXCEPTION_SINGLE_STEP,
    System::{
        Diagnostics::Debug::{
            InitializeContext, LocateXStateFeature, CONTEXT, CONTEXT_FLAGS,
            EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS, M128A,
        },
        Threading::{GetCurrentThread, GetCurrentThreadId, TerminateThread},
    },
};

pub(super) unsafe extern "system" fn virtual_handler(info: *mut EXCEPTION_POINTERS) -> i32 {
    let terminate = {
        let mut registry = VIRTUAL_REGISTRY.lock().unwrap();

        if let Some(exception) = registry.get_mut(&GetCurrentThreadId()) {
            *exception = Some((*(*info).ExceptionRecord).ExceptionCode.0 as u32);
            true
        } else {
            false
        }
    };

    if terminate {
        TerminateThread(GetCurrentThread(), 0).unwrap();

        return EXCEPTION_CONTINUE_EXECUTION;
    }

    EXCEPTION_CONTINUE_SEARCH
}

pub(super) unsafe extern "system" fn native_handler(info: *mut EXCEPTION_POINTERS) -> i32 {
    let terminate = {
        let mut registry = NATIVE_REGISTRY.lock().unwrap();

        if let Some((context, base, limit, exception)) = registry.get_mut(&GetCurrentThreadId()) {
            if (*(*info).ExceptionRecord).ExceptionCode == EXCEPTION_SINGLE_STEP {
                let rip = (*(*info).ContextRecord).Rip as usize;

                if rip >= *base && rip < *limit {
                    (*(*info).ContextRecord).EFlags |= Flag::Trap.bit32();
                    return EXCEPTION_CONTINUE_EXECUTION;
                }

                ptr::copy_nonoverlapping((*info).ContextRecord, *context as *mut CONTEXT, 1);

                let source =
                    LocateXStateFeature((*info).ContextRecord, XSTATE_AVX, None) as *const M128A;
                let destination =
                    LocateXStateFeature(*context as *mut CONTEXT, XSTATE_AVX, None) as *mut M128A;

                if !source.is_null() && !destination.is_null() {
                    ptr::copy_nonoverlapping(source, destination, VIRTUAL_VECTORS.len());
                }

                true
            } else {
                *exception = Some((*(*info).ExceptionRecord).ExceptionCode.0 as u32);

                true
            }
        } else {
            false
        }
    };

    if terminate {
        TerminateThread(GetCurrentThread(), 0).unwrap();

        return EXCEPTION_CONTINUE_EXECUTION;
    }

    EXCEPTION_CONTINUE_SEARCH
}

pub(super) fn write_register(context: &mut CONTEXT, register: VMRegister, value: u64) {
    match register {
        VMRegister::Rax => context.Rax = value,
        VMRegister::Rcx => context.Rcx = value,
        VMRegister::Rdx => context.Rdx = value,
        VMRegister::Rbx => context.Rbx = value,
        VMRegister::Rsp => context.Rsp = value,
        VMRegister::Rbp => context.Rbp = value,
        VMRegister::Rsi => context.Rsi = value,
        VMRegister::Rdi => context.Rdi = value,
        VMRegister::R8 => context.R8 = value,
        VMRegister::R9 => context.R9 = value,
        VMRegister::R10 => context.R10 = value,
        VMRegister::R11 => context.R11 = value,
        VMRegister::R12 => context.R12 = value,
        VMRegister::R13 => context.R13 = value,
        VMRegister::R14 => context.R14 = value,
        VMRegister::R15 => context.R15 = value,
        VMRegister::Flags => context.EFlags = value as u32,
        _ => {}
    }
}

pub(super) fn read_register(context: &CONTEXT, register: VMRegister) -> u64 {
    match register {
        VMRegister::Rax => context.Rax,
        VMRegister::Rcx => context.Rcx,
        VMRegister::Rdx => context.Rdx,
        VMRegister::Rbx => context.Rbx,
        VMRegister::Rsp => context.Rsp,
        VMRegister::Rbp => context.Rbp,
        VMRegister::Rsi => context.Rsi,
        VMRegister::Rdi => context.Rdi,
        VMRegister::R8 => context.R8,
        VMRegister::R9 => context.R9,
        VMRegister::R10 => context.R10,
        VMRegister::R11 => context.R11,
        VMRegister::R12 => context.R12,
        VMRegister::R13 => context.R13,
        VMRegister::R14 => context.R14,
        VMRegister::R15 => context.R15,
        VMRegister::Flags => context.EFlags as u64,
        _ => 0,
    }
}

pub(super) unsafe fn write_vectors(context: &mut CONTEXT, vectors: &HashMap<VMVector, [u128; 2]>) {
    let upper = LocateXStateFeature(context, XSTATE_AVX, None) as *mut M128A;

    for (&vector, &value) in vectors {
        let index = VIRTUAL_VECTORS.iter().position(|&v| v == vector).unwrap();

        context.Anonymous.FltSave.XmmRegisters[index] = M128A {
            Low: value[0] as u64,
            High: (value[0] >> 64) as i64,
        };

        *upper.add(index) = M128A {
            Low: value[1] as u64,
            High: (value[1] >> 64) as i64,
        };
    }
}

pub(super) unsafe fn read_vectors(context: &mut CONTEXT) -> HashMap<VMVector, [u128; 2]> {
    let upper = LocateXStateFeature(context, XSTATE_AVX, None) as *const M128A;

    VIRTUAL_VECTORS
        .iter()
        .enumerate()
        .map(|(index, &vector)| {
            let low = context.Anonymous.FltSave.XmmRegisters[index];

            let high = if upper.is_null() {
                M128A::default()
            } else {
                *upper.add(index)
            };

            let value = [
                low.Low as u128 | ((low.High as u64 as u128) << 64),
                high.Low as u128 | ((high.High as u64 as u128) << 64),
            ];

            (vector, value)
        })
        .collect()
}

pub(super) fn initialize_context(flags: CONTEXT_FLAGS) -> (Vec<u8>, *mut CONTEXT) {
    let mut length = 0;

    unsafe {
        let _ = InitializeContext(None, flags, ptr::null_mut(), &mut length);
    }

    let mut buffer = vec![0u8; length as usize];
    let mut context = ptr::null_mut();

    unsafe {
        InitializeContext(
            Some(buffer.as_mut_ptr() as *mut c_void),
            flags,
            &mut context,
            &mut length,
        )
        .unwrap();
    }

    (buffer, context)
}
