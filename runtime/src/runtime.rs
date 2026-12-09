use std::collections::{HashMap, HashSet};

use iced_x86::{
    code_asm::{ptr, r10, r11, rcx, AsmRegister64, CodeAssembler, CodeLabel},
    BlockEncoderOptions,
};
use rand::{seq::SliceRandom, Rng};

use crate::{
    functions,
    mapper::{mapped, Mappable, Mapper},
    vm::{
        self,
        bytecode::{VMCode, VMRegister, VMVector},
        handlers::semantic,
    },
};

mapped! {
    FnDef {
        /* VM */
        VmContextCreate,
        VmContextDelete,
        VmGInit,
        VmTInit,
        VmEntry,
        VmExit,
        VmCrypt,
        VmDispatch,
        VmInvoke,
        VmLookup,
        VmCleanup,
        VmService,
        VmRegistersCapture,
        VmRegistersCaptureVolatile,
        VmRegistersCaptureNonvolatile,
        VmRegistersRestore,
        VmRegistersCopy,
        VmVectorsAvx,
        VmVectorsCapture,
        VmVectorsRestore,
        VmVectorsCopy,
        /* VM HANDLERS */
        VmHandlerBranch,
        VmHandlersBack,
        VmHandlerLoadImmediate,
        VmHandlerLoadRegister,
        VmHandlerLoadMemory,
        VmHandlerLoadAddress,
        VmHandlerStoreRegister,
        VmHandlerStoreMemory,
        VmHandlerLoadVector,
        VmHandlerLoadVectorImmediate,
        VmHandlerStoreMerge,
        VmHandlerStoreExtend,
        VmHandlerAdd,
        VmHandlerSub,
        VmHandlerAdc,
        VmHandlerSbb,
        VmHandlerAnd,
        VmHandlerOr,
        VmHandlerXor,
        VmHandlerRol,
        VmHandlerRor,
        VmHandlerShl,
        VmHandlerShr,
        VmHandlerSar,
        VmHandlerMul,
        VmHandlerDiv,
        VmHandlerTrailingZeros,
        VmHandlerBitScanReverse,
        VmHandlerByteSwap,
        VmHandlerBitTest,
        VmHandlerBitTestSet,
        VmHandlerBitTestReset,
        VmHandlerBitTestComplement,
        VmHandlerExchange,
        VmHandlerExchangeAdd,
        VmHandlerCompareExchange,
        VmHandlerPush,
        VmHandlerPop,
        VmHandlerDiscard,
        VmHandlerPackedByteMask,
        VmHandlerPackedByteEqual,
        VmHandlerShuffle,
        VmHandlerUnpack,
        VmHandlerPack,
        VmHandlerInsert,
        VmHandlerVectorAnd,
        VmHandlerVectorAndNot,
        VmHandlerVectorOr,
        VmHandlerVectorXor,
        VmHandlerVectorAdd,
        VmHandlerVectorSub,
        VmHandlerVectorMul,
        VmHandlerVectorDiv,
        VmHandlerTimestamp,
        VmHandlerCpuid,
        VmHandlerReciprocal,
        VmHandlerCompound,
        /* VM VEH */
        VmVehInitialize,
        VmVehHandler,
        VmLoader,
        /* CORE */
        Hash,
        Resolve,
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        Strlen,
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        Print,
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        Format,
    }
}

mapped! {
    DataDef {
        VehStart,
        VmGlobalRegisters,
        VmGlobalVectors,
        VmRegistersTlsIndex,
        VmKeyTlsIndex,
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        VmDebugTlsIndex,
        VmCleanupFlsIndex,
        VmTable,
        VmCodeStart,
        VmCodeEnd,
        VmAttestationAttest,
        VmAttestationDerive,
        VmAttestationService,
        VmServiceBox,
        VmLoaderProgram,
        VmLoaderHeader,
        VmLoaderSections,
        VmLoaderNames,
        VmLoaderTls,
        VmLoaderRelocations,
        VmTrampolines,
        VehEnd,
        ImportAddresses,
        ImportNames,
        Functions
    }
}

mapped! {
    BoolDef {
        IsLocked,
        HasAvx,
        HasVeh,
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        IsDebugged
    }
}

mapped! {
    StringDef {
        User32,
        Tampered
    }
}

mapped! {
    HashDef {
        Ntdll,
        Kernel32,
        KernelBase,
        User32,
        LoadLibraryA,
        RtlAddVectoredExceptionHandler,
        TlsAlloc,
        RtlFlsAlloc,
        RtlFlsSetValue,
        GetProcessHeap,
        RtlAllocateHeap,
        RtlFreeHeap,
        NtQuerySystemInformation,
        NtQueryInformationProcess,
        NtSetInformationThread,
        NtQueryInformationThread,
        NtGetContextThread,
        CreateThread,
        NtDelayExecution,
        MessageBoxA,
        NtTerminateProcess,
        VirtualAlloc,
        VirtualProtect,
        GetProcAddress,
        RtlAddFunctionTable,
        RtlDecompressBuffer,
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        AllocConsole,
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        NtWriteFile,
    }
}

mapped! {
    ImportDef {
        LoadLibraryA,
        RtlAddVectoredExceptionHandler,
        TlsAlloc,
        RtlFlsAlloc,
        RtlFlsSetValue,
        GetProcessHeap,
        RtlAllocateHeap,
        RtlFreeHeap,
        NtQuerySystemInformation,
        NtQueryInformationProcess,
        NtSetInformationThread,
        NtQueryInformationThread,
        NtGetContextThread,
        CreateThread,
        NtDelayExecution,
        MessageBoxA,
        NtTerminateProcess,
        VirtualAlloc,
        VirtualProtect,
        GetProcAddress,
        RtlAddFunctionTable,
        RtlDecompressBuffer,
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        AllocConsole,
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        NtWriteFile,
    }
}

impl ImportDef {
    pub(super) fn get(&self) -> (HashDef, HashDef) {
        match self {
            ImportDef::LoadLibraryA { .. } => (HashDef::KernelBase, HashDef::LoadLibraryA),
            ImportDef::RtlAddVectoredExceptionHandler { .. } => {
                (HashDef::Ntdll, HashDef::RtlAddVectoredExceptionHandler)
            }
            ImportDef::TlsAlloc { .. } => (HashDef::Kernel32, HashDef::TlsAlloc),
            ImportDef::RtlFlsAlloc { .. } => (HashDef::Ntdll, HashDef::RtlFlsAlloc),
            ImportDef::RtlFlsSetValue { .. } => (HashDef::Ntdll, HashDef::RtlFlsSetValue),
            ImportDef::GetProcessHeap { .. } => (HashDef::Kernel32, HashDef::GetProcessHeap),
            ImportDef::RtlAllocateHeap { .. } => (HashDef::Ntdll, HashDef::RtlAllocateHeap),
            ImportDef::RtlFreeHeap { .. } => (HashDef::Ntdll, HashDef::RtlFreeHeap),
            ImportDef::NtQuerySystemInformation { .. } => {
                (HashDef::Ntdll, HashDef::NtQuerySystemInformation)
            }
            ImportDef::NtQueryInformationProcess { .. } => {
                (HashDef::Ntdll, HashDef::NtQueryInformationProcess)
            }
            ImportDef::NtSetInformationThread { .. } => {
                (HashDef::Ntdll, HashDef::NtSetInformationThread)
            }
            ImportDef::NtQueryInformationThread { .. } => {
                (HashDef::Ntdll, HashDef::NtQueryInformationThread)
            }
            ImportDef::NtGetContextThread { .. } => (HashDef::Ntdll, HashDef::NtGetContextThread),
            ImportDef::CreateThread { .. } => (HashDef::Kernel32, HashDef::CreateThread),
            ImportDef::NtDelayExecution { .. } => (HashDef::Ntdll, HashDef::NtDelayExecution),
            ImportDef::MessageBoxA { .. } => (HashDef::User32, HashDef::MessageBoxA),
            ImportDef::NtTerminateProcess { .. } => (HashDef::Ntdll, HashDef::NtTerminateProcess),
            ImportDef::VirtualAlloc { .. } => (HashDef::KernelBase, HashDef::VirtualAlloc),
            ImportDef::VirtualProtect { .. } => (HashDef::KernelBase, HashDef::VirtualProtect),
            ImportDef::GetProcAddress { .. } => (HashDef::KernelBase, HashDef::GetProcAddress),
            ImportDef::RtlAddFunctionTable { .. } => (HashDef::Ntdll, HashDef::RtlAddFunctionTable),
            ImportDef::RtlDecompressBuffer { .. } => (HashDef::Ntdll, HashDef::RtlDecompressBuffer),
            #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
            ImportDef::AllocConsole { .. } => (HashDef::KernelBase, HashDef::AllocConsole),
            #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
            ImportDef::NtWriteFile { .. } => (HashDef::Ntdll, HashDef::NtWriteFile),
        }
    }
}

#[derive(Clone, Copy)]
enum EmissionTask {
    Function(FnDef, fn(&mut Runtime)),
    Data(DataDef),
    Bool(BoolDef),
    String(StringDef),
    Hash(HashDef),
    DispatchTable(usize),
    DispatchStub(usize, usize),
    Compound(usize),
}

type Handler = Box<dyn FnOnce(&mut Runtime)>;

struct DispatchCase {
    label: CodeLabel,
    epilogue: CodeLabel,
    handler: Handler,
}

struct Dispatch {
    table: CodeLabel,
    stubs: Vec<(usize, CodeLabel, CodeLabel)>,
    source: usize,
}

impl Dispatch {
    fn slots(&self) -> usize {
        self.stubs
            .iter()
            .map(|(i, _, _)| *i)
            .max()
            .map(|m| m + 1)
            .unwrap_or(0)
    }
}

pub struct Keys {
    pub initializer: u64,
    pub multiplier: u64,
    pub addend: u64,
    pub secret: u64,
    pub opaque: u64,
}

impl Default for Keys {
    fn default() -> Self {
        let mut rng = rand::thread_rng();

        Self {
            initializer: rng.gen::<u64>(),
            multiplier: rng.gen::<u64>() | 1,
            addend: rng.gen::<u64>(),
            secret: rng.gen::<u64>(),
            opaque: rng.gen::<u64>(),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Hash {
    pub initializer: u64,
    pub multiplier: u64,
    pub finalizers: [u64; 2],
}

impl Default for Hash {
    fn default() -> Self {
        let mut rng = rand::thread_rng();

        Self {
            initializer: rng.gen(),
            multiplier: rng.gen::<u64>() | 1,
            finalizers: [rng.gen::<u64>() | 1, rng.gen::<u64>() | 1],
        }
    }
}

pub struct Runtime {
    pub asm: CodeAssembler,

    pub keys: Keys,
    pub hash: Hash,

    pub function_labels: HashMap<FnDef, CodeLabel>,
    pub data_labels: HashMap<DataDef, CodeLabel>,
    pub bool_labels: HashMap<BoolDef, CodeLabel>,
    pub string_labels: HashMap<StringDef, CodeLabel>,
    pub hash_labels: HashMap<HashDef, CodeLabel>,

    data: HashMap<DataDef, Vec<u8>>,
    bools: HashMap<BoolDef, bool>,
    strings: HashMap<StringDef, Vec<u8>>,
    hashes: HashMap<HashDef, Vec<u8>>,

    imports: HashMap<ImportDef, usize>,

    dispatches: Vec<Dispatch>,

    cases: Vec<DispatchCase>,

    functions: HashMap<FnDef, (usize, usize)>,

    addresses: HashMap<CodeLabel, u64>,
    sizes: HashMap<CodeLabel, u64>,

    pub compounds: Vec<Vec<VMCode>>,
    pub compound_labels: Vec<CodeLabel>,
    compound_ranges: Vec<Option<(usize, usize)>>,

    pub handlers: HashSet<VMCode>,

    pub mapper: Mapper,

    compiled: bool,
}

impl Runtime {
    pub fn new(bitness: u32) -> Self {
        let mut asm = CodeAssembler::new(bitness).unwrap();

        let mut function_labels = HashMap::new();

        for def in FnDef::VARIANTS {
            function_labels.insert(*def, asm.create_label());
        }

        let mut data_labels = HashMap::new();

        for def in DataDef::VARIANTS {
            data_labels.insert(*def, asm.create_label());
        }

        let mut bool_labels = HashMap::new();

        for def in BoolDef::VARIANTS {
            bool_labels.insert(*def, asm.create_label());
        }

        let mut string_labels = HashMap::new();

        for def in StringDef::VARIANTS {
            string_labels.insert(*def, asm.create_label());
        }

        let mut hash_labels = HashMap::new();

        for def in HashDef::VARIANTS {
            hash_labels.insert(*def, asm.create_label());
        }

        let mut imports = HashMap::new();

        for (i, def) in ImportDef::VARIANTS.iter().enumerate() {
            imports.insert(*def, i);
        }

        Self {
            asm,

            keys: Keys::default(),
            hash: Hash::default(),

            function_labels,
            data_labels,
            bool_labels,
            string_labels,
            hash_labels,

            data: HashMap::new(),
            bools: HashMap::new(),
            strings: HashMap::new(),
            hashes: HashMap::new(),

            imports,

            dispatches: Vec::new(),

            cases: Vec::new(),

            functions: HashMap::new(),

            addresses: HashMap::new(),
            sizes: HashMap::new(),

            compounds: Vec::new(),
            compound_labels: Vec::new(),
            compound_ranges: Vec::new(),

            handlers: HashSet::new(),

            mapper: Mapper::new(),

            compiled: false,
        }
    }

    pub(super) fn handle(&mut self, code: VMCode) {
        self.handlers.insert(code);
    }

    pub(super) fn compound(&mut self, operations: Vec<VMCode>) -> usize {
        if let Some(index) = self
            .compounds
            .iter()
            .position(|existing| *existing == operations)
        {
            return index;
        }

        let index = self.compounds.len();

        self.compounds.push(operations);

        index
    }

    pub(super) fn compiled(&self) -> bool {
        self.compiled
    }

    pub(super) fn variant(&mut self, operations: Vec<VMCode>) -> usize {
        if self.compiled {
            panic!("compound registration after compilation");
        }

        let index = self.compounds.len();

        self.compounds.push(operations);

        index
    }

    fn set_function_label(&mut self, def: FnDef) {
        let label = self.function_labels.get_mut(&def).unwrap();
        self.asm.set_label(label).unwrap();
    }

    fn set_data_label(&mut self, def: DataDef) {
        let label = self.data_labels.get_mut(&def).unwrap();
        self.asm.set_label(label).unwrap();
    }

    fn set_bool_label(&mut self, def: BoolDef) {
        let label = self.bool_labels.get_mut(&def).unwrap();
        self.asm.set_label(label).unwrap();
    }

    fn set_hash_label(&mut self, def: HashDef) {
        let label = self.hash_labels.get_mut(&def).unwrap();
        self.asm.set_label(label).unwrap();
    }

    fn set_string_label(&mut self, def: StringDef) {
        let label = self.string_labels.get_mut(&def).unwrap();
        self.asm.set_label(label).unwrap();
    }

    pub fn lookup(&self, label: CodeLabel) -> u64 {
        self.addresses.get(&label).copied().unwrap_or(0)
    }

    pub fn size(&self, label: CodeLabel) -> u64 {
        self.sizes.get(&label).copied().unwrap_or(0)
    }

    pub fn hash_value(&self, def: HashDef) -> Option<u64> {
        self.hashes
            .get(&def)
            .map(|bytes| u64::from_le_bytes(bytes[..8].try_into().unwrap()))
    }

    pub fn string_bytes(&self, def: StringDef) -> Option<&[u8]> {
        self.strings.get(&def).map(|bytes| bytes.as_slice())
    }

    pub fn bool_value(&self, def: BoolDef) -> Option<bool> {
        self.bools.get(&def).copied()
    }

    fn hash(&self, value: &str) -> u64 {
        let mut hash = self.hash.initializer;

        for byte in value.bytes().map(|b| b.to_ascii_lowercase()) {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(self.hash.multiplier);
        }

        hash ^= hash >> 0x21;
        hash = hash.wrapping_mul(self.hash.finalizers[0]);

        hash ^= hash >> 0x21;
        hash = hash.wrapping_mul(self.hash.finalizers[1]);

        hash ^= hash >> 0x21;

        hash
    }

    fn define_data_byte(&mut self, def: DataDef, data: u8) {
        self.define_data_bytes(def, &[data]);
    }

    pub fn define_data_bytes(&mut self, def: DataDef, data: &[u8]) {
        self.sizes
            .entry(self.data_labels[&def])
            .or_insert(data.len() as u64);
        self.data.entry(def).or_insert_with(|| data.to_vec());
    }

    pub fn define_data_dword(&mut self, def: DataDef, data: u32) {
        self.define_data_bytes(def, &data.to_le_bytes());
    }

    pub fn define_data_qword(&mut self, def: DataDef, data: u64) {
        self.define_data_bytes(def, &data.to_le_bytes());
    }

    pub fn define_bool(&mut self, def: BoolDef, value: bool) {
        self.bools.entry(def).or_insert(value);
    }

    fn define_string(&mut self, def: StringDef, string: &str) {
        self.strings.entry(def).or_insert_with(|| {
            let mut bytes = string.as_bytes().to_vec();
            bytes.push(0);
            bytes
        });
    }

    fn define_hash(&mut self, def: HashDef, string: &str) {
        let hash = self.hash(string);
        self.hashes
            .entry(def)
            .or_insert(hash.to_le_bytes().to_vec());
    }

    pub(super) fn resolve(&mut self, def: ImportDef) {
        // mov rcx, ...
        self.asm.mov(rcx, self.mapper.index(def) as u64).unwrap();
        // call ...
        self.asm
            .call(self.function_labels[&FnDef::Resolve])
            .unwrap();
    }

    pub(super) fn switch<I: Into<usize>>(
        &mut self,
        key: AsmRegister64,
        epilogue: CodeLabel,
        handlers: Vec<(Vec<I>, Handler)>,
    ) {
        let mut cases = Vec::new();

        for (indices, handler) in handlers {
            let label = self.asm.create_label();

            for index in indices {
                cases.push((index.into(), label));
            }

            self.cases.push(DispatchCase {
                label,
                epilogue,
                handler,
            });
        }

        self.dispatch(key, cases);
    }

    pub(super) fn jumps<I: Into<usize>>(&mut self, key: AsmRegister64, cases: Vec<(I, CodeLabel)>) {
        self.dispatch(
            key,
            cases
                .into_iter()
                .map(|(index, label)| (index.into(), label))
                .collect(),
        );
    }

    pub(super) fn calls<I: Into<usize>>(&mut self, key: AsmRegister64, cases: Vec<(I, CodeLabel)>) {
        let mut fallback = self.asm.create_label();

        self.asm.lea(r10, ptr(fallback)).unwrap();
        self.asm.push(r10).unwrap();

        self.dispatch(
            key,
            cases
                .into_iter()
                .map(|(index, label)| (index.into(), label))
                .collect(),
        );

        self.asm.set_label(&mut fallback).unwrap();
        self.asm.zero_bytes().unwrap();
    }

    fn dispatch(&mut self, key: AsmRegister64, cases: Vec<(usize, CodeLabel)>) {
        let source = self.asm.instructions().len();

        let table = self.asm.create_label();

        let mut stubs = Vec::new();

        // mov r10, ...
        self.asm.mov(r10, key).unwrap();
        // lea r11, [...]
        self.asm.lea(r11, ptr(table)).unwrap();
        // mov r10, [r11 + r10*8]
        self.asm.mov(r10, ptr(r11 + r10 * 8)).unwrap();
        // add r10, r11
        self.asm.add(r10, r11).unwrap();
        // jmp r10
        self.asm.jmp(r10).unwrap();

        for (index, target) in cases {
            let stub = self.asm.create_label();
            stubs.push((index, stub, target));
        }

        self.dispatches.push(Dispatch {
            table,
            stubs,
            source,
        });
    }

    fn emit(&mut self, tasks: &[EmissionTask]) {
        for &task in tasks {
            match task {
                EmissionTask::Function(def, builder) => {
                    let start = self.asm.instructions().len();
                    self.set_function_label(def);
                    builder(self);
                    let end = self.asm.instructions().len();
                    self.functions.insert(def, (start, end));
                }
                EmissionTask::Data(def) => {
                    self.set_data_label(def);

                    if self.data[&def].is_empty() {
                        self.asm.zero_bytes().unwrap();
                    } else {
                        self.asm.db(&self.data[&def]).unwrap();
                    }
                }
                EmissionTask::Bool(def) => {
                    self.set_bool_label(def);
                    self.asm.db(&[self.bools[&def] as u8]).unwrap();
                }
                EmissionTask::String(def) => {
                    self.set_string_label(def);
                    self.asm.db(&self.strings[&def]).unwrap();
                }
                EmissionTask::Hash(def) => {
                    self.set_hash_label(def);
                    self.asm.db(&self.hashes[&def]).unwrap();
                }
                EmissionTask::DispatchTable(index) => {
                    let dispatch = &mut self.dispatches[index];

                    self.asm.set_label(&mut dispatch.table).unwrap();

                    self.asm.zero_bytes().unwrap();

                    for _ in 0..dispatch.slots() {
                        self.asm.dq(&[0u64]).unwrap();
                    }
                }
                EmissionTask::Compound(index) => {
                    let members = self.compounds[index].clone();
                    let mut label = self.compound_labels[index];
                    self.asm.set_label(&mut label).unwrap();
                    self.compound_labels[index] = label;
                    let start = self.asm.instructions().len();
                    semantic::compiler::compile_compound(self, &members);
                    let end = self.asm.instructions().len();
                    self.compound_ranges[index] = Some((start, end));
                }
                EmissionTask::DispatchStub(table, entry) => {
                    let (index, stub, target) =
                        self.dispatches[table].stubs.get_mut(entry).unwrap();

                    self.asm.set_label(stub).unwrap();

                    // lea r10, [...]
                    self.asm.lea(r10, ptr(*target)).unwrap();
                    // sub r10, r11
                    self.asm.sub(r10, r11).unwrap();
                    // mov [r11 + ...], r10
                    self.asm.mov(ptr(r11 + *index as i32 * 8), r10).unwrap();
                    // add r10, r11
                    self.asm.add(r10, r11).unwrap();
                    // jmp r10
                    self.asm.jmp(r10).unwrap();
                }
            }
        }
    }

    pub fn assemble(&mut self, ip: u64) -> Vec<u8> {
        self.compiled = true;

        let functions: [(FnDef, fn(&mut Runtime)); FnDef::COUNT - 1] = [
            (FnDef::VmContextCreate, vm::functions::context::create),
            (FnDef::VmContextDelete, vm::functions::context::delete),
            (FnDef::VmGInit, vm::functions::ginit::build),
            (FnDef::VmTInit, vm::functions::tinit::build),
            (FnDef::VmEntry, vm::functions::entry::build),
            (FnDef::VmExit, vm::functions::exit::build),
            (FnDef::VmCrypt, vm::functions::crypt::build),
            (FnDef::VmDispatch, vm::functions::dispatch::build),
            (FnDef::VmInvoke, vm::functions::invoke::build),
            (FnDef::VmLookup, vm::functions::lookup::build),
            (FnDef::VmCleanup, vm::functions::cleanup::build),
            (FnDef::VmService, vm::functions::service::build),
            (FnDef::VmRegistersCapture, vm::functions::registers::capture),
            (
                FnDef::VmRegistersCaptureVolatile,
                vm::functions::registers::capture_volatile,
            ),
            (
                FnDef::VmRegistersCaptureNonvolatile,
                vm::functions::registers::capture_nonvolatile,
            ),
            (FnDef::VmRegistersRestore, vm::functions::registers::restore),
            (FnDef::VmRegistersCopy, vm::functions::registers::copy),
            (FnDef::VmVectorsAvx, vm::functions::vectors::avx),
            (FnDef::VmVectorsCapture, vm::functions::vectors::capture),
            (FnDef::VmVectorsRestore, vm::functions::vectors::restore),
            (FnDef::VmVectorsCopy, vm::functions::vectors::copy),
            (FnDef::VmHandlerBranch, vm::handlers::branch::build),
            (FnDef::VmHandlersBack, vm::handlers::back::build),
            (
                FnDef::VmHandlerLoadImmediate,
                vm::handlers::load_immediate::build,
            ),
            (
                FnDef::VmHandlerLoadRegister,
                vm::handlers::load_register::build,
            ),
            (FnDef::VmHandlerLoadMemory, vm::handlers::load_memory::build),
            (
                FnDef::VmHandlerLoadAddress,
                vm::handlers::load_address::build,
            ),
            (
                FnDef::VmHandlerStoreRegister,
                vm::handlers::store_register::build,
            ),
            (
                FnDef::VmHandlerStoreMemory,
                vm::handlers::store_memory::build,
            ),
            (FnDef::VmHandlerLoadVector, vm::handlers::load_vector::build),
            (
                FnDef::VmHandlerLoadVectorImmediate,
                vm::handlers::load_vector_immediate::build,
            ),
            (FnDef::VmHandlerStoreMerge, vm::handlers::store_merge::build),
            (
                FnDef::VmHandlerStoreExtend,
                vm::handlers::store_extend::build,
            ),
            (FnDef::VmHandlerAdd, vm::handlers::add::build),
            (FnDef::VmHandlerSub, vm::handlers::sub::build),
            (FnDef::VmHandlerAdc, vm::handlers::adc::build),
            (FnDef::VmHandlerSbb, vm::handlers::sbb::build),
            (FnDef::VmHandlerAnd, vm::handlers::and::build),
            (FnDef::VmHandlerOr, vm::handlers::or::build),
            (FnDef::VmHandlerXor, vm::handlers::xor::build),
            (FnDef::VmHandlerRol, vm::handlers::rol::build),
            (FnDef::VmHandlerRor, vm::handlers::ror::build),
            (FnDef::VmHandlerShl, vm::handlers::shl::build),
            (FnDef::VmHandlerShr, vm::handlers::shr::build),
            (FnDef::VmHandlerSar, vm::handlers::sar::build),
            (FnDef::VmHandlerMul, vm::handlers::mul::build),
            (FnDef::VmHandlerDiv, vm::handlers::div::build),
            (
                FnDef::VmHandlerTrailingZeros,
                vm::handlers::trailing_zeros::build,
            ),
            (
                FnDef::VmHandlerBitScanReverse,
                vm::handlers::bit_scan_reverse::build,
            ),
            (FnDef::VmHandlerByteSwap, vm::handlers::byte_swap::build),
            (FnDef::VmHandlerBitTest, vm::handlers::bit_test::build),
            (
                FnDef::VmHandlerBitTestSet,
                vm::handlers::bit_test_set::build,
            ),
            (
                FnDef::VmHandlerBitTestReset,
                vm::handlers::bit_test_reset::build,
            ),
            (
                FnDef::VmHandlerBitTestComplement,
                vm::handlers::bit_test_complement::build,
            ),
            (FnDef::VmHandlerExchange, vm::handlers::exchange::build),
            (
                FnDef::VmHandlerExchangeAdd,
                vm::handlers::exchange_add::build,
            ),
            (
                FnDef::VmHandlerCompareExchange,
                vm::handlers::compare_exchange::build,
            ),
            (FnDef::VmHandlerPush, vm::handlers::push::build),
            (FnDef::VmHandlerPop, vm::handlers::pop::build),
            (FnDef::VmHandlerDiscard, vm::handlers::discard::build),
            (
                FnDef::VmHandlerPackedByteMask,
                vm::handlers::packed_byte_mask::build,
            ),
            (
                FnDef::VmHandlerPackedByteEqual,
                vm::handlers::packed_byte_equal::build,
            ),
            (FnDef::VmHandlerShuffle, vm::handlers::shuffle::build),
            (FnDef::VmHandlerUnpack, vm::handlers::unpack::build),
            (FnDef::VmHandlerPack, vm::handlers::pack::build),
            (FnDef::VmHandlerInsert, vm::handlers::insert::build),
            (FnDef::VmHandlerVectorAnd, vm::handlers::vector_and::build),
            (
                FnDef::VmHandlerVectorAndNot,
                vm::handlers::vector_and_not::build,
            ),
            (FnDef::VmHandlerVectorOr, vm::handlers::vector_or::build),
            (FnDef::VmHandlerVectorXor, vm::handlers::vector_xor::build),
            (FnDef::VmHandlerVectorAdd, vm::handlers::vector_add::build),
            (FnDef::VmHandlerVectorSub, vm::handlers::vector_sub::build),
            (FnDef::VmHandlerVectorMul, vm::handlers::vector_mul::build),
            (FnDef::VmHandlerVectorDiv, vm::handlers::vector_div::build),
            (FnDef::VmHandlerTimestamp, vm::handlers::timestamp::build),
            (FnDef::VmHandlerCompound, vm::handlers::compound::build),
            (FnDef::VmHandlerCpuid, vm::handlers::cpuid::build),
            (FnDef::VmHandlerReciprocal, vm::handlers::reciprocal::build),
            (FnDef::VmVehInitialize, vm::functions::veh::initialize),
            (FnDef::VmLoader, vm::functions::loader::build),
            (FnDef::Hash, functions::hash::build),
            (FnDef::Resolve, functions::resolve::build),
            #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
            (FnDef::Strlen, functions::strlen::build),
            #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
            (FnDef::Print, functions::print::build),
            #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
            (FnDef::Format, functions::format::build),
        ];

        self.define_data_byte(DataDef::VehStart, 0x0);
        self.define_data_byte(DataDef::VehEnd, 0x0);

        self.define_data_bytes(DataDef::VmGlobalRegisters, &[0u8; VMRegister::COUNT * 8]);
        self.define_data_bytes(DataDef::VmGlobalVectors, &[0u8; VMVector::COUNT * 32]);

        self.define_data_dword(DataDef::VmRegistersTlsIndex, 0);
        self.define_data_dword(DataDef::VmKeyTlsIndex, 0);
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        self.define_data_dword(DataDef::VmDebugTlsIndex, 0);
        self.define_data_dword(DataDef::VmCleanupFlsIndex, 0);

        self.define_data_bytes(DataDef::ImportAddresses, &vec![0u8; self.imports.len() * 8]);
        self.define_data_bytes(DataDef::ImportNames, &vec![0u8; self.imports.len() * 16]);

        self.define_data_bytes(DataDef::Functions, &vec![0u8; FnDef::COUNT * 8]);

        self.define_data_bytes(DataDef::VmServiceBox, &[0u8; 32]);

        self.define_bool(BoolDef::IsLocked, false);
        self.define_bool(BoolDef::HasAvx, false);
        self.define_bool(BoolDef::HasVeh, false);
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        self.define_bool(BoolDef::IsDebugged, false);

        self.define_string(StringDef::User32, "user32.dll");
        self.define_string(
            StringDef::Tampered,
            "This application has been tampered with or is running in an unsupported environment.",
        );

        self.define_hash(HashDef::Ntdll, "ntdll.dll");
        self.define_hash(HashDef::Kernel32, "kernel32.dll");
        self.define_hash(HashDef::KernelBase, "KernelBase.dll");
        self.define_hash(HashDef::User32, "user32.dll");
        self.define_hash(HashDef::LoadLibraryA, "LoadLibraryA");
        self.define_hash(
            HashDef::RtlAddVectoredExceptionHandler,
            "RtlAddVectoredExceptionHandler",
        );
        self.define_hash(HashDef::TlsAlloc, "TlsAlloc");
        self.define_hash(HashDef::RtlFlsAlloc, "RtlFlsAlloc");
        self.define_hash(HashDef::RtlFlsSetValue, "RtlFlsSetValue");
        self.define_hash(HashDef::GetProcessHeap, "GetProcessHeap");
        self.define_hash(HashDef::RtlAllocateHeap, "RtlAllocateHeap");
        self.define_hash(HashDef::RtlFreeHeap, "RtlFreeHeap");
        self.define_hash(
            HashDef::NtQuerySystemInformation,
            "NtQuerySystemInformation",
        );
        self.define_hash(
            HashDef::NtQueryInformationProcess,
            "NtQueryInformationProcess",
        );
        self.define_hash(HashDef::NtSetInformationThread, "NtSetInformationThread");
        self.define_hash(
            HashDef::NtQueryInformationThread,
            "NtQueryInformationThread",
        );
        self.define_hash(HashDef::NtGetContextThread, "NtGetContextThread");
        self.define_hash(HashDef::CreateThread, "CreateThread");
        self.define_hash(HashDef::NtDelayExecution, "NtDelayExecution");
        self.define_hash(HashDef::MessageBoxA, "MessageBoxA");
        self.define_hash(HashDef::NtTerminateProcess, "NtTerminateProcess");
        self.define_hash(HashDef::VirtualAlloc, "VirtualAlloc");
        self.define_hash(HashDef::VirtualProtect, "VirtualProtect");
        self.define_hash(HashDef::GetProcAddress, "GetProcAddress");
        self.define_hash(HashDef::RtlAddFunctionTable, "RtlAddFunctionTable");
        self.define_hash(HashDef::RtlDecompressBuffer, "RtlDecompressBuffer");
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        self.define_hash(HashDef::AllocConsole, "AllocConsole");
        #[cfg(any(debug_assertions, feature = "profile", feature = "trace"))]
        self.define_hash(HashDef::NtWriteFile, "NtWriteFile");

        let mut rng = rand::thread_rng();

        self.compound_labels = (0..self.compounds.len())
            .map(|_| self.asm.create_label())
            .collect();
        self.compound_ranges = vec![None; self.compounds.len()];

        let mut data_tasks = Vec::new();

        for def in DataDef::VARIANTS {
            if *def == DataDef::VehStart || *def == DataDef::VehEnd {
                continue;
            }

            if self.data.contains_key(def) {
                data_tasks.push(EmissionTask::Data(*def));
            }
        }

        for def in BoolDef::VARIANTS {
            if self.bools.contains_key(def) {
                data_tasks.push(EmissionTask::Bool(*def));
            }
        }

        for def in StringDef::VARIANTS {
            if self.strings.contains_key(def) {
                data_tasks.push(EmissionTask::String(*def));
            }
        }

        for def in HashDef::VARIANTS {
            if self.hashes.contains_key(def) {
                data_tasks.push(EmissionTask::Hash(*def));
            }
        }

        data_tasks.shuffle(&mut rng);

        self.emit(&[
            EmissionTask::Function(FnDef::VmVehHandler, vm::functions::veh::handler),
            EmissionTask::Data(DataDef::VehStart),
        ]);

        let (data_phase_one, data_phase_two) = data_tasks.split_at(data_tasks.len() / 2);

        for op in self.compounds.clone().into_iter().flatten() {
            self.handle(op);
        }

        let handlers = VMCode::VARIANTS
            .iter()
            .map(|&op| vm::handlers::handler(op))
            .collect::<HashSet<FnDef>>();

        let required = VMCode::VARIANTS
            .iter()
            .filter(|op| self.handlers.contains(op))
            .map(|&op| vm::handlers::handler(op))
            .collect::<HashSet<FnDef>>();

        let mut phase_one = Vec::new();

        for (def, builder) in functions {
            if handlers.contains(&def) && !required.contains(&def) {
                continue;
            }

            phase_one.push(EmissionTask::Function(def, builder));
        }

        for index in 0..self.compounds.len() {
            phase_one.push(EmissionTask::Compound(index));
        }

        phase_one.extend(data_phase_one.iter().cloned());
        phase_one.shuffle(&mut rng);

        self.emit(&phase_one);

        let mut phase_two = Vec::new();

        phase_two.extend(data_phase_two.iter().cloned());

        let mut dispatched = 0;

        loop {
            for i in dispatched..self.dispatches.len() {
                phase_two.push(EmissionTask::DispatchTable(i));

                for j in 0..self.dispatches[i].stubs.len() {
                    phase_two.push(EmissionTask::DispatchStub(i, j));
                }
            }
            dispatched = self.dispatches.len();

            let mut cases = std::mem::take(&mut self.cases);

            if phase_two.is_empty() && cases.is_empty() {
                break;
            }

            phase_two.shuffle(&mut rng);
            self.emit(&phase_two);
            phase_two = Vec::new();

            cases.shuffle(&mut rng);

            for case in cases {
                let mut label = case.label;

                self.asm.set_label(&mut label).unwrap();
                (case.handler)(self);
                // jmp ...
                self.asm.jmp(case.epilogue).unwrap();
            }
        }

        self.emit(&[EmissionTask::Data(DataDef::VehEnd)]);

        let result = self
            .asm
            .assemble_options(ip, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .unwrap();

        let labels = self
            .function_labels
            .values()
            .chain(self.data_labels.values())
            .chain(self.bool_labels.values())
            .chain(self.string_labels.values())
            .chain(self.hash_labels.values());

        for label in labels {
            if let Ok(rva) = result.label_ip(label) {
                self.addresses.insert(*label, rva);
            }
        }

        let offsets = &result.inner.new_instruction_offsets;

        for (def, &(_, end)) in &self.functions {
            let label = self.function_labels[def];
            let start = result.label_ip(&label).unwrap();
            let offset = offsets[end - 1] as u64;
            let size = (offsets[end] - offsets[end - 1]) as u64;
            self.sizes.insert(label, ip + offset + size - start);
        }

        let ranges = self.compound_ranges.clone();
        for (index, range) in ranges.iter().enumerate() {
            let Some((_, end)) = range else { continue };
            let label = self.compound_labels[index];
            let start = result.label_ip(&label).unwrap();
            let offset = offsets[end - 1] as u64;
            let size = (offsets[*end] - offsets[end - 1]) as u64;
            self.addresses.insert(label, start);
            self.sizes.insert(label, ip + offset + size - start);
        }

        let mut code = result.inner.code_buffer.clone();

        let mut resolved = Vec::new();

        for dispatch in &self.dispatches {
            let rva = result.label_ip(&dispatch.table).unwrap();
            let offset = (rva - ip) as usize;

            resolved.push((dispatch.table, rva));

            for (index, stub, _) in &dispatch.stubs {
                let address = result.label_ip(stub).unwrap();
                let displacement = address as i64 - rva as i64;
                let slot = offset + *index as usize * size_of::<i64>();
                code[slot..slot + size_of::<i64>()].copy_from_slice(&displacement.to_le_bytes());

                resolved.push((*stub, address));
            }
        }

        for (label, rva) in resolved {
            self.addresses.insert(label, rva);
        }

        let offset = (result
            .label_ip(self.data_labels.get(&DataDef::Functions).unwrap())
            .unwrap()
            - ip) as usize;

        for (i, def) in FnDef::VARIANTS.iter().enumerate() {
            let entry = offset + i * size_of::<u64>();

            let label = self.function_labels[def];

            let rva = self.addresses.get(&label).copied().unwrap_or(0) as u32;
            let size = self.sizes.get(&label).copied().unwrap_or(0) as u32;

            code[entry..entry + size_of::<u32>()].copy_from_slice(&rva.to_le_bytes());
            code[entry + size_of::<u32>()..entry + size_of::<u64>()]
                .copy_from_slice(&size.to_le_bytes());
        }

        code
    }

    pub fn function_region(&self, def: FnDef) -> Option<(u64, u64)> {
        let label = self.function_labels.get(&def)?;
        Some((*self.addresses.get(label)?, *self.sizes.get(label)?))
    }

    pub fn compound_region(&self, index: usize) -> Option<(u64, u64)> {
        let label = self.compound_labels.get(index)?;
        Some((*self.addresses.get(label)?, *self.sizes.get(label)?))
    }

    pub fn function_dispatches(&self, def: FnDef) -> Vec<(u64, Vec<(usize, u64)>)> {
        let Some(&(start, end)) = self.functions.get(&def) else {
            return Vec::new();
        };

        self.dispatches_within(start, end)
    }

    pub fn compound_dispatches(&self, index: usize) -> Vec<(u64, Vec<(usize, u64)>)> {
        let Some(Some((start, end))) = self.compound_ranges.get(index).copied() else {
            return Vec::new();
        };

        self.dispatches_within(start, end)
    }

    fn dispatches_within(&self, start: usize, end: usize) -> Vec<(u64, Vec<(usize, u64)>)> {
        self.dispatches
            .iter()
            .filter(|dispatch| dispatch.source >= start && dispatch.source < end)
            .filter_map(|dispatch| {
                let table = *self.addresses.get(&dispatch.table)?;

                let stubs = dispatch
                    .stubs
                    .iter()
                    .filter_map(|(index, stub, _)| Some((*index, *self.addresses.get(stub)?)))
                    .collect::<Vec<(usize, u64)>>();

                Some((table, stubs))
            })
            .collect()
    }
}
