![](example.gif)

Obfuscator for compiled 64-bit portable executables.

## How it works

### Obfuscator

#### Analysis

The code section is disassembled into basic blocks, either by tracing reachable control flow or by scanning the `.binsafe` section that [marked functions](examples) are placed in.

#### Virtualization

Instructions are lifted into bytecode, transformed by a series of passes, then the original blocks are patched to dispatch stubs that transfer control to the VM.

- **[peephole](runtime/src/vm/transform/peephole.rs)**: sequences are simplified and redundant operations collapsed over multiple passes.
- **[permute](runtime/src/vm/transform/permute.rs)**: operations are reordered through their dependency graph into an equivalent sequence.
- **[scramble](runtime/src/vm/transform/scramble.rs)**: operations are placed in a randomized layout connected by jumps that follow the original execution order.
- **[mutation](runtime/src/vm/transform/mutation)**: operations are rewritten into equivalent forms that vary between builds.
- **[entangle](runtime/src/vm/transform/entangle.rs)**: values passed between operations are sealed with per-connection keys, so each result reaches only its intended consumer.
- **[immediate](runtime/src/vm/transform/immediate.rs)**: immediate values are encrypted with keys that evolve in the block's execution order.
- **[fuse](runtime/src/vm/transform/fuse.rs)**: fusible sequences are combined into compound operations.

### Runtime

#### Embedding

The runtime is [assembled](runtime/src/runtime.rs) into the output binary with code and data shuffled into a randomized layout, and its [imports](runtime/src/functions/resolve.rs) are resolved at runtime from hashes of module and export names.

#### Interpreter

A stub hands CPU state to the VM, which [decrypts and interprets](runtime/src/vm/functions/dispatch.rs) bytecode through indirect dispatch. Each thread keeps an [isolated context](runtime/src/vm/functions/context.rs) in thread-local storage, with a child context for nested execution, and a [vectored handler](runtime/src/vm/functions/veh.rs) catches faults inside the VM and rebuilds the CPU context for native handlers.

#### Integrity

[Anti-analysis and integrity checks](obfuscator/src/protections/virtualization/attestation) run as bytecode and feed into decryption, corrupting execution in an illegitimate environment.

#### Packer

The protected binary is [embedded](obfuscator/src/protections/virtualization/packer.rs) in a freshly assembled executable carrying its own runtime, whose bytecode [loader](runtime/src/vm/functions/loader.rs) maps it into memory as a headerless image and transfers control.

## Testing

The [tests](tests) run each instruction through an instrumented VM and compare the resulting register and vector state against CPU execution.

## Usage
`cargo run --release --bin obfuscator -- <filename> --virtualization --packing`

## Contributing
1. Fork it
2. Create your branch (`git checkout -b my-change`)
3. Commit your changes (`git commit -m "changed something"`)
4. Push to the branch (`git push origin my-change`)
5. Create new pull request
