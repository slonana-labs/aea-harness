//! Offline bytecode tests only. No node, keypair, RPC, CPI or custody emulation.
use solana_sbpf::{
    aligned_memory::AlignedMemory,
    declare_builtin_function, ebpf,
    elf::Executable,
    error::ProgramResult,
    memory_region::{AccessType, MemoryMapping, MemoryRegion},
    program::{BuiltinProgram, SBPFVersion},
    verifier::RequisiteVerifier,
    vm::{Config, ContextObject, EbpfVm},
};
use std::{error::Error, fs, sync::Arc};

struct Capture {
    remaining: u64,
    output: Vec<u8>,
    calls: usize,
}
impl ContextObject for Capture {
    fn trace(&mut self, _state: [u64; 12]) {}
    fn consume(&mut self, amount: u64) {
        self.remaining = self.remaining.saturating_sub(amount);
    }
    fn get_remaining(&self) -> u64 {
        self.remaining
    }
}

declare_builtin_function!(
    SetReturnData,
    fn rust(
        context: &mut Capture,
        address: u64,
        length: u64,
        _arg2: u64,
        _arg3: u64,
        _arg4: u64,
        memory: &mut MemoryMapping,
    ) -> Result<u64, Box<dyn Error>> {
        if length > 1024 || context.calls != 0 {
            return Err("unexpected return data".into());
        }
        let host = match memory.map(AccessType::Load, address, length) {
            ProgramResult::Ok(host) => host,
            ProgramResult::Err(error) => return Err(Box::new(error)),
        };
        // Mapping validated the entire readable range. The runner retains all
        // backing buffers until after VM destruction; copy before returning.
        let output = unsafe { std::slice::from_raw_parts(host as *const u8, length as usize) };
        context.output.extend_from_slice(output);
        context.calls += 1;
        Ok(0)
    }
);

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn execute(
    executable: &Executable<Capture>,
    input: &[u8],
    interpreted: bool,
    poison: u8,
    writable_input: bool,
) -> (u64, Capture, u64, Vec<u8>) {
    let config = executable.get_config();
    let version = executable.get_sbpf_version();
    let mut stack = AlignedMemory::<{ ebpf::HOST_ALIGN }>::zero_filled(config.stack_size());
    stack.as_slice_mut().fill(poison);
    // The artifact needs no heap. A zero-length region ensures accidental use fails.
    let mut heap = AlignedMemory::<{ ebpf::HOST_ALIGN }>::zero_filled(0);
    let mut parameters = AlignedMemory::<{ ebpf::HOST_ALIGN }>::from_slice(input);
    let regions = vec![
        executable.get_ro_region(),
        MemoryRegion::new_writable_gapped(
            stack.as_slice_mut(),
            ebpf::MM_STACK_START,
            config.stack_frame_size as u64,
        ),
        MemoryRegion::new_writable(heap.as_slice_mut(), ebpf::MM_HEAP_START),
        if writable_input {
            MemoryRegion::new_writable(parameters.as_slice_mut(), ebpf::MM_INPUT_START)
        } else {
            MemoryRegion::new_readonly(parameters.as_slice(), ebpf::MM_INPUT_START)
        },
    ];
    let mapping = MemoryMapping::new(regions, config, version).unwrap();
    let mut capture = Capture {
        remaining: 200_000,
        output: Vec::new(),
        calls: 0,
    };
    let mut vm = EbpfVm::new(
        executable.get_loader().clone(),
        version,
        &mut capture,
        mapping,
        config.stack_size(),
    );
    let (instructions, result) = vm.execute_program(executable, interpreted);
    drop(vm); // Must precede dropping stack, heap, input and executable buffers.
    let status = match result {
        ProgramResult::Ok(status) => status,
        ProgramResult::Err(error) => panic!("VM fault: {error:?}"),
    };
    (
        status,
        capture,
        instructions,
        parameters.as_slice().to_vec(),
    )
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().collect();
    let raw = args.len() == 4 && args[3] == "--raw";
    if args.len() != 3 && !raw {
        return Err("usage: runner program.so fixtures.tsv [--raw]".into());
    }
    let config = Config {
        reject_broken_elfs: true,
        enabled_sbpf_versions: SBPFVersion::V0..=SBPFVersion::V0,
        ..Config::default()
    };
    let mut loader = BuiltinProgram::new_loader(config);
    loader.register_function("sol_set_return_data", SetReturnData::vm)?;
    let mut executable = Executable::<Capture>::from_elf(&fs::read(&args[1])?, Arc::new(loader))?;
    executable.verify::<RequisiteVerifier>()?;
    executable.jit_compile()?;
    let fixtures = fs::read_to_string(&args[2])?;
    let mut runs = 0;
    let mut maximum_instructions = 0;
    for interpreted in [true, false] {
        for poison in [0, 0xa5] {
            for line in fixtures.lines() {
                let fields: Vec<_> = line.split('\t').collect();
                assert_eq!(fields.len(), if raw { 6 } else { 4 });
                let body = unhex(fields[1]);
                let expected_status: u64 = fields[2].parse()?;
                let expected_output = unhex(fields[3]);
                let mut serialized = Vec::new();
                if raw {
                    serialized.extend_from_slice(&body);
                } else {
                    serialized.extend_from_slice(&0_u64.to_le_bytes());
                    serialized.extend_from_slice(&(body.len() as u64).to_le_bytes());
                    serialized.extend_from_slice(&body);
                    serialized.extend_from_slice(&[42; 32]); // dummy program ID, no keypair
                }
                let mut expected_input = serialized.clone();
                if raw {
                    let offset: usize = fields[4].parse()?;
                    let mutation = unhex(fields[5]);
                    expected_input[offset..offset + mutation.len()].copy_from_slice(&mutation);
                }
                let (status, capture, instructions, actual_input) =
                    execute(&executable, &serialized, interpreted, poison, raw);
                assert_eq!(status, expected_status, "{}: status", fields[0]);
                assert!(
                    actual_input == expected_input,
                    "{}: account postimage first mismatch {:?}",
                    fields[0],
                    actual_input
                        .iter()
                        .zip(&expected_input)
                        .enumerate()
                        .find(|(_, (a, b))| a != b)
                );
                assert_eq!(
                    capture.output, expected_output,
                    "{}: return bytes",
                    fields[0]
                );
                assert_eq!(
                    capture.calls,
                    usize::from(status == 0),
                    "{}: return count",
                    fields[0]
                );
                maximum_instructions = maximum_instructions.max(instructions);
                runs += 1;
            }
            if !raw {
                // Nonzero account count must fail before reading account records.
                let (status, capture, _, _) = execute(
                    &executable,
                    &1_u64.to_le_bytes(),
                    interpreted,
                    poison,
                    false,
                );
                assert_eq!(status, 101);
                assert_eq!(capture.calls, 0);
                runs += 1;
            }
        }
    }
    println!("{{\"runs\":{runs},\"maximum_vm_instructions\":{maximum_instructions},\"modes\":[\"interpreter\",\"jit\"],\"stack_fill\":[0,165],\"heap_bytes\":0,\"return_bytes_checked\":true,\"input_postimage_checked\":true}}");
    Ok(())
}
