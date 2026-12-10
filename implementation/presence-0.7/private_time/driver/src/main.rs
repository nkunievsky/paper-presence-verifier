use risc0_zkvm::{ExecutorEnv, ExternalProver, Prover, ProverOpts};
use std::{env, error::Error, fs, io::{self, Read}};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 3 { return Err("expected r0vm, guest, and output paths".into()); }
    let mut input = Vec::new();
    let max = (32 << 20) + 4;
    io::stdin().take(max + 1).read_to_end(&mut input)?;
    if input.len() as u64 > max { return Err("private allocation exceeds the witness limit".into()); }
    // The CLI's --elf path ignores --po2. Use the SDK so even the smallest
    // allocation spans multiple segments and ends in the same join program.
    let env = ExecutorEnv::builder().write_slice(&input).segment_limit_po2(17).build()?;
    let info = ExternalProver::new("private-time", &args[0])
        .prove_with_opts(env, &fs::read(&args[1])?, &ProverOpts::succinct())?;
    fs::write(&args[2], bincode::serialize(&info.receipt)?)?;
    Ok(())
}
