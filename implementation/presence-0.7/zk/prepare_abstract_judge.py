"""Export the pinned, untrained-by-us FLAN-T5 judge and optionally prepare EZKL keys."""
import argparse
import asyncio
import inspect
import json
from pathlib import Path
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import abstract_judge as judge
from build import canonical, digest

PIN = {
    "config.json": "439aa0fecf5a5546a1def68b1fc45e538e2c94528ce805378daf091e2bf6e4de",
    "model.safetensors": "495fa51e204676f1a857a9fc13c4c89f3f5ba9f480b898cebca02add25e6d749",
    "tokenizer.json": "fe2ebbbbde2985be723e0ce18217853e4020c5e9d35bd07be2c27ab9d3ead57a",
}


def export(weights, out):
    import torch
    from transformers import T5ForConditionalGeneration

    for name, expected in PIN.items():
        if judge.file_hash(weights / name) != expected:
            raise ValueError(f"Wrong checkpoint artifact: {name}")
    out.mkdir(parents=True, exist_ok=True)
    model = T5ForConditionalGeneration.from_pretrained(str(weights), local_files_only=True,
                                                       attn_implementation="eager").eval()

    class Judge(torch.nn.Module):
        def __init__(self):
            super().__init__()
            self.model = model

        def forward(self, packed):
            ids = packed[:judge.LENGTH].long().unsqueeze(0)
            output = self.model(input_ids=ids, attention_mask=(ids == 0).float().reshape(1, 1, 1, -1) * -10000.0,
                                decoder_attention_mask=torch.zeros((1, 1, 1, 1)),
                                decoder_input_ids=torch.zeros((1, 1), dtype=torch.long),
                                use_cache=False, return_dict=False)[0]
            # A single constrained decoding step: yes/no logits, with a one-logit abstention band.
            margin = output[0, 0, 4273] - output[0, 0, 150]
            verdict = (margin > 1).float() + (margin >= -1).float()
            return verdict.reshape(1), packed[-16:]

    packed = torch.zeros(judge.LENGTH + 32)
    packed[:4] = torch.tensor([37, 123, 71, 1])
    torch.onnx.export(Judge().eval(), packed, str(out / "model.onnx"), opset_version=17,
                      dynamo=False, external_data=False, input_names=["packed"], output_names=["verdict", "link_tag"])
    shutil.copyfile(weights / "tokenizer.json", out / "tokenizer.json")
    info = dict(version=judge.VERSION, model=judge.MODEL, revision=judge.REVISION,
                length=judge.LENGTH, prompt_sha256=digest(judge.PROMPT.encode()),
                decision="first decoder step yes(4273) minus no(150); >1 same, <-1 different, else uncertain",
                hashes={name: judge.file_hash(out / name) for name in ("model.onnx", "tokenizer.json")})
    (out / "inference.json").write_bytes(canonical(info))


def setup(out, srs, logrows):
    import ezkl
    if ezkl.__version__ != "23.0.5":
        raise ValueError("Expected EZKL 23.0.5")
    if (out / "proof-policy.json").exists():
        raise ValueError("Use a fresh directory to prepare a new proving policy")
    args = ezkl.PyRunArgs()
    args.input_visibility, args.output_visibility, args.param_visibility = "hashed/public", "public", "fixed"
    args.input_scale, args.param_scale, args.logrows = 0, 12, logrows
    args.check_mode = "safe"
    settings = str(out / "settings.json")
    compiled = str(out / "model.compiled")
    if not ezkl.gen_settings(str(out / "model.onnx"), settings, py_run_args=args):
        raise ValueError("Settings generation failed")
    sizes = json.loads(Path(settings).read_text())
    print("Circuit rows:", sizes["num_rows"], flush=True)
    if sizes["num_rows"] >= 2 ** logrows:
        raise ValueError("Circuit exceeds selected row capacity")
    if not ezkl.compile_circuit(str(out / "model.onnx"), compiled, settings):
        raise ValueError("Circuit compilation failed")
    if srs is not None and srs.resolve() != (out / "public.srs").resolve():
        shutil.copyfile(srs, out / "public.srs")
    # EZKL validates its public ceremony SRS, including a supplied cached copy.
    result = ezkl.get_srs(settings_path=settings, logrows=logrows, srs_path=str(out / "public.srs"))
    if inspect.isawaitable(result):
        async def finish():
            return await result
        result = asyncio.run(finish())
    if not result:
        raise ValueError("Could not verify the public ceremony SRS")
    if not ezkl.setup(compiled, str(out / "vk.key"), str(out / "pk.key"), srs_path=str(out / "public.srs")):
        raise ValueError("Key setup failed")
    names = ("settings.json", "model.compiled", "pk.key", "vk.key", "public.srs")
    policy = dict(inference=digest(canonical(json.loads((out / "inference.json").read_text()))),
                  hashes={name: judge.file_hash(out / name) for name in names})
    (out / "proof-policy.json").write_bytes(canonical(policy))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--weights", type=Path)
    action.add_argument("--prepare-keys", action="store_true")
    parser.add_argument("--srs", type=Path)
    parser.add_argument("--logrows", type=int, default=24)
    opts = parser.parse_args()
    if opts.weights:
        export(opts.weights, opts.out)
    else:
        setup(opts.out, opts.srs, opts.logrows)
