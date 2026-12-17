from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import urllib.request
from pathlib import Path

REPOSITORY = "onnx-community/Qwen3.5-0.8B-ONNX"
REVISION = "8fe9dbe3fb39fe902e18df9be84b6a0ac77ae0f6"
LICENSE = "Qwen/Qwen3.5-0.8B"
LICENSE_REVISION = "2fc06364715b967f1860aea9cf38778875588b17"
SOURCES = {
    "tokenizer.json": "89da80cc6689bef4d90cc1028249436975ffb0814618f1d93c65310e05801a9b",
    "config.json": "36fed6a902ccd06ef19a452bd5a0750bd88fe347d06ab75ef515615bac5b296d",
    "onnx/embed_tokens_q4.onnx": "8773dcf4858f855bfce13def4356ca17e0bc516a477154496b6ffb6dd6d084dc",
    "onnx/embed_tokens_q4.onnx_data": "9210b1d26eb14136d3522584d17da14cc5f4b82b6f5607e6d80d59424a8cbe99",
    "onnx/decoder_model_merged_q4.onnx": "cfb338c5112e11e2a123d6d03d8870cd800883ee333ec0a25289482b609a16f8",
    "onnx/decoder_model_merged_q4.onnx_data": "fb38200610a2206aa4c10f4c5f41c08107e2b0b44968166943b3937a1eb11f84",
    "LICENSE": "bbedc3fda3305820b977265f01b8619d87570a6739de3a5582c3464840f1e57a",
}
FINAL = "/model/layers.24/final_norm_layernorm/output_0"
MIDDLE = "/model/layers.16/input_layernorm/output_0"


def fetch(target):
    for name, expected in SOURCES.items():
        destination = target / name
        if not destination.exists() or digest(destination) != expected:
            destination.parent.mkdir(parents=True, exist_ok=True)
            if name == "LICENSE":
                url = "https://huggingface.co/" + LICENSE + "/resolve/" + LICENSE_REVISION + "/LICENSE"
            else:
                url = "https://huggingface.co/" + REPOSITORY + "/resolve/" + REVISION + "/" + name
            partial = destination.with_name(destination.name + ".part")
            with urllib.request.urlopen(url) as response, open(partial, "wb") as stream:
                shutil.copyfileobj(response, stream, 1 << 20)
            partial.replace(destination)
        if digest(destination) != expected:
            raise ValueError(name + " does not match the pinned model release")


def analyst_graph(source, destination):
    import onnx
    from onnx import TensorProto, helper, numpy_helper
    import numpy as np

    model = onnx.load(str(source))
    graph = model.graph
    head = next(node for node in graph.node if "logits" in node.output)
    graph.initializer.extend([
        numpy_helper.from_array(np.array([-1], dtype=np.int64), "last_start"),
        numpy_helper.from_array(np.array([np.iinfo(np.int64).max], dtype=np.int64), "last_end"),
        numpy_helper.from_array(np.array([1], dtype=np.int64), "last_axis"),
    ])
    position = list(graph.node).index(head)
    graph.node.insert(position, helper.make_node("Slice", [FINAL, "last_start", "last_end", "last_axis"], ["last_hidden"], name="last_token"))
    head.input[0] = "last_hidden"
    graph.node.append(helper.make_node("Identity", [FINAL], ["hidden"], name="hidden_out"))
    graph.node.append(helper.make_node("Identity", [MIDDLE], ["middle"], name="middle_out"))
    for name in ("hidden", "middle"):
        graph.output.append(helper.make_tensor_value_info(name, TensorProto.FLOAT, ["batch_size", "sequence_length", 1024]))
    onnx.save(model, str(destination), save_as_external_data=False)


def inline(source, destination):
    import onnx

    onnx.save(onnx.load(str(source)), str(destination), save_as_external_data=False)


def compact_tokenizer(source, destination):
    spec = json.loads(source.read_text(encoding="utf-8"))
    alphabet = [*range(ord("!"), ord("~") + 1), *range(ord("¡"), ord("¬") + 1), *range(ord("®"), ord("ÿ") + 1)]
    mapping = {byte: chr(byte) for byte in alphabet}
    extra = 0
    for byte in range(256):
        if byte not in mapping:
            mapping[byte] = chr(256 + extra)
            extra += 1
    reverse = {char: byte for byte, char in mapping.items()}
    vocab = spec["model"]["vocab"]
    added = {token["id"]: token["content"] for token in spec["added_tokens"]}
    size = max(max(vocab.values()), max(added)) + 1
    table = [b""] * size
    for text, index in vocab.items():
        table[index] = bytes(reverse[char] for char in text)
    for index, text in added.items():
        table[index] = text.encode("utf-8")
    merges = []
    for merge in spec["model"]["merges"]:
        left, right = merge if isinstance(merge, list) else merge.split(" ", 1)
        merges.append((vocab[left], vocab[right], vocab[left + right]))
    with open(destination, "wb") as stream:
        stream.write(b"SBTK" + struct.pack(">ii", 1, size))
        for entry in table:
            stream.write(struct.pack(">H", len(entry)) + entry)
        stream.write(struct.pack(">i", len(merges)))
        for left, right, result in merges:
            stream.write(struct.pack(">iii", left, right, result))
        stream.write(struct.pack(">i", len(added)))
        for index in sorted(added):
            stream.write(struct.pack(">i", index))
        pattern = spec["pre_tokenizer"]["pretokenizers"][0]["pattern"]["Regex"].encode("utf-8")
        stream.write(struct.pack(">H", len(pattern)) + pattern)


def digest(path):
    value = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            value.update(chunk)
    return value.hexdigest()


def build(source, output):
    for name, expected in SOURCES.items():
        if digest(source / name) != expected:
            raise ValueError(name + " does not match the pinned model release")
    output.mkdir(parents=True, exist_ok=True)
    (output / "onnx").mkdir(exist_ok=True)
    analyst_graph(source / "onnx" / "decoder_model_merged_q4.onnx", output / "onnx" / "analyst_q4.onnx")
    inline(source / "onnx" / "embed_tokens_q4.onnx", output / "onnx" / "embed_tokens_q4.onnx")
    shutil.copyfile(source / "tokenizer.json", output / "tokenizer.json")
    compact_tokenizer(source / "tokenizer.json", output / "tokenizer.bin")
    shutil.copyfile(source / "LICENSE", output / "LICENSE")
    files = {name: digest(output / name) for name in ("LICENSE", "tokenizer.json", "tokenizer.bin", "onnx/embed_tokens_q4.onnx", "onnx/analyst_q4.onnx")}
    manifest = dict(name="qwen3.5-0.8b", model="Qwen3.5-0.8B", parameters=873438784, license="Apache-2.0",
                    license_source=LICENSE, license_revision=LICENSE_REVISION,
                    modifications="Inlined external tensors; exposed hidden states; projected only the last token; added compact tokenizer.",
                    source=REPOSITORY, revision=REVISION, quantization="int4 weights, float32 activations", files=files)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return manifest


def main():
    parser = argparse.ArgumentParser(description="Build the on-device model pack from the pinned ONNX export of Qwen3.5-0.8B.")
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.fetch:
        fetch(args.source)
    print(json.dumps(build(args.source, args.output), indent=1))


if __name__ == "__main__":
    main()
