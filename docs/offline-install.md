# Offline installation

Use CPython 3.12 (64-bit Intel/AMD) with pip on Windows or Ubuntu 24.04. Extract the entire platform ZIP into a directory controlled by your account. Use a virtual environment, open a terminal in the extracted directory and run the following command.

```sh
python -m pip install --no-index --find-links wheels "shieldbot[realtime,updates]"
```

Use `python -m shieldbot definitions update --from-directory definition-feed` to verify a copied signed feed offline. The bundled baseline already works upon installation.

Run `python -m shieldbot gui` to open the local dashboard. Run `python -m shieldbot scan FILE` for an immediate scan or `python -m shieldbot watch DIRECTORY --no-amsi` for continuous offline inspection. Select a directory you control. The watcher uses native filesystem notifications and the local Magika file-type model. Any signature, review or incomplete inspection holds a file from the optional controlled-release directory.

Save a single JSON receipt from the scanner or watcher as `receipt.json`. From an ordinary user account run `python -m shieldbot explain receipt.json --bundle .`. ShieldBot verifies the bundled CPU runtime and model, then generates a short advisory note in a separate process. The original finding stays visible. `explain receipt.json` works without model assets. The scanner never needs the language model or network access.

This kit includes the public Qwen2.5-0.5B-Instruct Q4_K_M weights (Apache-2.0), llama.cpp b7600 (MIT), ShieldBot (Apache-2.0), and Python wheels with their package metadata. Model and runtime notices are in `licenses/`. The optional VibeThinker-3B variant uses a separately provisioned GGUF supplied with `--vibethinker PATH`. Its upstream model card and base-model license govern use. [Qwen distribution](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF) · [llama.cpp](https://github.com/ggml-org/llama.cpp/releases/tag/b7600) · [VibeThinker](https://huggingface.co/WeiboAI/VibeThinker-3B) · [Base-model license](https://huggingface.co/Qwen/Qwen2.5-Coder-3B/blob/main/LICENSE)
