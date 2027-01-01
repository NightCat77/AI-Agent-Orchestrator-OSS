"""Project-owned CPU/loopback Ollama launch; no downloads or global settings."""
import os
from pathlib import Path


CHILD_SETTINGS = {
    'OLLAMA_HOST': '127.0.0.1:11434',
    'OLLAMA_NO_CLOUD': '1',
    'CUDA_VISIBLE_DEVICES': '-1',
    'OLLAMA_NUM_PARALLEL': '1',
    'OLLAMA_CONTEXT_LENGTH': '8192',
    'OLLAMA_MAX_LOADED_MODELS': '1',
    'LLAMA_ARG_CACHE_RAM': '0',
    'LLAMA_ARG_CTX_CHECKPOINTS': '0',
}


def build_ollama_env(base_env):
    child = dict(base_env)
    child.update(CHILD_SETTINGS)
    return child


def resolve_ollama_binary():
    binary = Path.home() / '.local/opt/ollama/bin/ollama'
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise RuntimeError('Expected an executable Ollama file at ' + str(binary))
    return binary


def launch_ollama(execve=None):
    binary = str(resolve_ollama_binary())
    child = build_ollama_env(os.environ)
    (os.execve if execve is None else execve)(binary, [binary, 'serve'], child)


if __name__ == '__main__':
    launch_ollama()
