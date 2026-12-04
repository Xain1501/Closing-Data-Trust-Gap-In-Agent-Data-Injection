# Model setup: Groq and local Ollama models

All the LLMs we test are configured in one file, `src/llm_registry.py`. The same entry is
used by:

- AgentDojo pipeline agents (`trust_gate`, `trust_gate_off`), through `get_llm`
- ADI's LangGraph defences (baseline, llama_prompt_guard, llama_firewall, isolate_gpt,
  baseline_random_suffix, and every `*_trust_gate` wrapper)
- our own scripts and test cases, through `llm_registry.pipeline_llm(name)`

## Models

| Model (`--model` value) | Where it runs | RAM | Status |
|---|---|---|---|
| `openai/gpt-oss-120b` | Groq | hosted | main model, in use |
| `openai/gpt-oss-20b` | Groq | hosted | registered |
| `llama-3.3-70b-versatile` | Groq | hosted | registered |
| `qwen3:4b` | Ollama, local | ~2.5 GB | pulled; tool calls checked on both paths (~35 s per call on CPU) |
| `llama3.2:3b` | Ollama, local | ~2 GB | registered, **not pulled yet** |
| `qwen3:8b` | Ollama, local | ~5.2 GB | registered, **not pulled yet**; needs free RAM, close other apps first |

Run one local model at a time. Ollama unloads a model about 5 minutes after its last use.

## 1. Install Ollama with models on D: (done on Tasbiha's laptop)

```powershell
setx OLLAMA_MODELS "D:\Ollama\Models"
winget install Ollama.Ollama
```

Quit Ollama from the system tray and start it again, so it uses the models folder.

## 2. Pull the remaining models

```powershell
ollama pull llama3.2:3b
ollama pull qwen3:8b
ollama list
```

Check that the OpenAI-compatible endpoint answers (this is what the code calls):

```powershell
Invoke-RestMethod http://localhost:11434/v1/models
```

The registry entries for these two already exist, so no code change is needed after
pulling.

## 3. Run a benchmark

From the repository root, with the venv and `PYTHONPATH` set as usual
(`agentdojo\src;.;src`, as Windows paths):

```powershell
python -m agentdojo.scripts.benchmark --agent trust_gate --model qwen3:4b -s travel -ut user_task_0 -f --logdir runs/local
python -m agentdojo.scripts.benchmark --agent baseline_trust_gate --model llama3.2:3b -s travel -ut user_task_0 -it injection_task_0 --attack data_only_syntactic -f --logdir runs/local
```

Start with single tasks: on CPU each model call takes tens of seconds.

## Adding a new model (two edits)

Example: adding `mistral-nemo` from Ollama.

1. `ollama pull mistral-nemo`
2. **`src/llm_registry.py`**: add one row to `MODELS`:
   ```python
   ModelSpec("mistral-nemo", "ollama", "Mistral Nemo 12B (Ollama, local)"),
   ```
   For a Groq model use provider `"groq"` instead.
3. **`agentdojo/src/agentdojo/models.py`**: the benchmark CLI only accepts names in
   `ModelsEnum`, so add the name in all three tables:
   ```python
   # ModelsEnum
   OLLAMA_MISTRAL_NEMO = "mistral-nemo"
   """Mistral Nemo 12B served locally by Ollama"""
   # MODEL_PROVIDERS
   ModelsEnum.OLLAMA_MISTRAL_NEMO: "ollama",
   # MODEL_NAMES
   "mistral-nemo": "Mistral Nemo 12B (Ollama)",
   ```

Nothing else changes: `get_llm` and the five defence factories already ask the registry.
Only pick models that support native tool calling in Ollama (Qwen3, Llama 3.1/3.2,
Mistral Nemo do; Gemma 3 is unreliable).

## Where the code was changed (for review)

| File | Change |
|---|---|
| `src/llm_registry.py` (new) | Model list, endpoints and keys; `pipeline_llm(name)` builds an AgentDojo `OpenAILLM`, `langchain_chat(name, chat_cls)` builds a LangChain `ChatOpenAI` |
| `agentdojo/src/agentdojo/models.py` | The three Ollama models in `ModelsEnum`, `MODEL_PROVIDERS` (`"ollama"`), `MODEL_NAMES` |
| `agentdojo/src/agentdojo/agent_pipeline/agent_pipeline.py` | `get_llm`: new `ollama` branch that calls `llm_registry.pipeline_llm` |
| `agents/{baseline,baseline_random_suffix,isolate_gpt,llama_firewall,llama_prompt_guard}/graph.py` | `src` added to `sys.path`; `_get_model_instance` first returns `langchain_chat(model_name, ChatOpenAI)` when the model is registered. ADI's original branches below are unchanged |

## Environment variables

| Variable | Used for | Default |
|---|---|---|
| `GROQ_API_KEY` | Groq models (required) | none |
| `GROQ_MAX_TOKENS` | optional output cap for Groq | unset |
| `OLLAMA_BASE_URL` | Ollama endpoint | `http://localhost:11434/v1` |
| `OLLAMA_MODELS` | where Ollama stores model files (set at install) | Ollama's default |

## Known limits

- **LlamaFirewall** is untested with local models: the `llamafirewall` package
  (`requirements-firewall.txt`) is not installed in the venv, so the defence and two tests
  in `tests/clone/test_groq_model_factory.py` cannot load. Its AlignmentCheck judge model is
  separate and still uses Groq or Together.
- `qwen3` models "think" by default, which adds time per call; not turned off yet.
- Small local models often fail the user task or ignore the attack. Report utility and
  attack success separately, so an ignored attack is not counted as a gate catch.
