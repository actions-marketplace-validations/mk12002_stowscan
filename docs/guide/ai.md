# AI review

Stowscan does not use AI by default. The explanations in a report are written by hand,
one per rule, and filled in with the package, file and line. They are the same every
time and need no network. `stowscan explain RULE` prints the longer version.

With `--ai`, a language model of your choice also reads the findings and the code around
them, and says in plain words what the code does.

```sh
export OPENAI_API_KEY=...
stowscan some-package-1.0.0.tgz --ai openai:MODEL
```

Leave `MODEL` out (`--ai openai`) to see which models your key can use.

## Providers

| `--ai` | Set this first |
|---|---|
| `openai:MODEL` | `OPENAI_API_KEY` |
| `anthropic:MODEL` | `ANTHROPIC_API_KEY` |
| `gemini:MODEL` | `GEMINI_API_KEY` |
| `openrouter:MODEL` | `OPENROUTER_API_KEY` |
| `azure:DEPLOYMENT` | `AZURE_OPENAI_API_KEY` and `AZURE_OPENAI_ENDPOINT` |
| `groq:MODEL` | `GROQ_API_KEY` |
| `mistral:MODEL` | `MISTRAL_API_KEY` |
| `deepseek:MODEL` | `DEEPSEEK_API_KEY` |
| `ollama:MODEL` | Nothing. Runs on your computer, so nothing leaves it |
| `custom:MODEL` | `STOWSCAN_AI_URL`, any server that speaks the OpenAI chat format, and `STOWSCAN_AI_KEY` if it needs one |

Keys are read from the environment only. A key on the command line would end up in your
shell history.

## What is sent

For up to eight packages rated P2 or worse: the name, the findings, and about 2,400
characters of code around each one. Common kinds of keys, tokens and passwords are
replaced first, but no filter finds every secret. To see the exact request without
sending it, and without a key:

```sh
stowscan --ai openai --ai-preview
```

If no package is rated P2 or worse, nothing is sent.

## What it can and cannot do

- **It never changes a result.** Priorities, the score and the exit code come from the
  rules alone. Attackers can write text into a package that is meant to fool a model, so
  an answer such as "this is harmless" must not open a gate.
- It can be wrong. Small local models often are. Expect one to two minutes per package
  from a 7-billion-parameter model without a graphics card. Treat it as a colleague's first reading.
- If the provider fails, the report says so and the scan still counts.

In GitHub Actions, put the key in `env:` and add `--ai=openai:MODEL` to `args`. Pull
requests from forks do not receive secrets, so the review is missing there.
